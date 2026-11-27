package helper

import (
	"HeTu/util"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/zaneway/cain-go/sm2"
)

// 定义tag和名称的映射关系
var TagToName = map[int]string{
	0:  "EOC / Reserved",
	1:  "BOOLEAN",
	2:  "INTEGER",
	3:  "BIT STRING",
	4:  "OCTET STRING",
	5:  "NULL",
	6:  "OBJECT IDENTIFIER",
	8:  "EXTERNAL",
	10: "ENUMERATED",
	12: "UTF8String",
	16: "SEQUENCE",
	17: "SET",
	18: "NumericString",
	19: "PrintableString",
	20: "T61String",
	22: "IA5String",
	23: "UTCTime",
	24: "GeneralizedTime",
	26: "VisibleString",
	27: "GeneralString",
	28: "UniversalString",
	30: "BMPString",
}

type ASN1Content struct {
	TypeName string
	RealType interface{}
}

var ClassToNum = map[int]int{
	0: 0,
	1: 64,  // 0x40, Application
	2: 128, // 0x80, Context-Specific
	3: 192, // 0xC0, Private
}

type ASN1Node struct {
	// Tag 为组合后的展示 Tag 编号，RawTag 为原始 Tag 编号
	Tag, RawTag, Class, Length int
	Offset                     int // 在根 DER 数据中的起始字节偏移
	HeaderLen                  int // TLV 头部字节长度
	ContentLen                 int // 内容字节长度
	Constructed                bool
	Encapsulated               bool // OCTET STRING / BIT STRING 内嵌 DER 自动展开标记

	Children           []*ASN1Node
	Value              string
	Content, FullBytes []byte
	Error              string
	Depth              int

	// 面向证书查看器的语义增强字段
	SemanticLabel        string // 如 "tbsCertificate (待签名主体)"、"Extension: 增量证书描述符"
	OID                  string // 若节点本身或关联扩展对应某个 OID，记录点分 OID 以便搜索定位
	InlineSummary        string // 树节点单行摘要预览（无需点开即可阅读短值）
	DetailInterpretation string // 右侧检查器顶部的结构化业务解释
}

// ParseAsn1 解析 ASN.1 数据并自动注入 X.509 / PKCS#7 / DeltaCertificateDescriptor 语义标注
func ParseAsn1(data []byte) ASN1Node {
	root := parseAsn1WithDepthAndOffset(data, 0, 0, 32)
	AnnotateASN1Tree(&root)
	return root
}

func parseAsn1WithDepth(data []byte, currentDepth, maxDepth int) ASN1Node {
	return parseAsn1WithDepthAndOffset(data, 0, currentDepth, maxDepth)
}

// parseAsn1WithDepthAndOffset 使用宽松 TLV 解析器结合深度与字节偏移追踪
func parseAsn1WithDepthAndOffset(data []byte, baseOffset, currentDepth, maxDepth int) ASN1Node {
	var thisNode ASN1Node
	thisNode.Depth = currentDepth
	thisNode.Offset = baseOffset

	if currentDepth >= maxDepth {
		thisNode.Error = fmt.Sprintf("超过最大解析深度 %d", maxDepth)
		thisNode.Value = "解析深度过深"
		return thisNode
	}
	if len(data) == 0 {
		thisNode.Error = "数据为空"
		thisNode.Value = "空数据"
		return thisNode
	}
	if len(data) > 10*1024*1024 {
		thisNode.Error = fmt.Sprintf("数据过大: %d bytes", len(data))
		thisNode.Value = "数据过大，无法解析"
		return thisNode
	}

	defer func() {
		if r := recover(); r != nil {
			thisNode.Error = fmt.Sprintf("解析panic: %v", r)
			thisNode.Value = "解析失败"
		}
	}()

	tlv, _, err := parseTLV(data)
	if err != nil {
		// 回退到旧版通用手动解析以最大限度容错
		genericNode, genericErr := parseASN1Manually(data)
		if genericErr != nil {
			thisNode.Error = fmt.Sprintf("ASN1解析错误: %v", err)
			thisNode.Value = "解析错误"
			return thisNode
		}
		thisNode.Tag = genericNode.Tag
		thisNode.RawTag = getOriginalTag(genericNode.Tag)
		thisNode.Class = genericNode.Class
		thisNode.Length = genericNode.Length
		thisNode.FullBytes = genericNode.FullBytes
		thisNode.Content = genericNode.Content
		thisNode.ContentLen = len(genericNode.Content)
		thisNode.HeaderLen = len(genericNode.FullBytes) - len(genericNode.Content)
		thisNode.Error = fmt.Sprintf("警告: 非严格DER编码 (%v)", err)
		thisNode.Value = buildAsn1ValueSafe(thisNode)
		return thisNode
	}

	thisNode.Class = tlv.Class
	thisNode.RawTag = tlv.Tag
	thisNode.Constructed = tlv.Constructed
	thisNode.Tag = tlv.Tag
	if tlv.Constructed {
		thisNode.Tag += 32
	}
	thisNode.Tag += ClassToNum[tlv.Class]

	thisNode.FullBytes = tlv.FullBytes
	thisNode.Length = len(tlv.FullBytes)
	thisNode.Content = tlv.Content
	thisNode.ContentLen = len(tlv.Content)
	thisNode.HeaderLen = len(tlv.FullBytes) - len(tlv.Content)

	maxChildren := 1000
	if tlv.Constructed {
		sub := tlv.Content
		childOffset := baseOffset + thisNode.HeaderLen
		childCount := 0
		for len(sub) > 0 && childCount < maxChildren {
			childNode := parseAsn1WithDepthAndOffset(sub, childOffset, currentDepth+1, maxDepth)
			if childNode.Error != "" && childNode.Length <= 0 {
				break
			}
			if childNode.Length <= 0 || childNode.Length > len(sub) {
				break
			}
			thisNode.Children = append(thisNode.Children, &childNode)
			childOffset += childNode.Length
			sub = sub[childNode.Length:]
			childCount++
		}
		if childCount >= maxChildren && len(sub) > 0 {
			thisNode.Error = fmt.Sprintf("子节点过多，已截断（显示前%d个）", maxChildren)
		}
	} else if encapBytes, encapDeltaOffset, ok := detectEncapsulatedDER(tlv); ok {
		// 对封装完整 DER 结构的 OCTET STRING（如 X.509 扩展值）或 BIT STRING（如 RSA 公钥 / ECDSA 签名）自动展开内嵌树
		thisNode.Encapsulated = true
		childNode := parseAsn1WithDepthAndOffset(encapBytes, baseOffset+thisNode.HeaderLen+encapDeltaOffset, currentDepth+1, maxDepth)
		if childNode.Error == "" && childNode.Length == len(encapBytes) {
			thisNode.Children = append(thisNode.Children, &childNode)
		} else {
			thisNode.Encapsulated = false
		}
	}

	thisNode.Value = buildAsn1ValueSafe(thisNode)
	thisNode.InlineSummary = buildDefaultInlineSummary(&thisNode)
	return thisNode
}

// detectEncapsulatedDER 检测原始 OCTET STRING 或 BIT STRING 内部是否完整封装了一个合法的 ASN.1 DER 元素
func detectEncapsulatedDER(tlv tlvNode) (inner []byte, offsetDelta int, ok bool) {
	if tlv.Class != 0 || tlv.Constructed {
		return nil, 0, false
	}
	switch tlv.Tag {
	case 4: // OCTET STRING (常见于 X.509 Extension.extnValue)
		if len(tlv.Content) < 2 || tlv.Content[0] == 0x00 || tlv.Content[0] == 0xFF {
			return nil, 0, false
		}
		parsed, rest, err := parseTLV(tlv.Content)
		if err != nil || len(rest) != 0 {
			return nil, 0, false
		}
		// 仅当内层是常见通用标签或上下文复合标签时才视为内嵌 ASN.1，防止纯随机哈希值(如 20 字节 SKI 恰好满足首字节长度)被误展开
		if parsed.Class == 0 && (parsed.Tag == 1 || parsed.Tag == 2 || parsed.Tag == 3 || parsed.Tag == 4 ||
			parsed.Tag == 5 || parsed.Tag == 6 || parsed.Tag == 10 || parsed.Tag == 12 || parsed.Tag == 16 ||
			parsed.Tag == 17 || parsed.Tag == 19 || parsed.Tag == 22 || parsed.Tag == 23 || parsed.Tag == 24 || parsed.Tag == 30) {
			// 对原始简单标签进一步校验：若是长随机字节伪装成非字符串原始标签则排除
			if !parsed.Constructed && parsed.Tag != 3 && parsed.Tag != 4 && parsed.Tag != 2 && parsed.Tag != 6 &&
				parsed.Tag != 10 && parsed.Tag != 12 && parsed.Tag != 19 && parsed.Tag != 22 && parsed.Tag != 23 && parsed.Tag != 24 {
				return nil, 0, false
			}
			return tlv.Content, 0, true
		}
		if parsed.Class == 2 && parsed.Constructed && len(parsed.Children) > 0 {
			return tlv.Content, 0, true
		}
		return nil, 0, false

	case 3: // BIT STRING (仅当 unusedBits==0 且内部完整封装了一个复合 SEQUENCE，如 RSA 公钥或 ECDSA/SM2 签名时展开)
		if len(tlv.Content) < 4 || tlv.Content[0] != 0x00 || tlv.Content[1] != 0x30 {
			return nil, 0, false
		}
		parsed, rest, err := parseTLV(tlv.Content[1:])
		if err != nil || len(rest) != 0 || !parsed.Constructed || len(parsed.Children) < 2 {
			return nil, 0, false
		}
		return tlv.Content[1:], 1, true
	}
	return nil, 0, false
}

// isCompoundSafe 保留旧函数签名兼容
func isCompoundSafe(node asn1.RawValue) bool {
	if node.Class != asn1.ClassUniversal || node.Tag != asn1.TagOctetString {
		return false
	}
	if len(node.Bytes) < 2 || node.Bytes[0] == 0x00 || node.Bytes[0] == 0xFF {
		return false
	}
	_, rest, err := parseTLV(node.Bytes)
	return err == nil && len(rest) == 0
}

// getOriginalTag 从修改后的tag中提取原始tag值
func getOriginalTag(tag int) int {
	if tag < 32 {
		return tag
	} else if tag < 64 {
		return tag - 32
	} else if tag < 96 {
		return tag - 64
	} else if tag < 128 {
		return tag - 96
	} else if tag < 160 {
		return tag - 128
	} else if tag < 192 {
		return tag - 160
	} else if tag < 224 {
		return tag - 192
	} else if tag < 256 {
		return tag - 224
	}
	return tag
}

// buildAsn1ValueSafe 安全的 ASN.1 节点值构建函数（严格区分 Universal 与 Context-Specific 标签）
func buildAsn1ValueSafe(node ASN1Node) (data string) {
	if node.Error != "" && len(node.Content) == 0 {
		return fmt.Sprintf("错误: %s", node.Error)
	}
	if len(node.Content) > 1024*1024 {
		return fmt.Sprintf("内容过大 (%d bytes)", len(node.Content))
	}

	defer func() {
		if r := recover(); r != nil {
			data = fmt.Sprintf("值解析panic: %v", r)
		}
	}()

	data = hex.EncodeToString(node.Content)

	// Context-Specific 原始节点（如 SAN/AIA/CRL 中的 [2] dNSName、[6] URI、[1] rfc822Name）
	if node.Class == 2 && !node.Constructed {
		if len(node.Content) > 0 && isReadableUTF8Text(node.Content) {
			txt := string(node.Content)
			return fmt.Sprintf("文本: %s\nHex: %s", txt, hex.EncodeToString(node.Content))
		}
		return FormatHexBlock(node.Content, true)
	}

	if node.Class != 0 {
		return data
	}

	originalTag := node.RawTag
	if originalTag == 0 && node.Tag > 0 {
		originalTag = getOriginalTag(node.Tag)
	}

	switch originalTag {
	case 1: // BOOLEAN
		if len(node.Content) > 0 {
			if node.Content[0] != 0 {
				data = "TRUE (0xFF)"
			} else {
				data = "FALSE (0x00)"
			}
		}
	case 2: // INTEGER
		if bigInt, err := parseBigIntSafe(node.Content); err == nil {
			decStr := bigInt.String()
			if len(decStr) > 500 {
				decStr = decStr[:500] + "...已截断"
			}
			hexStr := hex.EncodeToString(trimLeadingZeroForPositiveSerial(node.Content))
			if len(node.Content) <= 8 {
				data = fmt.Sprintf("十进制: %s\n十六进制: 0x%s", decStr, hexStr)
			} else {
				data = fmt.Sprintf("十六进制 (%d 字节):\n%s\n\n十进制:\n%s", len(trimLeadingZeroForPositiveSerial(node.Content)), FormatHexBlock(trimLeadingZeroForPositiveSerial(node.Content), false), decStr)
			}
		} else {
			data = FormatHexBlock(node.Content, false)
		}
	case 3: // BIT STRING
		if ret, err := parseBitStringSafe(node.Content); err == nil {
			unused := len(node.Content)*8 - 8 - ret.BitLength
			if unused < 0 {
				unused = int(node.Content[0])
			}
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("有效载荷: %d 字节 (%d bits, 末尾未使用 %d bits)\n", len(ret.Bytes), ret.BitLength, unused))
			if len(ret.Bytes) >= 64 && len(ret.Bytes) <= 80 {
				if r, s, sigErr := sm2SignDataSafe(ret.Bytes); sigErr == nil {
					sb.WriteString(fmt.Sprintf("ECDSA/SM2 签名分量:\n  r: %s\n  s: %s\n\n", r, s))
				}
			}
			previewBytes := ret.Bytes
			truncated := false
			if len(previewBytes) > 2048 {
				previewBytes = previewBytes[:2048]
				truncated = true
			}
			sb.WriteString(FormatHexBlock(previewBytes, false))
			if truncated {
				sb.WriteString(fmt.Sprintf("\n... (仅预览前 2048 字节，共 %d 字节，点击下方「复制内容Hex」可获取全部字节)", len(ret.Bytes)))
			}
			data = sb.String()
		}
	case 4: // OCTET STRING
		if len(node.Content) == 0 {
			data = "(空 OCTET STRING)"
		} else {
			previewBytes := node.Content
			truncated := false
			if len(previewBytes) > 2048 {
				previewBytes = previewBytes[:2048]
				truncated = true
			}
			data = FormatHexBlock(previewBytes, true)
			if truncated {
				data += fmt.Sprintf("\n... (仅预览前 2048 字节，共 %d 字节)", len(node.Content))
			}
		}
	case 5: // NULL
		data = "NULL"
	case 6: // OBJECT IDENTIFIER
		if oid, err := ParseObjectIdentifierSafe(node.FullBytes); err == nil {
			data = oid
		}
	case 10: // ENUMERATED
		if len(node.Content) > 0 {
			data = new(big.Int).SetBytes(node.Content).String()
		}
	case 12, 18, 19, 20, 22, 26, 27, 28, 30: // 各类 ASN.1 字符串
		if s, ok := decodeASN1StringValue(tlvNode{Class: 0, Tag: originalTag, Content: node.Content}); ok {
			data = s
		}
	case 23: // UTCTime
		if timeStr, err := parseUTCTimeSafe(node.Content); err == nil {
			data = fmt.Sprintf("%s (CST)\n原始编码: %s", timeStr, string(node.Content))
		}
	case 24: // GeneralizedTime
		if timeStr, err := parseGeneralizedTimeSafe(node.Content); err == nil {
			data = fmt.Sprintf("%s (CST)\n原始编码: %s", timeStr, string(node.Content))
		}
	}

	return
}

func isReadableUTF8Text(b []byte) bool {
	if len(b) == 0 || len(b) > 2048 || !isUTF8ValidBytes(b) {
		return false
	}
	for _, c := range b {
		if c < 32 && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return true
}

func buildDefaultInlineSummary(node *ASN1Node) string {
	if node == nil {
		return ""
	}
	if node.Class == 2 && !node.Constructed {
		if isReadableUTF8Text(node.Content) {
			s := string(node.Content)
			if len(s) > 48 {
				s = s[:48] + "..."
			}
			return fmt.Sprintf("%q", s)
		}
		if len(node.Content) <= 20 && len(node.Content) > 0 {
			return spaceHex(node.Content)
		}
		return fmt.Sprintf("%d 字节", len(node.Content))
	}
	if node.Class != 0 {
		if node.Constructed {
			return fmt.Sprintf("%d 项", len(node.Children))
		}
		return ""
	}

	switch node.RawTag {
	case 1:
		if len(node.Content) > 0 && node.Content[0] != 0 {
			return "TRUE"
		}
		return "FALSE"
	case 2:
		trimmed := trimLeadingZeroForPositiveSerial(node.Content)
		if len(trimmed) <= 4 {
			return new(big.Int).SetBytes(trimmed).String()
		}
		h := hex.EncodeToString(trimmed)
		if len(h) > 24 {
			return "0x" + h[:24] + "..."
		}
		return "0x" + h
	case 3:
		if len(node.Content) > 0 {
			payloadLen := len(node.Content) - 1
			if node.Encapsulated {
				return fmt.Sprintf("%d 字节 (内嵌 ASN.1)", payloadLen)
			}
			return fmt.Sprintf("%d 字节", payloadLen)
		}
	case 4:
		if node.Encapsulated {
			return fmt.Sprintf("%d 字节 (内嵌 ASN.1)", len(node.Content))
		}
		if len(node.Content) <= 20 && len(node.Content) > 0 {
			return spaceHex(node.Content)
		}
		return fmt.Sprintf("%d 字节", len(node.Content))
	case 5:
		return "NULL"
	case 6:
		if oidStr, ok := decodeDottedOID(node.Content); ok {
			node.OID = oidStr
			if name, has := LookupOIDName(oidStr); has {
				return fmt.Sprintf("%s (%s)", name, oidStr)
			}
			return oidStr
		}
	case 12, 18, 19, 20, 22, 26, 27, 28, 30:
		if s, ok := decodeASN1StringValue(tlvNode{Class: 0, Tag: node.RawTag, Content: node.Content}); ok {
			if len(s) > 48 {
				s = s[:48] + "..."
			}
			return fmt.Sprintf("%q", s)
		}
	case 23:
		if t, err := parseUTCTimeSafe(node.Content); err == nil {
			return t + " (CST)"
		}
	case 24:
		if t, err := parseGeneralizedTimeSafe(node.Content); err == nil {
			return t + " (CST)"
		}
	case 16, 17:
		return fmt.Sprintf("%d 项", len(node.Children))
	}
	return ""
}

// ============================================================================
// X.509 证书、PKCS#7 及 DeltaCertificateDescriptor 语法树语义标注器
// ============================================================================

// AnnotateASN1Tree 自动识别 X.509 Certificate、PKCS#7 SignedData 与 DeltaCertificateDescriptor 并注入中文语义标签
func AnnotateASN1Tree(root *ASN1Node) {
	if root == nil || root.Error != "" {
		return
	}
	if isASN1X509Certificate(root) {
		annotateX509CertificateNode(root, "Certificate (X.509 证书)")
		return
	}
	if isASN1PKCS7SignedData(root) {
		annotatePKCS7Node(root)
		return
	}
	if isASN1DeltaCertDescriptor(root) {
		annotateDeltaDescriptorNode(root)
		return
	}
}

func isASN1X509Certificate(n *ASN1Node) bool {
	if n == nil || n.Class != 0 || n.RawTag != 16 || len(n.Children) != 3 {
		return false
	}
	tbs, sigAlg, sigVal := n.Children[0], n.Children[1], n.Children[2]
	return tbs.Class == 0 && tbs.RawTag == 16 && len(tbs.Children) >= 6 &&
		sigAlg.Class == 0 && sigAlg.RawTag == 16 && len(sigAlg.Children) >= 1 &&
		sigVal.Class == 0 && sigVal.RawTag == 3
}

func isASN1PKCS7SignedData(n *ASN1Node) bool {
	if n == nil || n.Class != 0 || n.RawTag != 16 || len(n.Children) < 2 {
		return false
	}
	first := n.Children[0]
	if first.Class == 0 && first.RawTag == 6 {
		if oid, ok := decodeDottedOID(first.Content); ok {
			return oid == "1.2.840.113549.1.7.2" || oid == "1.2.156.10197.6.1.4.2.2"
		}
	}
	return false
}

func isASN1DeltaCertDescriptor(n *ASN1Node) bool {
	if n == nil || n.Class != 0 || n.RawTag != 16 || len(n.Children) < 3 {
		return false
	}
	first := n.Children[0]
	last := n.Children[len(n.Children)-1]
	if first.Class != 0 || first.RawTag != 2 || last.Class != 0 || last.RawTag != 3 {
		return false
	}
	_, err := ParseDeltaCertificateDescriptor(n.FullBytes)
	return err == nil
}

func annotatePKCS7Node(root *ASN1Node) {
	root.SemanticLabel = "ContentInfo (PKCS#7 / CMS 容器)"
	if len(root.Children) > 0 {
		root.Children[0].SemanticLabel = "contentType"
	}
	if len(root.Children) > 1 && root.Children[1].Class == 2 && root.Children[1].RawTag == 0 {
		contentWrap := root.Children[1]
		contentWrap.SemanticLabel = "content [0]"
		if len(contentWrap.Children) > 0 {
			sd := contentWrap.Children[0]
			sd.SemanticLabel = "SignedData (签名数据)"
			for _, field := range sd.Children {
				switch {
				case field.Class == 0 && field.RawTag == 2:
					field.SemanticLabel = "version (版本)"
				case field.Class == 0 && field.RawTag == 17 && sd.Children[len(sd.Children)-1] != field:
					field.SemanticLabel = "digestAlgorithms (摘要算法集合)"
				case field.Class == 0 && field.RawTag == 16:
					field.SemanticLabel = "encapContentInfo (封装内容)"
				case field.Class == 2 && field.RawTag == 0:
					field.SemanticLabel = fmt.Sprintf("certificates [0] (证书集合, 共 %d 张)", len(field.Children))
					for idx, certNode := range field.Children {
						if isASN1X509Certificate(certNode) {
							annotateX509CertificateNode(certNode, fmt.Sprintf("Certificate #%d", idx+1))
						}
					}
				case field.Class == 2 && field.RawTag == 1:
					field.SemanticLabel = "crls [1] (吊销列表集合)"
				case field.Class == 0 && field.RawTag == 17:
					field.SemanticLabel = "signerInfos (签名者信息集合)"
				}
			}
		}
	}
}

func annotateX509CertificateNode(certNode *ASN1Node, title string) {
	certNode.SemanticLabel = title
	if parsed, err := ParseCertificateDetailed(certNode.FullBytes); err == nil {
		certNode.InlineSummary = fmt.Sprintf("主体: %s | 算法: %s", parsed.Subject, parsed.PublicKey.Summary)
		certNode.DetailInterpretation = fmt.Sprintf(
			"X.509 证书摘要:\n  版本: v%d\n  序列号: %s\n  主体: %s\n  颁发者: %s\n  有效期: %s ~ %s (CST)\n  公钥: %s\n  签名算法: %s\n  SHA-256 指纹: %s",
			parsed.Version,
			parsed.SerialNumberHex,
			parsed.Subject,
			parsed.Issuer,
			util.ToBeijingTime(parsed.NotBefore).Format(util.DateTime),
			util.ToBeijingTime(parsed.NotAfter).Format(util.DateTime),
			parsed.PublicKey.Summary,
			parsed.SignatureAlgorithm.Display,
			parsed.SHA256Fingerprint,
		)
	}

	tbs := certNode.Children[0]
	annotateTBSCertificateNode(tbs)
	annotateAlgorithmIdentifierASN1(certNode.Children[1], "signatureAlgorithm (外层签名算法)")
	sigVal := certNode.Children[2]
	sigVal.SemanticLabel = "signatureValue (证书签名值)"
}

func annotateTBSCertificateNode(tbs *ASN1Node) {
	tbs.SemanticLabel = "tbsCertificate (待签名证书主体)"
	children := tbs.Children
	cursor := 0

	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].RawTag == 0 {
		vNode := children[cursor]
		vNode.SemanticLabel = "version [0] (版本)"
		if len(vNode.Children) > 0 && len(vNode.Children[0].Content) > 0 {
			ver := int(vNode.Children[0].Content[0]) + 1
			vNode.InlineSummary = fmt.Sprintf("v%d", ver)
			vNode.Children[0].InlineSummary = fmt.Sprintf("%d (对应 X.509 v%d)", ver-1, ver)
		}
		cursor++
	}
	if cursor < len(children) {
		children[cursor].SemanticLabel = "serialNumber (证书序列号)"
		cursor++
	}
	if cursor < len(children) {
		annotateAlgorithmIdentifierASN1(children[cursor], "signature (TBS 签名算法)")
		cursor++
	}
	if cursor < len(children) {
		annotateDistinguishedNameASN1(children[cursor], "issuer (颁发者 DN)")
		cursor++
	}
	if cursor < len(children) {
		annotateValidityASN1(children[cursor], "validity (有效期)")
		cursor++
	}
	if cursor < len(children) {
		annotateDistinguishedNameASN1(children[cursor], "subject (主体 DN)")
		cursor++
	}
	if cursor < len(children) {
		annotateSPKIASN1(children[cursor], "subjectPublicKeyInfo (公钥信息)")
		cursor++
	}

	for ; cursor < len(children); cursor++ {
		rem := children[cursor]
		if rem.Class == 2 {
			switch rem.RawTag {
			case 1:
				rem.SemanticLabel = "issuerUniqueID [1]"
			case 2:
				rem.SemanticLabel = "subjectUniqueID [2]"
			case 3:
				rem.SemanticLabel = "extensions [3] (证书扩展)"
				if len(rem.Children) > 0 && rem.Children[0].Class == 0 && rem.Children[0].RawTag == 16 {
					extSeq := rem.Children[0]
					extSeq.SemanticLabel = fmt.Sprintf("Extensions (共 %d 项)", len(extSeq.Children))
					rem.InlineSummary = fmt.Sprintf("共 %d 项扩展", len(extSeq.Children))
					for idx, extItem := range extSeq.Children {
						annotateExtensionASN1(extItem, idx)
					}
				}
			}
		}
	}
}

func annotateAlgorithmIdentifierASN1(node *ASN1Node, label string) {
	if node == nil {
		return
	}
	node.SemanticLabel = label
	if tlv, err := parseExactTLV(node.FullBytes); err == nil {
		if alg, algErr := parseAlgorithmIdentifierNode(tlv); algErr == nil {
			node.OID = alg.OID
			node.InlineSummary = alg.Display
			node.DetailInterpretation = fmt.Sprintf("算法标识: %s\nOID: %s", alg.Name, alg.OID)
		} else if alg, algErr := parseImplicitOrExplicitAlgorithmIdentifier(tlv); algErr == nil {
			node.OID = alg.OID
			node.InlineSummary = alg.Display
			node.DetailInterpretation = fmt.Sprintf("算法标识: %s\nOID: %s", alg.Name, alg.OID)
		}
	}
	if len(node.Children) > 0 && node.Children[0].Class == 0 && node.Children[0].RawTag == 6 {
		node.Children[0].SemanticLabel = "algorithm"
	}
	if len(node.Children) > 1 {
		node.Children[1].SemanticLabel = "parameters"
	}
}

func annotateDistinguishedNameASN1(node *ASN1Node, label string) {
	if node == nil {
		return
	}
	node.SemanticLabel = label
	if tlv, err := parseExactTLV(node.FullBytes); err == nil {
		if dn, dnErr := decodeDNNode(tlv); dnErr == nil {
			node.InlineSummary = dn
			node.DetailInterpretation = "专有名称 (Distinguished Name):\n  " + dn
		} else if dn, dnErr := decodeContextTaggedNameNode(tlv); dnErr == nil {
			node.InlineSummary = dn
			node.DetailInterpretation = "专有名称 (Distinguished Name):\n  " + dn
		}
	}
	// 为内部每个 RDN SET 直接标注属性键值（如 CN=xxx），免去逐层点开 SET -> SEQUENCE
	rdnNodes := node.Children
	if len(rdnNodes) == 1 && rdnNodes[0].Class == 0 && rdnNodes[0].RawTag == 16 {
		rdnNodes = rdnNodes[0].Children
	}
	for _, rdn := range rdnNodes {
		if rdn.Class == 0 && rdn.RawTag == 17 {
			rdn.SemanticLabel = "RDN"
			var parts []string
			for _, atv := range rdn.Children {
				if len(atv.Children) >= 2 && atv.Children[0].Class == 0 && atv.Children[0].RawTag == 6 {
					atv.SemanticLabel = "AttributeTypeAndValue"
					atv.Children[0].SemanticLabel = "type"
					atv.Children[1].SemanticLabel = "value"
					if oid, ok := decodeDottedOID(atv.Children[0].Content); ok {
						short := DNAttributeShortNames[oid]
						if short == "" {
							short = oid
						}
						val := strings.Trim(atv.Children[1].InlineSummary, "\"")
						kv := fmt.Sprintf("%s=%s", short, val)
						atv.InlineSummary = kv
						parts = append(parts, kv)
					}
				}
			}
			if len(parts) > 0 {
				rdn.InlineSummary = strings.Join(parts, "+")
			}
		}
	}
}

func annotateValidityASN1(node *ASN1Node, label string) {
	if node == nil {
		return
	}
	node.SemanticLabel = label
	timeNodes := node.Children
	if len(timeNodes) == 1 && timeNodes[0].Class == 0 && timeNodes[0].RawTag == 16 {
		timeNodes = timeNodes[0].Children
	}
	if len(timeNodes) >= 2 {
		timeNodes[0].SemanticLabel = "notBefore (生效时间)"
		timeNodes[1].SemanticLabel = "notAfter (失效时间)"
		nb := strings.TrimSuffix(timeNodes[0].InlineSummary, " (CST)")
		na := strings.TrimSuffix(timeNodes[1].InlineSummary, " (CST)")
		if nb != "" && na != "" {
			node.InlineSummary = fmt.Sprintf("%s ~ %s", nb, na)
		}
	}
}

func annotateSPKIASN1(node *ASN1Node, label string) {
	if node == nil || len(node.Children) < 2 {
		return
	}
	node.SemanticLabel = label
	annotateAlgorithmIdentifierASN1(node.Children[0], "algorithm (公钥算法)")
	node.Children[1].SemanticLabel = "subjectPublicKey (公钥位串)"

	if tlv, err := parseExactTLV(node.FullBytes); err == nil && len(tlv.Children) >= 2 {
		if alg, algErr := parseAlgorithmIdentifierNode(tlv.Children[0]); algErr == nil {
			if keyBytes, kErr := parseBitStringContent(tlv.Children[1]); kErr == nil {
				pk := DescribePublicKey(alg, node.FullBytes, keyBytes)
				node.OID = alg.OID
				node.InlineSummary = pk.Summary
				node.DetailInterpretation = fmt.Sprintf("SubjectPublicKeyInfo:\n  公钥算法: %s\n  公钥摘要: %s\n\n%s",
					alg.Display, pk.Summary, pk.ExtraDetail)
				node.Children[1].DetailInterpretation = pk.ExtraDetail

				// 若是 RSA 内嵌公钥 SEQUENCE { modulus, publicExponent }，为两个 INTEGER 标注名称
				if (alg.OID == "1.2.840.113549.1.1.1" || alg.OID == "1.2.840.113549.1.1.10") &&
					len(node.Children[1].Children) == 1 && len(node.Children[1].Children[0].Children) >= 2 {
					rsaSeq := node.Children[1].Children[0]
					rsaSeq.SemanticLabel = "RSAPublicKey"
					rsaSeq.Children[0].SemanticLabel = "modulus (n)"
					rsaSeq.Children[1].SemanticLabel = "publicExponent (e)"
				}
			}
		}
	}
}

func annotateExtensionASN1(extNode *ASN1Node, occurrence int) {
	if extNode == nil || len(extNode.Children) < 2 {
		return
	}
	oidChild := extNode.Children[0]
	oidStr, ok := decodeDottedOID(oidChild.Content)
	if !ok {
		extNode.SemanticLabel = fmt.Sprintf("Extension #%d", occurrence+1)
		return
	}
	oidChild.SemanticLabel = "extnID"
	extNode.OID = oidStr

	idx := 1
	critical := false
	if idx < len(extNode.Children) && extNode.Children[idx].Class == 0 && extNode.Children[idx].RawTag == 1 {
		extNode.Children[idx].SemanticLabel = "critical"
		if len(extNode.Children[idx].Content) > 0 && extNode.Children[idx].Content[0] != 0 {
			critical = true
		}
		idx++
	}

	var valChild *ASN1Node
	if idx < len(extNode.Children) {
		valChild = extNode.Children[idx]
		valChild.SemanticLabel = "extnValue (扩展内容 OCTET STRING)"
		valChild.OID = oidStr
	}

	var asn1OID asn1.ObjectIdentifier
	_, _ = asn1.Unmarshal(oidChild.FullBytes, &asn1OID)
	var rawVal []byte
	if valChild != nil {
		rawVal = valChild.Content
	}
	extDetail := DecodeSingleExtension(pkix.Extension{
		Id:       asn1OID,
		Critical: critical,
		Value:    rawVal,
	}, occurrence)

	critBadge := ""
	if critical {
		critBadge = "[关键] "
	}
	if extDetail.Status == ExtensionRawOnly && extDetail.ChineseName == "未知扩展" {
		extNode.SemanticLabel = fmt.Sprintf("%s未知扩展 (%s)", critBadge, oidStr)
	} else {
		extNode.SemanticLabel = fmt.Sprintf("%s%s (%s)", critBadge, extDetail.ChineseName, oidStr)
	}
	extNode.InlineSummary = extDetail.Summary
	extNode.DetailInterpretation = fmt.Sprintf("扩展名称: %s (%s)\nOID: %s | 关键性: %v\n摘要: %s\n\n%s",
		extDetail.ChineseName, extDetail.EnglishName, oidStr, critical, extDetail.Summary, extDetail.FormattedText)

	if valChild != nil {
		valChild.DetailInterpretation = extNode.DetailInterpretation
		if (oidStr == "1.2.156.112562.2.3.2.4" || oidStr == "2.16.840.1.114027.80.6.1") && len(valChild.Children) == 1 {
			annotateDeltaDescriptorNode(valChild.Children[0])
		}
	}
}

func annotateDeltaDescriptorNode(node *ASN1Node) {
	if node == nil || node.Class != 0 || node.RawTag != 16 {
		return
	}
	node.SemanticLabel = "DeltaCertificateDescriptor (增量证书描述符)"
	if delta, err := ParseDeltaCertificateDescriptor(node.FullBytes); err == nil {
		node.InlineSummary = fmt.Sprintf("序列号 %s | 增量公钥 %s", delta.SerialNumberHex, delta.PublicKey.Summary)
	}

	children := node.Children
	cursor := 0
	if cursor < len(children) && children[cursor].Class == 0 && children[cursor].RawTag == 2 {
		children[cursor].SemanticLabel = "serialNumber (增量序列号)"
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].RawTag == 0 {
		annotateAlgorithmIdentifierASN1(children[cursor], "signature [0] (增量签名算法)")
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].RawTag == 1 {
		annotateDistinguishedNameASN1(children[cursor], "issuer [1] (增量颁发者)")
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].RawTag == 2 {
		annotateValidityASN1(children[cursor], "validity [2] (增量有效期)")
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].RawTag == 3 {
		annotateDistinguishedNameASN1(children[cursor], "subject [3] (增量主体)")
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 0 && children[cursor].RawTag == 16 {
		annotateSPKIASN1(children[cursor], "subjectPublicKeyInfo (增量公钥信息)")
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].RawTag == 4 {
		extContainer := children[cursor]
		extContainer.SemanticLabel = "extensions [4] (增量扩展项)"
		extItems := extContainer.Children
		if len(extItems) == 1 && extItems[0].Class == 0 && extItems[0].RawTag == 16 &&
			(len(extItems[0].Children) == 0 || (extItems[0].Children[0].Class == 0 && extItems[0].Children[0].RawTag == 16)) {
			extItems[0].SemanticLabel = "Extensions"
			extItems = extItems[0].Children
		}
		extContainer.InlineSummary = fmt.Sprintf("共 %d 项增量扩展", len(extItems))
		for idx, item := range extItems {
			annotateExtensionASN1(item, idx)
		}
		cursor++
	}
	if cursor < len(children) && children[cursor].Class == 0 && children[cursor].RawTag == 3 {
		children[cursor].SemanticLabel = "signatureValue (增量签名值)"
	}
}

// ============================================================================
// 安全辅助解析函数（保留导出与兼容）
// ============================================================================

func parseBigIntSafe(bytes []byte) (*big.Int, error) {
	if len(bytes) > 1024 {
		return nil, fmt.Errorf("数据过大")
	}
	return parseBigInt(bytes)
}

func parseBitStringSafe(bytes []byte) (asn1.BitString, error) {
	if len(bytes) > 256*1024 {
		return asn1.BitString{}, fmt.Errorf("数据过大")
	}
	return parseBitString(bytes)
}

func sm2SignDataSafe(data []byte) (string, string, error) {
	if len(data) > 1024 {
		return "", "", fmt.Errorf("数据过大")
	}
	defer func() {
		recover()
	}()
	r, s, err := sm2.SignDataToSignDigit(data)
	if err != nil {
		return "", "", err
	}
	return r.String(), s.String(), nil
}

// ParseObjectIdentifierSafe 安全的 OID 解析（导出版本）
func ParseObjectIdentifierSafe(fullBytes []byte) (string, error) {
	if len(fullBytes) > 1024 {
		return "", fmt.Errorf("数据过大")
	}
	defer func() {
		recover()
	}()

	var identifier asn1.ObjectIdentifier
	_, err := asn1.Unmarshal(fullBytes, &identifier)
	if err != nil {
		return "", err
	}

	oidStr := identifier.String()
	if name, exists := LookupOIDName(oidStr); exists {
		return fmt.Sprintf("%s (%s)", name, oidStr), nil
	}
	return oidStr, nil
}

func parseObjectIdentifierSafe(fullBytes []byte) (string, error) {
	return ParseObjectIdentifierSafe(fullBytes)
}

func parseUTCTimeSafe(content []byte) (string, error) {
	if len(content) > 100 {
		return "", fmt.Errorf("时间数据过长")
	}
	s := string(content)
	if !isValidTimeString(s) {
		return hex.EncodeToString(content), nil
	}
	defer func() {
		recover()
	}()
	for _, layout := range []string{"060102150405Z", "0601021504Z", "060102150405-0700", "060102150405", util.FormatStr} {
		if parse, err := time.Parse(layout, s); err == nil {
			if len(s) >= 2 && s[0] >= '5' && s[0] <= '6' && parse.Year() >= 2050 {
				parse = parse.AddDate(-100, 0, 0)
			}
			return util.ToBeijingTime(parse).Format(util.DateTime), nil
		}
	}
	return s, nil
}

func parseGeneralizedTimeSafe(content []byte) (string, error) {
	if len(content) > 100 {
		return "", fmt.Errorf("时间数据过长")
	}
	s := string(content)
	if !isValidTimeString(s) {
		return hex.EncodeToString(content), nil
	}
	defer func() {
		recover()
	}()
	timeFormats := []string{
		"20060102150405Z",
		"20060102150405.999999999Z",
		"20060102150405-0700",
		"20060102150405",
		util.FormatStr,
	}
	for _, format := range timeFormats {
		if parse, err := time.Parse(format, s); err == nil {
			return util.ToBeijingTime(parse).Format(util.DateTime), nil
		}
	}
	return s, nil
}

func isValidUTF8(data []byte) bool {
	if len(data) > 10240 {
		return false
	}
	for _, b := range data {
		if b < 32 && b != 9 && b != 10 && b != 13 {
			return false
		}
	}
	return true
}

func isPrintableString(data []byte) bool {
	if len(data) > 10240 {
		return false
	}
	for _, b := range data {
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == ' ' || b == '\'' || b == '(' || b == ')' || b == '+' || b == ',' ||
			b == '-' || b == '.' || b == '/' || b == ':' || b == '=' || b == '?') {
			return false
		}
	}
	return true
}

func isIA5String(data []byte) bool {
	if len(data) > 10240 {
		return false
	}
	for _, b := range data {
		if b > 127 {
			return false
		}
	}
	return true
}

func isValidTimeString(s string) bool {
	if len(s) < 6 || len(s) > 30 {
		return false
	}
	digitCount := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digitCount++
		}
	}
	return digitCount >= 6
}

func parseBigInt(bytes []byte) (*big.Int, error) {
	if len(bytes) == 0 {
		return nil, asn1.StructuralError{Msg: "empty integer"}
	}
	ret := new(big.Int)
	if bytes[0]&0x80 == 0x80 {
		notBytes := make([]byte, len(bytes))
		for i := range notBytes {
			notBytes[i] = ^bytes[i]
		}
		ret.SetBytes(notBytes)
		ret.Add(ret, bigOne)
		ret.Neg(ret)
		return ret, nil
	}
	ret.SetBytes(bytes)
	return ret, nil
}

var bigOne = big.NewInt(1)

func checkInteger(bytes []byte) error {
	if len(bytes) == 0 {
		return asn1.StructuralError{Msg: "empty integer"}
	}
	if len(bytes) == 1 {
		return nil
	}
	if (bytes[0] == 0 && bytes[1]&0x80 == 0) || (bytes[0] == 0xff && bytes[1]&0x80 == 0x80) {
		return asn1.StructuralError{Msg: "integer not minimally-encoded"}
	}
	return nil
}

func parseBitString(bytes []byte) (ret asn1.BitString, err error) {
	if len(bytes) == 0 {
		err = asn1.SyntaxError{Msg: "zero length BIT STRING"}
		return
	}
	paddingBits := int(bytes[0])
	if paddingBits > 7 || len(bytes) == 1 && paddingBits > 0 {
		err = asn1.SyntaxError{Msg: "invalid padding bits in BIT STRING"}
		return
	}
	ret.BitLength = (len(bytes)-1)*8 - paddingBits
	ret.Bytes = bytes[1:]
	return
}

// ManualASN1Node 手动解析的ASN1节点结构
type ManualASN1Node struct {
	Tag       int
	Class     int
	Length    int
	FullBytes []byte
	Content   []byte
}

func parseASN1Manually(data []byte) (*ManualASN1Node, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("数据太短")
	}
	var node ManualASN1Node
	pos := 0
	tagByte := data[pos]
	pos++

	node.Class = int((tagByte >> 6) & 0x03)
	isCompound := (tagByte & 0x20) != 0
	if (tagByte & 0x1F) == 0x1F {
		return nil, fmt.Errorf("不支持长格式tag")
	}
	node.Tag = int(tagByte & 0x1F)
	if isCompound {
		node.Tag += 32
	}
	node.Tag += ClassToNum[node.Class]

	if pos >= len(data) {
		return nil, fmt.Errorf("数据不足，无法解析长度")
	}
	lengthByte := data[pos]
	pos++

	var contentLength int
	var lengthBytes int
	if (lengthByte & 0x80) == 0 {
		contentLength = int(lengthByte)
		lengthBytes = 1
	} else {
		lengthBytesCount := int(lengthByte & 0x7F)
		if lengthBytesCount == 0 || lengthBytesCount > 4 || pos+lengthBytesCount > len(data) {
			return nil, fmt.Errorf("长度字段格式错误")
		}
		for i := 0; i < lengthBytesCount; i++ {
			contentLength = (contentLength << 8) | int(data[pos])
			pos++
		}
		lengthBytes = 1 + lengthBytesCount
	}

	totalLength := 1 + lengthBytes + contentLength
	if pos+contentLength > len(data) {
		contentLength = len(data) - pos
		totalLength = pos + contentLength
	}
	node.FullBytes = data[:totalLength]
	node.Content = data[pos : pos+contentLength]
	node.Length = totalLength
	return &node, nil
}

func parseIA5StringManually(data []byte) (*ManualASN1Node, error) {
	return parseASN1Manually(data)
}
