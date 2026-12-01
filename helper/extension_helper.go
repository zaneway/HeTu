package helper

import (
	"HeTu/util"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
	"unicode/utf16"
)

// ExtensionInterpretationStatus 扩展解释状态
type ExtensionInterpretationStatus string

const (
	ExtensionInterpreted ExtensionInterpretationStatus = "interpreted"
	ExtensionRawOnly     ExtensionInterpretationStatus = "rawOnly"
	ExtensionMalformed   ExtensionInterpretationStatus = "malformed"
)

// ExtensionDetail 单个证书扩展的结构化解释结果
type ExtensionDetail struct {
	ID               string
	OID              string
	ChineseName      string
	EnglishName      string
	Critical         bool
	IsPublicStandard bool
	Status           ExtensionInterpretationStatus
	Summary          string
	FormattedText    string
	RawValue         []byte
}

// tlvNode 宽松 DER/BER TLV 节点（用于兼容非严格字符串、隐式标签及大整数）
type tlvNode struct {
	Class       int
	Tag         int
	Constructed bool
	Content     []byte
	FullBytes   []byte
	Children    []tlvNode
}

// parseTLV 宽松解析单个 TLV 节点，并在 Constructed 时递归解析直接子节点
func parseTLV(data []byte) (node tlvNode, rest []byte, err error) {
	if len(data) < 2 {
		return node, nil, fmt.Errorf("TLV 数据不足")
	}
	pos := 0
	b0 := data[pos]
	pos++

	node.Class = int((b0 >> 6) & 0x03)
	node.Constructed = (b0 & 0x20) != 0
	tag := int(b0 & 0x1F)
	if tag == 0x1F {
		tag = 0
		for i := 0; i < 5; i++ {
			if pos >= len(data) {
				return node, nil, fmt.Errorf("长格式 Tag 截断")
			}
			tb := data[pos]
			pos++
			tag = (tag << 7) | int(tb&0x7F)
			if tb&0x80 == 0 {
				break
			}
		}
	}
	node.Tag = tag

	if pos >= len(data) {
		return node, nil, fmt.Errorf("缺少长度字节")
	}
	lb := data[pos]
	pos++

	if lb == 0x80 {
		// BER 不定长编码：仅允许 Constructed 节点，直到遇到 0x00 0x00 (EOC)
		if !node.Constructed {
			return node, nil, fmt.Errorf("原始类型不支持不定长编码")
		}
		startContent := pos
		for pos+1 < len(data) {
			if data[pos] == 0x00 && data[pos+1] == 0x00 {
				node.Content = data[startContent:pos]
				node.FullBytes = data[:pos+2]
				return node, data[pos+2:], nil
			}
			child, rem, childErr := parseTLV(data[pos:])
			if childErr != nil {
				return node, nil, childErr
			}
			node.Children = append(node.Children, child)
			pos = len(data) - len(rem)
		}
		return node, nil, fmt.Errorf("不定长编码缺少 EOC 结束标记")
	}

	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		numBytes := int(lb & 0x7F)
		if numBytes == 0 || numBytes > 4 || pos+numBytes > len(data) {
			return node, nil, fmt.Errorf("非法的长度字段")
		}
		for i := 0; i < numBytes; i++ {
			length = (length << 8) | int(data[pos])
			pos++
		}
	}

	if length < 0 || pos+length > len(data) {
		return node, nil, fmt.Errorf("内容长度超出边界")
	}

	node.Content = data[pos : pos+length]
	node.FullBytes = data[:pos+length]
	rest = data[pos+length:]

	if node.Constructed {
		sub := node.Content
		for len(sub) > 0 {
			child, rem, childErr := parseTLV(sub)
			if childErr != nil {
				// 若隐式标签内部并非有效子 TLV，保留空 Children 与原始 Content
				node.Children = nil
				break
			}
			node.Children = append(node.Children, child)
			sub = rem
		}
	}
	return node, rest, nil
}

func parseExactTLV(data []byte) (tlvNode, error) {
	node, rest, err := parseTLV(data)
	if err != nil {
		return tlvNode{}, err
	}
	if len(rest) != 0 {
		return tlvNode{}, fmt.Errorf("存在多余尾随字节 (%d 字节)", len(rest))
	}
	return node, nil
}

// decodeDottedOID 从原始 OID 内容字节（不含 Tag/Length）解析点分十进制字符串
func decodeDottedOID(content []byte) (string, bool) {
	if len(content) == 0 || content[0]&0x80 != 0 {
		return "", false
	}
	var arcs []uint64
	first := uint64(content[0])
	if first >= 80 {
		arcs = append(arcs, 2, first-80)
	} else {
		arcs = append(arcs, first/40, first%40)
	}

	var val uint64
	inProgress := false
	for _, b := range content[1:] {
		val = (val << 7) | uint64(b&0x7F)
		inProgress = (b & 0x80) != 0
		if !inProgress {
			arcs = append(arcs, val)
			val = 0
		}
	}
	if inProgress {
		return "", false
	}
	parts := make([]string, len(arcs))
	for i, a := range arcs {
		parts[i] = fmt.Sprintf("%d", a)
	}
	return strings.Join(parts, "."), true
}

// decodeASN1StringValue 解码常见 ASN.1 字符串类型（兼容 UTF8、Printable、IA5、Teletext、BMP、Universal）
func decodeASN1StringValue(node tlvNode) (string, bool) {
	if node.Class != 0 || node.Constructed {
		return "", false
	}
	b := node.Content
	switch node.Tag {
	case 12, 18, 19, 22, 26, 27: // UTF8, Numeric, Printable, IA5, Visible, General
		return string(b), true
	case 20: // TeletexString / T61String (按 Latin-1 兼容解码；若本身是合法 UTF-8 则保留 UTF-8)
		if isUTF8ValidBytes(b) {
			return string(b), true
		}
		runes := make([]rune, len(b))
		for i, c := range b {
			runes[i] = rune(c)
		}
		return string(runes), true
	case 30: // BMPString (UTF-16BE)
		if len(b)%2 != 0 {
			return "", false
		}
		u16 := make([]uint16, len(b)/2)
		for i := 0; i < len(u16); i++ {
			u16[i] = binary.BigEndian.Uint16(b[i*2 : i*2+2])
		}
		return string(utf16.Decode(u16)), true
	case 28: // UniversalString (UTF-32BE)
		if len(b)%4 != 0 {
			return "", false
		}
		runes := make([]rune, len(b)/4)
		for i := 0; i < len(runes); i++ {
			runes[i] = rune(binary.BigEndian.Uint32(b[i*4 : i*4+4]))
		}
		return string(runes), true
	default:
		return "", false
	}
}

func isUTF8ValidBytes(b []byte) bool {
	for i := 0; i < len(b); {
		if b[i] < 0x80 {
			i++
			continue
		}
		if b[i] >= 0xC2 && b[i] <= 0xDF && i+1 < len(b) && (b[i+1]&0xC0) == 0x80 {
			i += 2
			continue
		}
		if b[i] >= 0xE0 && b[i] <= 0xEF && i+2 < len(b) && (b[i+1]&0xC0) == 0x80 && (b[i+2]&0xC0) == 0x80 {
			i += 3
			continue
		}
		if b[i] >= 0xF0 && b[i] <= 0xF4 && i+3 < len(b) && (b[i+1]&0xC0) == 0x80 && (b[i+2]&0xC0) == 0x80 && (b[i+3]&0xC0) == 0x80 {
			i += 4
			continue
		}
		return false
	}
	return true
}

// DecodeDistinguishedName 宽松解析 X.509 Name (RDNSequence)，保留 RDN 顺序与多值属性
func DecodeDistinguishedName(der []byte) (string, error) {
	root, err := parseExactTLV(der)
	if err != nil {
		return "", err
	}
	return decodeDNNode(root)
}

func decodeDNNode(root tlvNode) (string, error) {
	if root.Class != 0 || root.Tag != 16 || !root.Constructed {
		return "", fmt.Errorf("Name 不是 SEQUENCE 结构")
	}
	var rdnStrings []string
	for _, rdn := range root.Children {
		if rdn.Class != 0 || rdn.Tag != 17 || !rdn.Constructed {
			return "", fmt.Errorf("RDN 不是 SET 结构")
		}
		var attrStrings []string
		for _, atv := range rdn.Children {
			if !atv.Constructed || len(atv.Children) < 2 {
				return "", fmt.Errorf("AttributeTypeAndValue 结构非法")
			}
			oidNode := atv.Children[0]
			if oidNode.Class != 0 || oidNode.Tag != 6 {
				return "", fmt.Errorf("属性缺少 OID")
			}
			oidStr, ok := decodeDottedOID(oidNode.Content)
			if !ok {
				return "", fmt.Errorf("属性 OID 编码非法")
			}
			shortName, hasShort := DNAttributeShortNames[oidStr]
			if !hasShort {
				shortName = oidStr
			}
			valStr, ok := decodeASN1StringValue(atv.Children[1])
			if !ok {
				valStr = "#" + strings.ToUpper(hex.EncodeToString(atv.Children[1].FullBytes))
			}
			attrStrings = append(attrStrings, fmt.Sprintf("%s=%s", shortName, valStr))
		}
		rdnStrings = append(rdnStrings, strings.Join(attrStrings, "+"))
	}
	return strings.Join(rdnStrings, ", "), nil
}

// FormatHexBlock 按 Windows / certglass 风格格式化每行 16 字节（两组 8 字节）十六进制块，可选可打印 ASCII 列
func FormatHexBlock(data []byte, asciiColumn bool) string {
	if len(data) == 0 {
		return ""
	}
	var lines []string
	for index := 0; index < len(data); index += 16 {
		end := index + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[index:end]
		firstLen := len(chunk)
		if firstLen > 8 {
			firstLen = 8
		}
		first := spaceHex(chunk[:firstLen])
		line := first
		if len(chunk) > 8 {
			second := spaceHex(chunk[8:])
			line = first + "  " + second
		}
		if asciiColumn {
			// 对齐十六进制列宽度（8字节=23字符，16字节=48字符）
			if len(line) < 48 {
				line += strings.Repeat(" ", 48-len(line))
			}
			var ascii strings.Builder
			for _, b := range chunk {
				if b >= 0x20 && b <= 0x7E {
					ascii.WriteByte(b)
				} else {
					ascii.WriteByte('.')
				}
			}
			line += "  " + ascii.String()
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// FormatHexBlockPreview 格式化十六进制预览块（超过 maxBytes 时只格式化前 maxBytes 字节以保证 UI 流畅，完整字节仍由复制按钮提供）
func FormatHexBlockPreview(data []byte, maxBytes int, asciiColumn bool) string {
	if maxBytes <= 0 || len(data) <= maxBytes {
		return FormatHexBlock(data, asciiColumn)
	}
	return FormatHexBlock(data[:maxBytes], asciiColumn) +
		fmt.Sprintf("\n... (已预览前 %d / 共 %d 字节，点击「复制原始Hex」可复制完整数据)", maxBytes, len(data))
}

func spaceHex(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	parts := make([]string, len(data))
	for i, b := range data {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, " ")
}

// DecodeCertificateExtensions 批量解码证书扩展列表，保持出现顺序稳定
func DecodeCertificateExtensions(extensions []pkix.Extension) []ExtensionDetail {
	details := make([]ExtensionDetail, 0, len(extensions))
	for i, ext := range extensions {
		details = append(details, DecodeSingleExtension(ext, i))
	}
	return details
}

// DecodeSingleExtension 解码单个 RFC 5280 扩展；未知或编码异常时安全回退并保留原始字节
func DecodeSingleExtension(ext pkix.Extension, occurrence int) ExtensionDetail {
	oidStr := ext.Id.String()
	id := fmt.Sprintf("%s#%d", oidStr, occurrence)
	names, knownName := ExtensionOIDNames[oidStr]
	if !knownName {
		names = BilingualName{Chinese: "未知扩展", English: "Unknown Extension"}
	}
	base := ExtensionDetail{
		ID:               id,
		OID:              oidStr,
		ChineseName:      names.Chinese,
		EnglishName:      names.English,
		Critical:         ext.Critical,
		IsPublicStandard: IsPublicStandardExtension(oidStr),
		RawValue:         ext.Value,
	}

	switch oidStr {
	case "2.5.29.19":
		return decodeBasicConstraintsExt(base)
	case "2.5.29.15":
		return decodeKeyUsageExt(base)
	case "2.5.29.37":
		return decodeExtendedKeyUsageExt(base)
	case "2.5.29.17":
		return decodeGeneralNamesExt(base, false)
	case "2.5.29.18":
		return decodeGeneralNamesExt(base, true)
	case "2.5.29.14":
		return decodeSubjectKeyIdentifierExt(base)
	case "2.5.29.35":
		return decodeAuthorityKeyIdentifierExt(base)
	case "2.5.29.31":
		return decodeCRLDistributionPointsExt(base)
	case "1.3.6.1.5.5.7.1.1":
		return decodeAuthorityInfoAccessExt(base)
	case "2.5.29.32":
		return decodeCertificatePoliciesExt(base)
	case "2.5.29.30":
		return decodeNameConstraintsExt(base)
	case "2.5.29.9":
		return decodeSubjectDirectoryAttributesExt(base)
	case "1.2.156.112562.2.3.2.4", "2.16.840.1.114027.80.6.1":
		return decodeDeltaCertificateDescriptorExt(base, 0)
	default:
		base.Status = ExtensionRawOnly
		base.Summary = fmt.Sprintf("原始值（%d 字节），应用未实现语义解释。", len(ext.Value))
		var sb strings.Builder
		sb.WriteString(base.Summary + "\n")
		if summaryTree := buildBoundedASN1Summary(ext.Value); summaryTree != "" {
			sb.WriteString("\nDER 结构摘要:\n" + summaryTree + "\n")
		}
		sb.WriteString("\n原始十六进制:\n" + FormatHexBlockPreview(ext.Value, 512, true))
		base.FormattedText = sb.String()
		return base
	}
}

func markMalformedExt(base ExtensionDetail, reason string) ExtensionDetail {
	base.Status = ExtensionMalformed
	base.Summary = fmt.Sprintf("扩展编码异常：%s。", reason)
	var sb strings.Builder
	sb.WriteString(base.Summary + "\n")
	if summaryTree := buildBoundedASN1Summary(base.RawValue); summaryTree != "" {
		sb.WriteString("\nDER ASN.1 结构树:\n" + summaryTree + "\n")
	}
	sb.WriteString(fmt.Sprintf("\n原始十六进制（%d 字节）:\n%s", len(base.RawValue), FormatHexBlockPreview(base.RawValue, 512, true)))
	base.FormattedText = sb.String()
	return base
}

// 2.5.29.19 Basic Constraints
func decodeBasicConstraintsExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE 结构")
	}
	idx := 0
	isCA := false
	var hasPathLen bool
	var pathLen int64

	if idx < len(node.Children) && node.Children[idx].Class == 0 && node.Children[idx].Tag == 1 {
		if len(node.Children[idx].Content) > 0 && node.Children[idx].Content[0] != 0 {
			isCA = true
		}
		idx++
	}
	if idx < len(node.Children) && node.Children[idx].Class == 0 && node.Children[idx].Tag == 2 {
		val := new(big.Int).SetBytes(node.Children[idx].Content)
		hasPathLen = true
		pathLen = val.Int64()
	}

	var lines []string
	if isCA {
		lines = append(lines, "是否证书颁发机构（cA）：是（CA 证书）")
		if hasPathLen {
			lines = append(lines, fmt.Sprintf("路径长度限制（pathLenConstraint）：%d", pathLen))
			if pathLen == 0 {
				base.Summary = "CA 证书，只能签发终端实体证书。"
			} else {
				base.Summary = fmt.Sprintf("CA 证书，路径长度限制 %d。", pathLen)
			}
		} else {
			base.Summary = "CA 证书，未声明路径长度限制。"
		}
	} else {
		lines = append(lines, "是否证书颁发机构（cA）：否（终端实体证书）")
		if hasPathLen {
			lines = append(lines, fmt.Sprintf("路径长度限制（pathLenConstraint）：%d", pathLen))
		}
		base.Summary = "非 CA 证书（终端实体）。"
	}

	base.Status = ExtensionInterpreted
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// 2.5.29.15 Key Usage
func decodeKeyUsageExt(base ExtensionDetail) ExtensionDetail {
	var bs asn1.BitString
	rest, err := asn1.Unmarshal(base.RawValue, &bs)
	if err != nil || len(rest) != 0 {
		return markMalformedExt(base, "不是合法的 BIT STRING 结构")
	}

	bitsDef := []struct {
		bit     int
		chinese string
		english string
		desc    string
	}{
		{0, "数字签名", "digitalSignature", "用于验证签名或生成数字签名"},
		{1, "内容承诺（不可否认）", "nonRepudiation", "用于内容承诺场景"},
		{2, "密钥加密", "keyEncipherment", "用公钥加密或封装密钥"},
		{3, "数据加密", "dataEncipherment", "直接使用公钥加密数据"},
		{4, "密钥协商", "keyAgreement", "用于建立或协商共享密钥"},
		{5, "证书签名", "keyCertSign", "用于签发或签署下级证书"},
		{6, "CRL 签名", "cRLSign", "用于签署证书吊销列表"},
		{7, "仅加密", "encipherOnly", "仅在密钥协商语境下表示加密方向"},
		{8, "仅解密", "decipherOnly", "仅在密钥协商语境下表示解密方向"},
	}

	var setNames []string
	var setLines []string
	for _, entry := range bitsDef {
		if bs.At(entry.bit) != 0 {
			setNames = append(setNames, fmt.Sprintf("%s (%s)", entry.chinese, entry.english))
			setLines = append(setLines, fmt.Sprintf("  - [bit %d] %s (%s)：%s", entry.bit, entry.chinese, entry.english, entry.desc))
		}
	}

	if len(setNames) == 0 {
		base.Summary = "未声明任何密钥用途。"
	} else {
		base.Summary = strings.Join(setNames, "、")
	}

	unusedBits := len(bs.Bytes)*8 - bs.BitLength
	var sb strings.Builder
	sb.WriteString("已启用用途:\n")
	if len(setLines) > 0 {
		sb.WriteString(strings.Join(setLines, "\n") + "\n")
	} else {
		sb.WriteString("  （无）\n")
	}
	sb.WriteString(fmt.Sprintf("原始编码：共 %d 个有效位，末尾未使用 %d 位（%s）", bs.BitLength, unusedBits, spaceHex(bs.Bytes)))

	base.Status = ExtensionInterpreted
	base.FormattedText = sb.String()
	return base
}

// 2.5.29.37 Extended Key Usage
func decodeExtendedKeyUsageExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE OF OBJECT IDENTIFIER 结构")
	}
	var summaryParts []string
	var lines []string
	for i, child := range node.Children {
		if child.Class != 0 || child.Tag != 6 {
			return markMalformedExt(base, fmt.Sprintf("第 %d 项不是 OBJECT IDENTIFIER", i+1))
		}
		oidStr, ok := decodeDottedOID(child.Content)
		if !ok {
			return markMalformedExt(base, fmt.Sprintf("第 %d 项 OID 编码非法", i+1))
		}
		if names, exists := ExtendedKeyUsageOIDNames[oidStr]; exists {
			summaryParts = append(summaryParts, fmt.Sprintf("%s（%s）", names.Chinese, names.English))
			lines = append(lines, fmt.Sprintf("  [%d] %s（%s）: %s", i+1, names.Chinese, names.English, oidStr))
		} else {
			summaryParts = append(summaryParts, oidStr)
			lines = append(lines, fmt.Sprintf("  [%d] 未注册用途: %s", i+1, oidStr))
		}
	}
	if len(summaryParts) == 0 {
		base.Summary = "未声明任何扩展密钥用途。"
		base.FormattedText = base.Summary
	} else {
		base.Summary = strings.Join(summaryParts, "、")
		base.FormattedText = strings.Join(lines, "\n")
	}
	base.Status = ExtensionInterpreted
	return base
}

// GeneralName 解析项
type generalNameParsed struct {
	TypeChinese string
	TypeEnglish string
	Display     string
}

func parseGeneralNameNode(node tlvNode) (generalNameParsed, bool) {
	if node.Class != 2 { // context-specific
		return generalNameParsed{}, false
	}
	switch node.Tag {
	case 0: // otherName [0] SEQUENCE { type-id OID, value [0] EXPLICIT ANY }
		typeOID := "未知"
		if len(node.Children) > 0 && node.Children[0].Class == 0 && node.Children[0].Tag == 6 {
			if oid, ok := decodeDottedOID(node.Children[0].Content); ok {
				typeOID = oid
			}
		}
		return generalNameParsed{
			TypeChinese: "其他名称",
			TypeEnglish: "otherName",
			Display:     fmt.Sprintf("type-id=%s（原始 %d 字节）", typeOID, len(node.FullBytes)),
		}, true
	case 1: // rfc822Name
		return generalNameParsed{TypeChinese: "电子邮件", TypeEnglish: "rfc822Name", Display: string(node.Content)}, true
	case 2: // dNSName
		return generalNameParsed{TypeChinese: "DNS 名称", TypeEnglish: "dNSName", Display: string(node.Content)}, true
	case 4: // directoryName [4] EXPLICIT Name
		if len(node.Children) > 0 {
			if dn, err := decodeDNNode(node.Children[0]); err == nil {
				return generalNameParsed{TypeChinese: "目录名称", TypeEnglish: "directoryName", Display: dn}, true
			}
		}
		return generalNameParsed{TypeChinese: "目录名称", TypeEnglish: "directoryName", Display: spaceHex(node.Content)}, true
	case 6: // uniformResourceIdentifier
		return generalNameParsed{TypeChinese: "URI", TypeEnglish: "uniformResourceIdentifier", Display: string(node.Content)}, true
	case 7: // iPAddress
		var ipText string
		if len(node.Content) == 4 || len(node.Content) == 16 {
			ipText = net.IP(node.Content).String()
		} else {
			ipText = hex.EncodeToString(node.Content)
		}
		return generalNameParsed{
			TypeChinese: "IP 地址",
			TypeEnglish: "iPAddress",
			Display:     fmt.Sprintf("%s（原始 %s）", ipText, hex.EncodeToString(node.Content)),
		}, true
	case 8: // registeredID (IMPLICIT OID)
		if oid, ok := decodeDottedOID(node.Content); ok {
			return generalNameParsed{TypeChinese: "注册 ID", TypeEnglish: "registeredID", Display: oid}, true
		}
		return generalNameParsed{}, false
	default:
		return generalNameParsed{}, false
	}
}

// 2.5.29.17 SAN / 2.5.29.18 IAN
func decodeGeneralNamesExt(base ExtensionDetail, isIssuer bool) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 GeneralNames SEQUENCE 结构")
	}
	var lines []string
	var previews []string
	for i, child := range node.Children {
		if gn, ok := parseGeneralNameNode(child); ok {
			lines = append(lines, fmt.Sprintf("  [%d] %s (%s): %s", i+1, gn.TypeChinese, gn.TypeEnglish, gn.Display))
			if len(previews) < 3 {
				previews = append(previews, fmt.Sprintf("%s=%s", gn.TypeChinese, gn.Display))
			}
		} else {
			lines = append(lines, fmt.Sprintf("  [%d] 未识别 GeneralName [Tag %d]: %s", i+1, child.Tag, spaceHex(child.FullBytes)))
		}
	}
	prefix := ""
	if isIssuer {
		prefix = "颁发者备用名称："
	}
	if len(previews) == 0 {
		base.Summary = prefix + "未包含可识别的名称项。"
	} else {
		suffix := ""
		if len(node.Children) > len(previews) {
			suffix = fmt.Sprintf(" 等共 %d 项", len(node.Children))
		}
		base.Summary = prefix + strings.Join(previews, "；") + suffix
	}
	base.Status = ExtensionInterpreted
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// 2.5.29.14 Subject Key Identifier
func decodeSubjectKeyIdentifierExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 4 || node.Constructed {
		return markMalformedExt(base, "不是 OCTET STRING 结构")
	}
	formatted := spaceHex(node.Content)
	base.Status = ExtensionInterpreted
	base.Summary = fmt.Sprintf("%d 字节标识符：%s", len(node.Content), formatted)
	base.FormattedText = fmt.Sprintf("密钥标识符 (%d 字节):\n  %s\n连续 Hex:\n  %s",
		len(node.Content), formatted, hex.EncodeToString(node.Content))
	return base
}

// 2.5.29.35 Authority Key Identifier
func decodeAuthorityKeyIdentifierExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE 结构")
	}
	var lines []string
	var summaries []string
	for _, child := range node.Children {
		if child.Class != 2 {
			return markMalformedExt(base, "出现非上下文标签字段")
		}
		switch child.Tag {
		case 0: // keyIdentifier [0] IMPLICIT KeyIdentifier
			idHex := spaceHex(child.Content)
			lines = append(lines, fmt.Sprintf("密钥标识符 (keyIdentifier, %d 字节):\n  %s\n连续 Hex:\n  %s",
				len(child.Content), idHex, hex.EncodeToString(child.Content)))
			summaries = append(summaries, "keyIdentifier "+idHex)
		case 1: // authorityCertIssuer [1] IMPLICIT GeneralNames
			var issuerParts []string
			for _, gnNode := range child.Children {
				if gn, ok := parseGeneralNameNode(gnNode); ok {
					issuerParts = append(issuerParts, fmt.Sprintf("%s: %s", gn.TypeChinese, gn.Display))
				}
			}
			issuerText := strings.Join(issuerParts, "；")
			if issuerText == "" {
				issuerText = spaceHex(child.Content)
			}
			lines = append(lines, "颁发者名称 (authorityCertIssuer): "+issuerText)
			summaries = append(summaries, "颁发者 "+issuerText)
		case 2: // authorityCertSerialNumber [2] IMPLICIT CertificateSerialNumber
			snHex := hex.EncodeToString(child.Content)
			lines = append(lines, "颁发者证书序列号 (authorityCertSerialNumber): "+snHex)
			summaries = append(summaries, "序列号 "+snHex)
		default:
			lines = append(lines, fmt.Sprintf("未知字段 [Tag %d]: %s", child.Tag, spaceHex(child.Content)))
		}
	}
	base.Status = ExtensionInterpreted
	base.Summary = strings.Join(summaries, "；")
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// 2.5.29.31 CRL Distribution Points (兼容 RFC 5280 IMPLICIT GeneralNames 及冗余 SEQUENCE 包裹)
func decodeCRLDistributionPointsExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE OF DistributionPoint 结构")
	}

	crlReasonBits := []struct {
		bit  int
		name string
	}{
		{0, "密钥泄露 (keyCompromise)"},
		{1, "CA 泄露 (cACompromise)"},
		{2, "从属关系变更 (affiliationChanged)"},
		{3, "已被替代 (superseded)"},
		{4, "停止运营 (cessationOfOperation)"},
		{5, "证书冻结 (certificateHold)"},
		{6, "特权撤销 (privilegeWithdrawn)"},
		{7, "AA 泄露 (aACompromise)"},
	}

	var lines []string
	uriCount := 0
	for dpIdx, dp := range node.Children {
		if !dp.Constructed {
			return markMalformedExt(base, fmt.Sprintf("第 %d 个分发点不是 SEQUENCE 结构", dpIdx+1))
		}
		lines = append(lines, fmt.Sprintf("[%d] CRL 分发点:", dpIdx+1))
		for _, field := range dp.Children {
			if field.Class != 2 {
				continue
			}
			switch field.Tag {
			case 0, 2: // distributionPoint [0] EXPLICIT / cRLIssuer [2] IMPLICIT
				label := "分发点名称"
				if field.Tag == 2 {
					label = "CRL 颁发者"
				}
				entries := field.Children
				if field.Tag == 0 && len(field.Children) > 0 {
					choice := field.Children[0]
					if choice.Class == 2 && choice.Tag == 0 {
						entries = choice.Children
						// 兼容部分编码器在 IMPLICIT GeneralNames 外多包一层通用 SEQUENCE
						if len(entries) == 1 && entries[0].Class == 0 && entries[0].Tag == 16 {
							entries = entries[0].Children
						}
					} else if choice.Class == 2 && choice.Tag == 1 {
						lines = append(lines, fmt.Sprintf("    %s (相对名称): %s", label, spaceHex(choice.Content)))
						continue
					}
				}
				for _, entry := range entries {
					if gn, ok := parseGeneralNameNode(entry); ok {
						if gn.TypeEnglish == "uniformResourceIdentifier" && field.Tag == 0 {
							uriCount++
						}
						lines = append(lines, fmt.Sprintf("    %s - %s: %s", label, gn.TypeChinese, gn.Display))
					}
				}
			case 1: // reasons [1] IMPLICIT ReasonFlags (BIT STRING content)
				if len(field.Content) > 1 {
					rawBits := field.Content[1:]
					var reasons []string
					for _, rb := range crlReasonBits {
						byteIdx := rb.bit / 8
						if byteIdx < len(rawBits) && (rawBits[byteIdx]&(1<<uint(7-rb.bit%8))) != 0 {
							reasons = append(reasons, rb.name)
						}
					}
					if len(reasons) > 0 {
						lines = append(lines, "    吊销原因范围: "+strings.Join(reasons, "、"))
					}
				}
			}
		}
	}

	if uriCount > 0 {
		base.Summary = fmt.Sprintf("共 %d 个分发点、%d 个 URI（仅本地展示，不会联网访问）。", len(node.Children), uriCount)
	} else {
		base.Summary = fmt.Sprintf("共 %d 个分发点。", len(node.Children))
	}
	base.Status = ExtensionInterpreted
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// 1.3.6.1.5.5.7.1.1 Authority Information Access
func decodeAuthorityInfoAccessExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE OF AccessDescription 结构")
	}
	var lines []string
	var methods []string
	for i, access := range node.Children {
		if !access.Constructed || len(access.Children) < 2 {
			return markMalformedExt(base, fmt.Sprintf("第 %d 项不是 AccessDescription 结构", i+1))
		}
		oidNode := access.Children[0]
		if oidNode.Class != 0 || oidNode.Tag != 6 {
			return markMalformedExt(base, fmt.Sprintf("第 %d 项缺少访问方法 OID", i+1))
		}
		methodOID, ok := decodeDottedOID(oidNode.Content)
		if !ok {
			return markMalformedExt(base, fmt.Sprintf("第 %d 项访问方法 OID 非法", i+1))
		}
		methodName, known := AccessMethodOIDNames[methodOID]
		methodDisplay := methodOID
		if known {
			methodDisplay = fmt.Sprintf("%s (%s, %s)", methodName.Chinese, methodName.English, methodOID)
			methods = append(methods, methodName.English)
		} else {
			methods = append(methods, methodOID)
		}

		locDisplay := spaceHex(access.Children[1].FullBytes)
		if gn, ok := parseGeneralNameNode(access.Children[1]); ok {
			locDisplay = fmt.Sprintf("[%s] %s", gn.TypeChinese, gn.Display)
		}
		lines = append(lines, fmt.Sprintf("[%d] 访问方法: %s\n    访问位置: %s", i+1, methodDisplay, locDisplay))
	}
	base.Status = ExtensionInterpreted
	base.Summary = fmt.Sprintf("访问项 (%d): %s（仅本地展示，不会联网访问）", len(lines), strings.Join(methods, "、"))
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// 2.5.29.32 Certificate Policies
func decodeCertificatePoliciesExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE OF PolicyInformation 结构")
	}
	var lines []string
	var policyOIDs []string
	for i, pol := range node.Children {
		if !pol.Constructed || len(pol.Children) < 1 || pol.Children[0].Class != 0 || pol.Children[0].Tag != 6 {
			return markMalformedExt(base, fmt.Sprintf("第 %d 个策略缺少策略 OID", i+1))
		}
		polOID, ok := decodeDottedOID(pol.Children[0].Content)
		if !ok {
			return markMalformedExt(base, fmt.Sprintf("第 %d 个策略 OID 编码非法", i+1))
		}
		policyOIDs = append(policyOIDs, polOID)
		lines = append(lines, fmt.Sprintf("[%d] 策略标识符 (Policy OID): %s", i+1, polOID))

		if len(pol.Children) > 1 && pol.Children[1].Constructed {
			for qIdx, qual := range pol.Children[1].Children {
				if !qual.Constructed || len(qual.Children) < 2 {
					continue
				}
				qOID, ok := decodeDottedOID(qual.Children[0].Content)
				if !ok {
					continue
				}
				qName, known := PolicyQualifierOIDNames[qOID]
				label := qOID
				if known {
					label = fmt.Sprintf("%s (%s)", qName.Chinese, qName.English)
				}
				valNode := qual.Children[1]
				valText := spaceHex(valNode.FullBytes)
				if qOID == "1.3.6.1.5.5.7.2.1" { // CPS URI
					if s, ok := decodeASN1StringValue(valNode); ok {
						valText = s
					}
				} else if qOID == "1.3.6.1.5.5.7.2.2" { // User Notice
					if notice := decodeUserNoticeNode(valNode); notice != "" {
						valText = notice
					}
				}
				lines = append(lines, fmt.Sprintf("    限定词 %d - %s: %s", qIdx+1, label, valText))
			}
		}
	}
	base.Status = ExtensionInterpreted
	base.Summary = fmt.Sprintf("共 %d 个证书策略：%s", len(policyOIDs), strings.Join(policyOIDs, "、"))
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

func decodeUserNoticeNode(node tlvNode) string {
	for _, child := range node.Children {
		if s, ok := decodeASN1StringValue(child); ok {
			return s
		}
		if child.Class == 2 && child.Tag == 1 && len(child.Children) > 0 {
			if s, ok := decodeASN1StringValue(child.Children[0]); ok {
				return s
			}
		}
	}
	return ""
}

// 2.5.29.30 Name Constraints
func decodeNameConstraintsExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE 结构")
	}
	parseSubtrees := func(subNode tlvNode) []string {
		entries := subNode.Children
		for len(entries) == 1 && entries[0].Class == 0 && entries[0].Tag == 16 &&
			len(entries[0].Children) > 0 && entries[0].Children[0].Class == 0 {
			entries = entries[0].Children
		}
		var out []string
		for _, subtree := range entries {
			if len(subtree.Children) > 0 {
				if gn, ok := parseGeneralNameNode(subtree.Children[0]); ok {
					out = append(out, fmt.Sprintf("%s: %s", gn.TypeChinese, gn.Display))
				}
			}
		}
		return out
	}

	var permitted, excluded []string
	for _, child := range node.Children {
		if child.Class != 2 {
			return markMalformedExt(base, "出现非上下文标签字段")
		}
		switch child.Tag {
		case 0:
			permitted = parseSubtrees(child)
		case 1:
			excluded = parseSubtrees(child)
		}
	}
	var lines []string
	if len(permitted) > 0 {
		lines = append(lines, "允许的名称子树 (permittedSubtrees):")
		for _, p := range permitted {
			lines = append(lines, "  - "+p)
		}
	}
	if len(excluded) > 0 {
		lines = append(lines, "排除的名称子树 (excludedSubtrees):")
		for _, e := range excluded {
			lines = append(lines, "  - "+e)
		}
	}
	if len(lines) == 0 {
		lines = append(lines, "未包含名称约束条目。")
	}
	base.Status = ExtensionInterpreted
	base.Summary = fmt.Sprintf("允许 %d 项、排除 %d 项。", len(permitted), len(excluded))
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// 2.5.29.9 Subject Directory Attributes
func decodeSubjectDirectoryAttributesExt(base ExtensionDetail) ExtensionDetail {
	node, err := parseExactTLV(base.RawValue)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return markMalformedExt(base, "不是 SEQUENCE OF Attribute 结构")
	}
	var lines []string
	for i, attr := range node.Children {
		if !attr.Constructed || len(attr.Children) < 2 {
			return markMalformedExt(base, fmt.Sprintf("第 %d 个目录属性结构非法", i+1))
		}
		oidStr, ok := decodeDottedOID(attr.Children[0].Content)
		if !ok {
			return markMalformedExt(base, fmt.Sprintf("第 %d 个目录属性 OID 非法", i+1))
		}
		var vals []string
		for _, v := range attr.Children[1].Children {
			if s, ok := decodeASN1StringValue(v); ok {
				vals = append(vals, s)
			} else {
				vals = append(vals, spaceHex(v.FullBytes))
			}
		}
		lines = append(lines, fmt.Sprintf("[%d] %s: %s", i+1, oidStr, strings.Join(vals, "；")))
	}
	base.Status = ExtensionInterpreted
	base.Summary = fmt.Sprintf("共 %d 个主体目录属性。", len(node.Children))
	base.FormattedText = strings.Join(lines, "\n")
	return base
}

// DeltaValidityInfo 增量证书有效期结构
type DeltaValidityInfo struct {
	NotBefore time.Time
	NotAfter  time.Time
}

// DeltaCertificateDescriptorInfo OID 1.2.156.112562.2.3.2.4 对应的 DeltaCertificateDescriptor 解析结果
type DeltaCertificateDescriptorInfo struct {
	SerialNumber       *big.Int
	SerialNumberBytes  []byte
	SerialNumberHex    string
	SignatureAlgorithm *AlgorithmInfo     // [0] IMPLICIT AlgorithmIdentifier OPTIONAL
	Issuer             *string            // [1] IMPLICIT Name OPTIONAL
	Validity           *DeltaValidityInfo // [2] IMPLICIT Validity OPTIONAL
	Subject            *string            // [3] IMPLICIT Name OPTIONAL
	PublicKeyAlgorithm AlgorithmInfo      // subjectPublicKeyInfo.algorithm
	PublicKey          PublicKeyDetails   // subjectPublicKeyInfo
	Extensions         []pkix.Extension   // [4] IMPLICIT Extensions OPTIONAL
	ExtensionDetails   []ExtensionDetail
	SignatureBytes     []byte // signatureValue BIT STRING
}

// ParseDeltaCertificateDescriptor 按照 ASN.1 DeltaCertificateDescriptor 语法解析二进制值
//
//	DeltaCertificateDescriptor ::= SEQUENCE {
//	  serialNumber          CertificateSerialNumber,
//	  signature             [0] IMPLICIT AlgorithmIdentifier OPTIONAL,
//	  issuer                [1] IMPLICIT Name OPTIONAL,
//	  validity              [2] IMPLICIT Validity OPTIONAL,
//	  subject               [3] IMPLICIT Name OPTIONAL,
//	  subjectPublicKeyInfo  SubjectPublicKeyInfo,
//	  extensions            [4] IMPLICIT Extensions OPTIONAL,
//	  signatureValue        BIT STRING
//	}
func ParseDeltaCertificateDescriptor(der []byte) (*DeltaCertificateDescriptorInfo, error) {
	return parseDeltaCertificateDescriptorWithDepth(der, 0)
}

func parseDeltaCertificateDescriptorWithDepth(der []byte, depth int) (*DeltaCertificateDescriptorInfo, error) {
	if len(der) == 0 {
		return nil, fmt.Errorf("DeltaCertificateDescriptor 数据为空")
	}
	node, err := parseExactTLV(der)
	if err != nil {
		return nil, fmt.Errorf("DER 结构解析失败: %w", err)
	}
	// 兼容可能存在的额外一层 OCTET STRING 封装
	if node.Class == 0 && node.Tag == 4 && !node.Constructed && len(node.Content) > 0 {
		if inner, innerErr := parseExactTLV(node.Content); innerErr == nil && inner.Class == 0 && inner.Tag == 16 {
			node = inner
		}
	}

	if node.Class != 0 || node.Tag != 16 || !node.Constructed {
		return nil, fmt.Errorf("外层不是 SEQUENCE 结构")
	}
	children := node.Children
	if len(children) < 3 {
		return nil, fmt.Errorf("字段数量不足（至少需要 serialNumber、subjectPublicKeyInfo、signatureValue，实际 %d 项）", len(children))
	}

	out := &DeltaCertificateDescriptorInfo{}
	cursor := 0

	// 1. serialNumber CertificateSerialNumber (INTEGER)
	serialNode := children[cursor]
	if serialNode.Class != 0 || serialNode.Tag != 2 || serialNode.Constructed {
		return nil, fmt.Errorf("serialNumber 不是 INTEGER 类型 (Class=%d, Tag=%d)", serialNode.Class, serialNode.Tag)
	}
	out.SerialNumberBytes = trimLeadingZeroForPositiveSerial(serialNode.Content)
	out.SerialNumber = new(big.Int).SetBytes(out.SerialNumberBytes)
	out.SerialNumberHex = hex.EncodeToString(out.SerialNumberBytes)
	cursor++

	// 2. signature [0] IMPLICIT AlgorithmIdentifier OPTIONAL
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].Tag == 0 {
		sigAlg, algErr := parseImplicitOrExplicitAlgorithmIdentifier(children[cursor])
		if algErr != nil {
			return nil, fmt.Errorf("解析 signature [0] AlgorithmIdentifier 失败: %w", algErr)
		}
		out.SignatureAlgorithm = &sigAlg
		cursor++
	}

	// 3. issuer [1] IMPLICIT Name OPTIONAL (同时兼容直接替换 RDNSequence 与 X.680 CHOICE 显式包裹两种编码)
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].Tag == 1 {
		issuerStr, dnErr := decodeContextTaggedNameNode(children[cursor])
		if dnErr != nil {
			return nil, fmt.Errorf("解析 issuer [1] Name 失败: %w", dnErr)
		}
		out.Issuer = &issuerStr
		cursor++
	}

	// 4. validity [2] IMPLICIT Validity OPTIONAL
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].Tag == 2 {
		nb, na, valErr := parseContextTaggedValidityNode(children[cursor])
		if valErr != nil {
			return nil, fmt.Errorf("解析 validity [2] Validity 失败: %w", valErr)
		}
		out.Validity = &DeltaValidityInfo{NotBefore: nb, NotAfter: na}
		cursor++
	}

	// 5. subject [3] IMPLICIT Name OPTIONAL
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].Tag == 3 {
		subjectStr, dnErr := decodeContextTaggedNameNode(children[cursor])
		if dnErr != nil {
			return nil, fmt.Errorf("解析 subject [3] Name 失败: %w", dnErr)
		}
		out.Subject = &subjectStr
		cursor++
	}

	// 6. subjectPublicKeyInfo SubjectPublicKeyInfo (SEQUENCE { algorithm, subjectPublicKey })
	if cursor >= len(children) {
		return nil, fmt.Errorf("缺少必选字段 subjectPublicKeyInfo")
	}
	spkiNode := children[cursor]
	if spkiNode.Class != 0 || spkiNode.Tag != 16 || !spkiNode.Constructed || len(spkiNode.Children) < 2 {
		return nil, fmt.Errorf("subjectPublicKeyInfo 不是合法的 SEQUENCE 结构 (Class=%d, Tag=%d)", spkiNode.Class, spkiNode.Tag)
	}
	pubAlg, err := parseAlgorithmIdentifierNode(spkiNode.Children[0])
	if err != nil {
		return nil, fmt.Errorf("解析 subjectPublicKeyInfo.algorithm 失败: %w", err)
	}
	pubKeyBytes, err := parseBitStringContent(spkiNode.Children[1])
	if err != nil {
		return nil, fmt.Errorf("解析 subjectPublicKeyInfo.subjectPublicKey 失败: %w", err)
	}
	out.PublicKeyAlgorithm = pubAlg
	out.PublicKey = DescribePublicKey(pubAlg, spkiNode.FullBytes, pubKeyBytes)
	cursor++

	// 7. extensions [4] IMPLICIT Extensions OPTIONAL
	if cursor < len(children) && children[cursor].Class == 2 && children[cursor].Tag == 4 {
		exts, extErr := parseContextTaggedExtensionsNode(children[cursor])
		if extErr != nil {
			return nil, fmt.Errorf("解析 extensions [4] Extensions 失败: %w", extErr)
		}
		out.Extensions = exts
		for i, ext := range exts {
			oidStr := ext.Id.String()
			if (oidStr == "1.2.156.112562.2.3.2.4" || oidStr == "2.16.840.1.114027.80.6.1") && depth >= 2 {
				out.ExtensionDetails = append(out.ExtensionDetails, ExtensionDetail{
					ID:          fmt.Sprintf("%s#%d", oidStr, i),
					OID:         oidStr,
					ChineseName: "增量证书描述符",
					EnglishName: "DeltaCertificateDescriptor",
					Critical:    ext.Critical,
					Status:      ExtensionRawOnly,
					Summary:     fmt.Sprintf("嵌套增量证书描述符（%d 字节，已达递归上限）", len(ext.Value)),
					RawValue:    ext.Value,
				})
				continue
			}
			if oidStr == "1.2.156.112562.2.3.2.4" || oidStr == "2.16.840.1.114027.80.6.1" {
				names := ExtensionOIDNames[oidStr]
				nestedBase := ExtensionDetail{
					ID:          fmt.Sprintf("%s#%d", oidStr, i),
					OID:         oidStr,
					ChineseName: names.Chinese,
					EnglishName: names.English,
					Critical:    ext.Critical,
					RawValue:    ext.Value,
				}
				out.ExtensionDetails = append(out.ExtensionDetails, decodeDeltaCertificateDescriptorExt(nestedBase, depth+1))
			} else {
				out.ExtensionDetails = append(out.ExtensionDetails, DecodeSingleExtension(ext, i))
			}
		}
		cursor++
	}

	// 8. signatureValue BIT STRING
	if cursor >= len(children) {
		return nil, fmt.Errorf("缺少必选字段 signatureValue")
	}
	sigValNode := children[cursor]
	sigBytes, err := parseBitStringContent(sigValNode)
	if err != nil {
		return nil, fmt.Errorf("解析 signatureValue BIT STRING 失败: %w", err)
	}
	out.SignatureBytes = sigBytes
	cursor++

	if cursor != len(children) {
		return nil, fmt.Errorf("DeltaCertificateDescriptor 存在多余未识别字段（剩余 %d 项）", len(children)-cursor)
	}

	return out, nil
}

// parseImplicitOrExplicitAlgorithmIdentifier 解析 [0] IMPLICIT AlgorithmIdentifier（并兼容误用 EXPLICIT 包裹 SEQUENCE 的情况）
func parseImplicitOrExplicitAlgorithmIdentifier(node tlvNode) (AlgorithmInfo, error) {
	if !node.Constructed || len(node.Children) == 0 {
		return AlgorithmInfo{}, fmt.Errorf("AlgorithmIdentifier 为空或非复合结构")
	}
	target := node
	if len(node.Children) == 1 && node.Children[0].Class == 0 && node.Children[0].Tag == 16 && node.Children[0].Constructed {
		target = node.Children[0]
	}
	virtualSeq := tlvNode{
		Class:       0,
		Tag:         16,
		Constructed: true,
		Children:    target.Children,
	}
	return parseAlgorithmIdentifierNode(virtualSeq)
}

// decodeContextTaggedNameNode 解析 [1]/[3] IMPLICIT Name（兼容直接替换 RDNSequence 的 SET 列表与 X.680 CHOICE 显式 SEQUENCE 包裹）
func decodeContextTaggedNameNode(node tlvNode) (string, error) {
	if !node.Constructed {
		return "", fmt.Errorf("Name 不是复合结构")
	}
	if len(node.Children) == 1 && node.Children[0].Class == 0 && node.Children[0].Tag == 16 && node.Children[0].Constructed {
		return decodeDNNode(node.Children[0])
	}
	virtualSeq := tlvNode{
		Class:       0,
		Tag:         16,
		Constructed: true,
		Children:    node.Children,
	}
	return decodeDNNode(virtualSeq)
}

// parseContextTaggedValidityNode 解析 [2] IMPLICIT Validity（并兼容 EXPLICIT Validity）
func parseContextTaggedValidityNode(node tlvNode) (time.Time, time.Time, error) {
	if !node.Constructed {
		return time.Time{}, time.Time{}, fmt.Errorf("Validity 不是复合结构")
	}
	target := node
	if len(node.Children) == 1 && node.Children[0].Class == 0 && node.Children[0].Tag == 16 && node.Children[0].Constructed {
		target = node.Children[0]
	}
	virtualSeq := tlvNode{
		Class:       0,
		Tag:         16,
		Constructed: true,
		Children:    target.Children,
	}
	return parseValidityNode(virtualSeq)
}

// parseContextTaggedExtensionsNode 解析 [4] IMPLICIT Extensions（并兼容 EXPLICIT Extensions）
func parseContextTaggedExtensionsNode(node tlvNode) ([]pkix.Extension, error) {
	if !node.Constructed {
		return nil, fmt.Errorf("Extensions 不是复合结构")
	}
	items := node.Children
	// 若外层多包了一层通用 SEQUENCE（即 [4] EXPLICIT Extensions），剥离该层：
	// 在 [4] IMPLICIT 下，items[0] 是 Extension SEQUENCE，其首元素是 OID (Tag 6)；
	// 在 [4] EXPLICIT 下，items 仅有 1 个 SEQUENCE，其首元素仍是 Extension SEQUENCE (Tag 16) 或为空。
	if len(items) == 1 && items[0].Class == 0 && items[0].Tag == 16 && items[0].Constructed {
		if len(items[0].Children) == 0 ||
			(items[0].Children[0].Class == 0 && items[0].Children[0].Tag == 16) {
			items = items[0].Children
		}
	}

	virtualWrapper := tlvNode{
		Class:       2,
		Tag:         3,
		Constructed: true,
		Children: []tlvNode{
			{
				Class:       0,
				Tag:         16,
				Constructed: true,
				Children:    items,
			},
		},
	}
	return parseExtensionsNode(virtualWrapper)
}

// 1.2.156.112562.2.3.2.4 DeltaCertificateDescriptor
func decodeDeltaCertificateDescriptorExt(base ExtensionDetail, depth int) ExtensionDetail {
	delta, err := parseDeltaCertificateDescriptorWithDepth(base.RawValue, depth)
	if err != nil {
		return markMalformedExt(base, fmt.Sprintf("DeltaCertificateDescriptor 解析失败 (%v)", err))
	}

	var summaryParts []string
	summaryParts = append(summaryParts, "序列号 "+delta.SerialNumberHex)
	summaryParts = append(summaryParts, "公钥 "+delta.PublicKey.Summary)
	if delta.SignatureAlgorithm != nil {
		summaryParts = append(summaryParts, "签名算法 "+delta.SignatureAlgorithm.Name)
	}
	summaryParts = append(summaryParts, fmt.Sprintf("签名 %d 字节", len(delta.SignatureBytes)))
	if len(delta.ExtensionDetails) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("含 %d 个增量扩展", len(delta.ExtensionDetails)))
	}

	var sb strings.Builder
	sb.WriteString("DeltaCertificateDescriptor (增量证书描述符):\n")
	sb.WriteString(fmt.Sprintf("  serialNumber (序列号): %s\n", delta.SerialNumberHex))

	if delta.SignatureAlgorithm != nil {
		sb.WriteString(fmt.Sprintf("  signature [0] (签名算法): %s\n", delta.SignatureAlgorithm.Display))
	} else {
		sb.WriteString("  signature [0] (签名算法): 未显式声明（继承基础证书）\n")
	}

	if delta.Issuer != nil {
		sb.WriteString(fmt.Sprintf("  issuer [1] (颁发者): %s\n", *delta.Issuer))
	}
	if delta.Validity != nil {
		nbStr := util.ToBeijingTime(delta.Validity.NotBefore).Format(util.DateTime) + " (CST)"
		naStr := util.ToBeijingTime(delta.Validity.NotAfter).Format(util.DateTime) + " (CST)"
		sb.WriteString(fmt.Sprintf("  validity [2] (有效期): %s ~ %s\n", nbStr, naStr))
	}
	if delta.Subject != nil {
		sb.WriteString(fmt.Sprintf("  subject [3] (主体): %s\n", *delta.Subject))
	}

	sb.WriteString("  subjectPublicKeyInfo (增量公钥信息):\n")
	sb.WriteString(fmt.Sprintf("    公钥算法: %s\n", delta.PublicKeyAlgorithm.Display))
	sb.WriteString(fmt.Sprintf("    公钥摘要: %s\n", delta.PublicKey.Summary))
	sb.WriteString(fmt.Sprintf("    SPKI (Base64): %s\n", base64.StdEncoding.EncodeToString(delta.PublicKey.RawSPKI)))
	if delta.PublicKey.ExtraDetail != "" {
		sb.WriteString("    公钥详情:\n")
		for _, line := range strings.Split(delta.PublicKey.ExtraDetail, "\n") {
			sb.WriteString("      " + line + "\n")
		}
	}

	if len(delta.ExtensionDetails) > 0 {
		sb.WriteString(fmt.Sprintf("  extensions [4] (增量扩展项, 共 %d 项):\n", len(delta.ExtensionDetails)))
		for i, ext := range delta.ExtensionDetails {
			critFlag := ""
			if ext.Critical {
				critFlag = "[Critical] "
			}
			extTitle := fmt.Sprintf("%s (%s)", ext.ChineseName, ext.OID)
			if ext.Status == ExtensionRawOnly && ext.ChineseName == "未知扩展" {
				extTitle = fmt.Sprintf("未知扩展 (%s)", ext.OID)
			}
			sb.WriteString(fmt.Sprintf("    [%d] %s%s: %s\n", i+1, critFlag, extTitle, ext.Summary))
			if ext.FormattedText != "" && ext.FormattedText != ext.Summary {
				for _, line := range strings.Split(ext.FormattedText, "\n") {
					sb.WriteString("        " + line + "\n")
				}
			}
		}
	}

	sb.WriteString(fmt.Sprintf("  signatureValue (增量签名值, %d 字节):\n", len(delta.SignatureBytes)))
	if len(delta.SignatureBytes) >= 64 && len(delta.SignatureBytes) <= 80 {
		if r, s, sigErr := sm2SignDataSafe(delta.SignatureBytes); sigErr == nil {
			sb.WriteString(fmt.Sprintf("    r: %s\n    s: %s\n", r, s))
		}
	}
	for _, line := range strings.Split(FormatHexBlockPreview(delta.SignatureBytes, 256, false), "\n") {
		sb.WriteString("    " + line + "\n")
	}

	base.Status = ExtensionInterpreted
	base.Summary = strings.Join(summaryParts, "；")
	base.FormattedText = strings.TrimRight(sb.String(), "\n")
	return base
}

// buildBoundedASN1Summary 为未知或自定义扩展生成有界的只读 ASN.1 结构树（最多 256 节点、12 层深度）
func buildBoundedASN1Summary(data []byte) string {
	if len(data) < 2 || data[0] == 0x00 || data[0] == 0xFF {
		return ""
	}
	root, err := parseExactTLV(data)
	if err != nil {
		return ""
	}
	budget := 256
	var lines []string
	var walk func(n tlvNode, depth int)
	walk = func(n tlvNode, depth int) {
		if budget <= 0 || depth > 12 {
			return
		}
		budget--
		indent := strings.Repeat("  ", depth)
		tagDesc := fmt.Sprintf("[%d]", n.Tag)
		if n.Class == 0 {
			if name, ok := TagToName[n.Tag]; ok && name != "" {
				tagDesc = name
			} else {
				tagDesc = fmt.Sprintf("Universal(%d)", n.Tag)
			}
		} else if n.Class == 2 {
			if n.Constructed {
				tagDesc = fmt.Sprintf("Context[%d] (Constructed)", n.Tag)
			} else {
				tagDesc = fmt.Sprintf("Context[%d] (Primitive)", n.Tag)
			}
		}
		valPreview := ""
		children := n.Children
		if !n.Constructed {
			switch {
			case n.Class == 0 && n.Tag == 1 && len(n.Content) > 0: // BOOLEAN
				if n.Content[0] != 0 {
					valPreview = " = TRUE"
				} else {
					valPreview = " = FALSE"
				}
			case n.Class == 0 && n.Tag == 2 && len(n.Content) > 0: // INTEGER
				valPreview = " = 0x" + hex.EncodeToString(trimLeadingZeroForPositiveSerial(n.Content))
				if len(valPreview) > 42 {
					valPreview = valPreview[:42] + "..."
				}
			case n.Class == 0 && n.Tag == 3 && len(n.Content) > 0: // BIT STRING
				valPreview = fmt.Sprintf(" (unused=%d bits, payload=%d bytes)", n.Content[0], len(n.Content)-1)
			case n.Class == 0 && n.Tag == 4 && len(n.Content) >= 2 && n.Content[0] != 0x00 && n.Content[0] != 0xFF: // OCTET STRING 尝试展开内嵌 DER
				if inner, innerErr := parseExactTLV(n.Content); innerErr == nil {
					children = []tlvNode{inner}
				} else if len(n.Content) <= 16 {
					valPreview = " = " + spaceHex(n.Content)
				}
			case n.Class == 0 && n.Tag == 6: // OID
				if oid, ok := decodeDottedOID(n.Content); ok {
					if friendly, has := LookupOIDName(oid); has {
						valPreview = fmt.Sprintf(" = %s (%s)", friendly, oid)
					} else {
						valPreview = " = " + oid
					}
				}
			case n.Class == 0 && (n.Tag == 23 || n.Tag == 24): // UTCTime / GeneralizedTime
				if t, tErr := parseASN1TimeNode(n); tErr == nil {
					valPreview = " = " + util.ToBeijingTime(t).Format(util.DateTime) + " (CST)"
				} else {
					valPreview = fmt.Sprintf(" = %q", string(n.Content))
				}
			default:
				if s, ok := decodeASN1StringValue(n); ok {
					if len(s) > 64 {
						s = s[:64] + "..."
					}
					valPreview = fmt.Sprintf(" = %q", s)
				} else if len(n.Content) > 0 && len(n.Content) <= 16 {
					valPreview = " = " + spaceHex(n.Content)
				}
			}
		}
		lines = append(lines, fmt.Sprintf("%s%s (%d bytes)%s", indent, tagDesc, len(n.Content), valPreview))
		for _, child := range children {
			walk(child, depth+1)
		}
	}
	walk(root, 0)
	return strings.Join(lines, "\n")
}
