package helper

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	gm "github.com/zaneway/cain-go/x509"
)

var KeyUsages = make(map[gm.KeyUsage]string)

func init() {
	KeyUsages[gm.KeyUsageDigitalSignature] = "DigitalSignature(数字签名)"
	KeyUsages[gm.KeyUsageKeyEncipherment] = "KeyEncipherment(密钥加密)"
	KeyUsages[gm.KeyUsageDataEncipherment] = "DataEncipherment(数据加密)"
	KeyUsages[gm.KeyUsageKeyAgreement] = "KeyAgreement(密钥协商)"
	KeyUsages[gm.KeyUsageCertSign] = "CertSign(证书签发)"
	KeyUsages[gm.KeyUsageCRLSign] = "CRLSign(CRL签发)"
	KeyUsages[gm.KeyUsageEncipherOnly] = "EncipherOnly(仅加密)"
	KeyUsages[gm.KeyUsageDecipherOnly] = "DecipherOnly(仅解密)"
}

// ParseCertificate 保留原有签名以兼容现有调用方（如 PFX 模块）
func ParseCertificate(cert []byte) (*gm.Certificate, error) {
	if len(cert) == 0 {
		return nil, fmt.Errorf("证书数据为空")
	}

	certificate, err := gm.ParseCertificate(cert)
	if err != nil {
		return nil, fmt.Errorf("解析证书失败: %v", err)
	}
	return certificate, nil
}

// ParseKeyUsage 根据密钥用途位掩码解析具体值
func ParseKeyUsage(usage gm.KeyUsage) string {
	var result string
	for key, value := range KeyUsages {
		if key&usage != 0 {
			result += value
			result += " "
		}
	}
	return result
}

// AlgorithmInfo 算法标识结构（保留原始 OID 与编码参数）
type AlgorithmInfo struct {
	OID           string
	ParametersDER []byte
	Name          string // 规范名称，如 ML-DSA-44、ECDSA（P-256）
	Display       string // 含 OID 的完整展示名称，如 ML-DSA-44 (2.16.840.1.101.3.4.3.17)
	IsPostQuantum bool
}

// PublicKeyDetails 公钥解析结果（兼容经典算法位长与抗量子算法原始字节长度）
type PublicKeyDetails struct {
	Summary     string // Windows/certglass 风格描述，如 "ML-DSA-44 (1312 字节)"、"RSA (2048 Bits)"
	RawSPKI     []byte // SubjectPublicKeyInfo 完整 DER 编码
	KeyBytes    []byte // SPKI BIT STRING 内的原始公钥字节
	BitLength   int    // 经典非对称算法位长（RSA/DSA/ECDSA/SM2/EdDSA）；抗量子算法为 0
	ByteLength  int    // 原始公钥字节数
	ExtraDetail string // 详细公钥结构说明（模数/指数、椭圆曲线点或抗量子算法规范说明）
}

// ParsedCertificate 完整的证书结构化解析模型（结合 ASN.1 结构遍历与强类型 X.509 解析）
type ParsedCertificate struct {
	RawDER            []byte
	SHA256Fingerprint string
	SHA1Fingerprint   string

	Version            int
	SerialNumber       *big.Int
	SerialNumberBytes  []byte
	SerialNumberHex    string
	Issuer             string
	Subject            string
	RawIssuer          []byte
	RawSubject         []byte
	NotBefore          time.Time
	NotAfter           time.Time
	SignatureAlgorithm AlgorithmInfo
	PublicKeyAlgorithm AlgorithmInfo
	PublicKey          PublicKeyDetails
	SignatureBytes     []byte

	SubjectKeyId          []byte
	AuthorityKeyId        []byte
	IsCA                  bool
	BasicConstraintsValid bool

	Extensions       []pkix.Extension
	ExtensionDetails []ExtensionDetail

	ParseStatus string   // "complete" 或 "partial"
	Diagnostics []string // 解析诊断说明（如抗量子算法降级提示、未识别关键扩展提示）
	TypedCert   *gm.Certificate
}

// DecodedCertContainer 容器解码结果（支持单张 DER、PEM 多证书链、PKCS#7/CMS、裸 Base64 与 Hex）
type DecodedCertContainer struct {
	Format          string // "DER", "PEM", "PKCS7-DER", "PKCS7-PEM", "Base64-DER", "Base64-PKCS7", "Hex"
	CertificatesDER [][]byte
}

// ParsedPKCS7 增强版 PKCS#7 解析结果（同时包含强类型与抗量子友好的结构化证书列表）
type ParsedPKCS7 struct {
	Certificates []*ParsedCertificate
	CRLs         []pkix.CertificateList
	Content      []byte
	TypedPKCS7   *gm.PKCS7
}

// ErrPrivateKeyInput 当用户输入私钥而非证书时返回的明确错误
var ErrPrivateKeyInput = errors.New("检测到私钥数据（PRIVATE KEY），证书解析模块仅接受公开证书数据，请在密钥工具中使用私钥")

// DecodeCertificateContainer 智能识别并解码 PEM、Base64（含无填充/URL-safe）、Hex、DER 单证书及 PKCS#7 证书容器
func DecodeCertificateContainer(input string) (*DecodedCertContainer, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, fmt.Errorf("输入数据为空")
	}

	// 1. PEM 格式识别（支持多块证书与 PKCS7/CMS 块，明确拒绝私钥块）
	if strings.Contains(trimmed, "-----BEGIN ") {
		return decodePEMContainer(trimmed)
	}

	// 2. 清理空白字符后尝试 Base64 或 Hex 解码
	cleaned := cleanEncodedString(trimmed)
	if cleaned == "" {
		return nil, fmt.Errorf("清理后的输入数据为空")
	}

	rawBytes, usedHex, err := decodeBase64OrHex(cleaned)
	if err != nil {
		return nil, fmt.Errorf("无法解码输入数据，请确认输入为有效的 PEM、Base64 或 Hex 编码证书数据: %w", err)
	}

	container, err := decodeRawDEROrPKCS7(rawBytes)
	if err != nil {
		return nil, err
	}
	if usedHex {
		container.Format = "Hex-" + container.Format
	} else {
		container.Format = "Base64-" + container.Format
	}
	return container, nil
}

// DecodeBinaryCertContainer 直接从二进制文件字节或文本字节解码证书容器
func DecodeBinaryCertContainer(data []byte) (*DecodedCertContainer, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("输入数据为空")
	}
	// 若是原始 DER SEQUENCE (0x30)，优先直接按二进制 DER/PKCS7 解析
	if data[0] == 0x30 {
		if container, err := decodeRawDEROrPKCS7(data); err == nil {
			return container, nil
		}
	}
	return DecodeCertificateContainer(string(data))
}

func decodePEMContainer(pemText string) (*DecodedCertContainer, error) {
	rest := []byte(pemText)
	var certs [][]byte
	hasPKCS7 := false
	foundAnyBlock := false

	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			if !foundAnyBlock {
				return nil, fmt.Errorf("PEM 格式不完整或 Base64 内容损坏")
			}
			break
		}
		foundAnyBlock = true
		rest = remaining

		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		if strings.Contains(upperType, "PRIVATE KEY") {
			return nil, fmt.Errorf("%w（PEM 标签: %s）", ErrPrivateKeyInput, block.Type)
		}

		switch upperType {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			if !looksLikeX509CertificateDER(block.Bytes) {
				return nil, fmt.Errorf("PEM %s 块内部不是合法的 X.509 DER 结构", block.Type)
			}
			// 截取精确的外层 SEQUENCE 字节（例如 TRUSTED CERTIFICATE 可能附带信任属性）
			outer, _, err := parseTLV(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("PEM 证书块 DER 结构损坏: %w", err)
			}
			certs = append(certs, outer.FullBytes)
		case "PKCS7", "CMS":
			p7Certs, err := extractCertsFromPKCS7DER(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("解析 PEM %s 容器失败: %w", block.Type, err)
			}
			certs = append(certs, p7Certs...)
			hasPKCS7 = true
		}
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("PEM 数据中未找到有效的 CERTIFICATE 或 PKCS7 证书块")
	}
	format := "PEM"
	if hasPKCS7 {
		format = "PKCS7-PEM"
	}
	return &DecodedCertContainer{
		Format:          format,
		CertificatesDER: certs,
	}, nil
}

func decodeRawDEROrPKCS7(data []byte) (*DecodedCertContainer, error) {
	if len(data) < 4 || data[0] != 0x30 {
		return nil, fmt.Errorf("数据不是合法的 ASN.1 SEQUENCE 结构（首字节 0x%02X）", data[0])
	}
	outer, _, err := parseTLV(data)
	if err != nil {
		return nil, fmt.Errorf("DER 结构解析失败: %w", err)
	}
	if len(outer.Children) == 0 {
		return nil, fmt.Errorf("空的 ASN.1 SEQUENCE")
	}

	// 判断是否为 PKCS#7 / 国密 SignedData 容器：外层 SEQUENCE 首元素为 ContentType OID
	first := outer.Children[0]
	if first.Class == 0 && first.Tag == 6 {
		if oid, ok := decodeDottedOID(first.Content); ok &&
			(oid == "1.2.840.113549.1.7.2" || oid == "1.2.156.10197.6.1.4.2.2") {
			p7Certs, p7Err := extractCertsFromPKCS7DER(outer.FullBytes)
			if p7Err != nil {
				return nil, p7Err
			}
			return &DecodedCertContainer{
				Format:          "PKCS7",
				CertificatesDER: p7Certs,
			}, nil
		}
	}

	if !looksLikeX509CertificateDER(outer.FullBytes) {
		return nil, fmt.Errorf("不是合法的 X.509 证书或 PKCS#7 证书链结构")
	}

	// 支持多张连续拼接的 DER 证书
	var certs [][]byte
	rem := data
	for len(rem) > 0 {
		if rem[0] != 0x30 {
			break
		}
		certNode, nextRem, tlvErr := parseTLV(rem)
		if tlvErr != nil || !looksLikeX509CertificateDER(certNode.FullBytes) {
			if len(certs) == 0 {
				return nil, fmt.Errorf("X.509 证书 DER 结构损坏")
			}
			break
		}
		certs = append(certs, certNode.FullBytes)
		rem = nextRem
	}

	return &DecodedCertContainer{
		Format:          "DER",
		CertificatesDER: certs,
	}, nil
}

func looksLikeX509CertificateDER(data []byte) bool {
	outer, _, err := parseTLV(data)
	if err != nil || outer.Class != 0 || outer.Tag != 16 || !outer.Constructed || len(outer.Children) != 3 {
		return false
	}
	tbs := outer.Children[0]
	sigAlg := outer.Children[1]
	sigVal := outer.Children[2]
	return tbs.Class == 0 && tbs.Tag == 16 && tbs.Constructed && len(tbs.Children) >= 6 &&
		sigAlg.Class == 0 && sigAlg.Tag == 16 && sigAlg.Constructed &&
		sigVal.Class == 0 && sigVal.Tag == 3
}

// extractCertsFromPKCS7DER 从 PKCS#7 / CMS SignedData 提取全部原始证书 DER（优先结构提取以完美兼容抗量子证书与 BER 编码）
func extractCertsFromPKCS7DER(data []byte) ([][]byte, error) {
	outer, _, err := parseTLV(data)
	if err == nil && len(outer.Children) >= 2 {
		// ContentInfo.content [0] EXPLICIT SignedData
		contentWrapper := outer.Children[1]
		if contentWrapper.Class == 2 && contentWrapper.Tag == 0 && len(contentWrapper.Children) > 0 {
			signedDataNode := contentWrapper.Children[0]
			var certs [][]byte
			for _, field := range signedDataNode.Children {
				// certificates [0] IMPLICIT CertificateSet OPTIONAL
				if field.Class == 2 && field.Tag == 0 {
					for _, certChoice := range field.Children {
						if certChoice.Class == 0 && certChoice.Tag == 16 && looksLikeX509CertificateDER(certChoice.FullBytes) {
							certs = append(certs, certChoice.FullBytes)
						}
					}
				}
			}
			if len(certs) > 0 {
				return certs, nil
			}
		}
	}

	// 回退到 cain-go 的 ParsePKCS7（含其内置 ber2der 处理）
	p7, p7Err := gm.ParsePKCS7(data)
	if p7Err != nil {
		return nil, fmt.Errorf("无法解析 PKCS#7 容器: %w", p7Err)
	}
	if len(p7.Certificates) == 0 {
		return nil, fmt.Errorf("PKCS#7 容器中不包含任何证书")
	}
	certs := make([][]byte, 0, len(p7.Certificates))
	for _, c := range p7.Certificates {
		certs = append(certs, c.Raw)
	}
	return certs, nil
}

// ParsePKCS7Detailed 解析 PKCS#7 数据（支持 PEM、Base64、Hex 与原始 DER/BER，完整支持抗量子证书链）
func ParsePKCS7Detailed(data []byte) (*ParsedPKCS7, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("PKCS#7 数据为空")
	}

	rawDER := data
	if data[0] != 0x30 {
		trimmed := strings.TrimSpace(string(data))
		if strings.Contains(trimmed, "-----BEGIN ") {
			block, _ := pem.Decode([]byte(trimmed))
			if block == nil {
				return nil, fmt.Errorf("无法解码 PEM 格式 PKCS#7 数据")
			}
			rawDER = block.Bytes
		} else {
			cleaned := cleanEncodedString(trimmed)
			decoded, _, err := decodeBase64OrHex(cleaned)
			if err != nil {
				return nil, fmt.Errorf("无法解码 Base64/Hex 格式 PKCS#7 数据: %w", err)
			}
			rawDER = decoded
		}
	}

	out := &ParsedPKCS7{}
	if typedP7, err := gm.ParsePKCS7(rawDER); err == nil {
		out.TypedPKCS7 = typedP7
		out.CRLs = typedP7.CRLs
		out.Content = typedP7.Content
	}

	certsDER, err := extractCertsFromPKCS7DER(rawDER)
	if err != nil {
		return nil, err
	}
	for i, certDER := range certsDER {
		parsed, parseErr := ParseCertificateDetailed(certDER)
		if parseErr != nil {
			return nil, fmt.Errorf("解析 PKCS#7 中第 %d 张证书失败: %w", i+1, parseErr)
		}
		out.Certificates = append(out.Certificates, parsed)
	}
	return out, nil
}

// ParseCertificateDetailed 对单张 DER 证书执行完整结构化解析与抗量子算法/密钥识别（对齐 certglass StandardCertificateParser）
func ParseCertificateDetailed(der []byte) (*ParsedCertificate, error) {
	if len(der) == 0 {
		return nil, fmt.Errorf("证书数据为空")
	}

	outer, rest, err := parseTLV(der)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("证书外层 DER 编码非法: %v", err)
	}
	if outer.Class != 0 || outer.Tag != 16 || !outer.Constructed || len(outer.Children) != 3 {
		return nil, fmt.Errorf("不是标准 X.509 Certificate 三元组结构")
	}

	tbs := outer.Children[0]
	outerSigAlgNode := outer.Children[1]
	outerSigValNode := outer.Children[2]
	if tbs.Class != 0 || tbs.Tag != 16 || !tbs.Constructed || len(tbs.Children) < 6 {
		return nil, fmt.Errorf("TBSCertificate 结构非法")
	}

	sigAlg, err := parseAlgorithmIdentifierNode(outerSigAlgNode)
	if err != nil {
		return nil, fmt.Errorf("解析外层签名算法失败: %w", err)
	}
	sigBitString, err := parseBitStringContent(outerSigValNode)
	if err != nil {
		return nil, fmt.Errorf("解析证书签名 BIT STRING 失败: %w", err)
	}

	cursor := 0
	version := 1
	if tbs.Children[cursor].Class == 2 && tbs.Children[cursor].Tag == 0 {
		if len(tbs.Children[cursor].Children) > 0 && len(tbs.Children[cursor].Children[0].Content) > 0 {
			version = int(tbs.Children[cursor].Children[0].Content[0]) + 1
		}
		cursor++
	}

	if cursor+5 >= len(tbs.Children) {
		return nil, fmt.Errorf("TBSCertificate 缺少必要字段")
	}

	// 1. SerialNumber (保留原始正整数序列号字节与 big.Int)
	serialNode := tbs.Children[cursor]
	cursor++
	if serialNode.Class != 0 || serialNode.Tag != 2 {
		return nil, fmt.Errorf("序列号不是 INTEGER 类型")
	}
	serialBytes := trimLeadingZeroForPositiveSerial(serialNode.Content)
	serialBig := new(big.Int).SetBytes(serialBytes)

	// 2. TBS inner signature algorithm (校验与外层算法一致性)
	tbsSigAlgNode := tbs.Children[cursor]
	cursor++
	tbsSigAlg, err := parseAlgorithmIdentifierNode(tbsSigAlgNode)
	if err != nil {
		return nil, fmt.Errorf("解析 TBS 签名算法失败: %w", err)
	}

	// 3. Issuer
	issuerNode := tbs.Children[cursor]
	cursor++
	issuerStr, err := decodeDNNode(issuerNode)
	if err != nil {
		return nil, fmt.Errorf("解析颁发者 DN 失败: %w", err)
	}

	// 4. Validity
	validityNode := tbs.Children[cursor]
	cursor++
	notBefore, notAfter, err := parseValidityNode(validityNode)
	if err != nil {
		return nil, fmt.Errorf("解析证书有效期失败: %w", err)
	}

	// 5. Subject
	subjectNode := tbs.Children[cursor]
	cursor++
	subjectStr, err := decodeDNNode(subjectNode)
	if err != nil {
		return nil, fmt.Errorf("解析主体 DN 失败: %w", err)
	}

	// 6. SubjectPublicKeyInfo
	spkiNode := tbs.Children[cursor]
	cursor++
	if spkiNode.Class != 0 || spkiNode.Tag != 16 || !spkiNode.Constructed || len(spkiNode.Children) < 2 {
		return nil, fmt.Errorf("SubjectPublicKeyInfo 结构非法")
	}
	pubKeyAlg, err := parseAlgorithmIdentifierNode(spkiNode.Children[0])
	if err != nil {
		return nil, fmt.Errorf("解析公钥算法标识失败: %w", err)
	}
	pubKeyBytes, err := parseBitStringContent(spkiNode.Children[1])
	if err != nil {
		return nil, fmt.Errorf("解析公钥 BIT STRING 失败: %w", err)
	}
	pubKeyDetails := DescribePublicKey(pubKeyAlg, spkiNode.FullBytes, pubKeyBytes)

	// 7. Extensions ([3] EXPLICIT Extensions OPTIONAL)
	var extensions []pkix.Extension
	for ; cursor < len(tbs.Children); cursor++ {
		rem := tbs.Children[cursor]
		if rem.Class == 2 && rem.Tag == 3 {
			exts, extErr := parseExtensionsNode(rem)
			if extErr != nil {
				return nil, fmt.Errorf("解析扩展列表失败: %w", extErr)
			}
			extensions = exts
		}
	}
	extDetails := DecodeCertificateExtensions(extensions)

	// 提取 SKI / AKI / BasicConstraints 便于证书链关联检查
	var ski, aki []byte
	var isCA, basicValid bool
	for _, ext := range extensions {
		switch ext.Id.String() {
		case "2.5.29.14":
			if n, e := parseExactTLV(ext.Value); e == nil && n.Class == 0 && n.Tag == 4 {
				ski = n.Content
			}
		case "2.5.29.35":
			if n, e := parseExactTLV(ext.Value); e == nil && n.Constructed {
				for _, ch := range n.Children {
					if ch.Class == 2 && ch.Tag == 0 {
						aki = ch.Content
					}
				}
			}
		case "2.5.29.19":
			if n, e := parseExactTLV(ext.Value); e == nil && n.Constructed {
				basicValid = true
				if len(n.Children) > 0 && n.Children[0].Class == 0 && n.Children[0].Tag == 1 &&
					len(n.Children[0].Content) > 0 && n.Children[0].Content[0] != 0 {
					isCA = true
				}
			}
		}
	}

	// 尝试强类型解析，仅用于补充兼容对象与判定 complete / partial（失败时降级，绝不丢失已解析字段）
	typedCert, typedErr := gm.ParseCertificate(der)
	parseStatus := "complete"
	var diagnostics []string

	if tbsSigAlg.OID != sigAlg.OID {
		diagnostics = append(diagnostics, fmt.Sprintf("警告：TBS 内部签名算法 (%s) 与外层签名算法 (%s) 不一致。", tbsSigAlg.OID, sigAlg.OID))
	}

	if typedErr != nil {
		parseStatus = "partial"
		diagnostics = append(diagnostics, fmt.Sprintf(
			"强类型 X.509 解析降级（原因: %v）；已通过结构化 ASN.1 引擎完整提取全部字段（公钥算法 %s，签名算法 %s）。",
			typedErr, pubKeyAlg.OID, sigAlg.OID,
		))
	} else if typedCert.PublicKeyAlgorithm == gm.UnknownPublicKeyAlgorithm || typedCert.SignatureAlgorithm == gm.UnknownSignatureAlgorithm {
		parseStatus = "partial"
		if pubKeyAlg.IsPostQuantum || sigAlg.IsPostQuantum {
			diagnostics = append(diagnostics, fmt.Sprintf(
				"检测到抗量子密码算法证书（公钥算法: %s，签名算法: %s）；基础 X.509 库未内置该算法，已由结构化引擎解析全部 OID、原始公钥字节与扩展项。",
				pubKeyAlg.Name, sigAlg.Name,
			))
		} else {
			diagnostics = append(diagnostics, fmt.Sprintf(
				"基础 X.509 库未内置该算法强类型支持（公钥算法 OID %s，签名算法 OID %s）；全部字段已按标准 DER 结构完整还原。",
				pubKeyAlg.OID, sigAlg.OID,
			))
		}
	}

	for _, detail := range extDetails {
		if detail.Critical && detail.Status == ExtensionRawOnly {
			diagnostics = append(diagnostics, fmt.Sprintf(
				"包含未实现语义解释的关键扩展（OID %s）；原始值已完整保留，不等同于证书损坏或被拒绝。",
				detail.OID,
			))
		}
	}

	sha256Sum := sha256.Sum256(der)
	sha1Sum := sha1.Sum(der)

	return &ParsedCertificate{
		RawDER:                der,
		SHA256Fingerprint:     strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		SHA1Fingerprint:       strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		Version:               version,
		SerialNumber:          serialBig,
		SerialNumberBytes:     serialBytes,
		SerialNumberHex:       hex.EncodeToString(serialBytes),
		Issuer:                issuerStr,
		Subject:               subjectStr,
		RawIssuer:             issuerNode.FullBytes,
		RawSubject:            subjectNode.FullBytes,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SignatureAlgorithm:    sigAlg,
		PublicKeyAlgorithm:    pubKeyAlg,
		PublicKey:             pubKeyDetails,
		SignatureBytes:        sigBitString,
		SubjectKeyId:          ski,
		AuthorityKeyId:        aki,
		IsCA:                  isCA,
		BasicConstraintsValid: basicValid,
		Extensions:            extensions,
		ExtensionDetails:      extDetails,
		ParseStatus:           parseStatus,
		Diagnostics:           diagnostics,
		TypedCert:             typedCert,
	}, nil
}

func parseAlgorithmIdentifierNode(node tlvNode) (AlgorithmInfo, error) {
	if node.Class != 0 || node.Tag != 16 || !node.Constructed || len(node.Children) == 0 {
		return AlgorithmInfo{}, fmt.Errorf("AlgorithmIdentifier 不是 SEQUENCE 结构")
	}
	oidNode := node.Children[0]
	if oidNode.Class != 0 || oidNode.Tag != 6 {
		return AlgorithmInfo{}, fmt.Errorf("AlgorithmIdentifier 首元素不是 OID")
	}
	oidStr, ok := decodeDottedOID(oidNode.Content)
	if !ok {
		return AlgorithmInfo{}, fmt.Errorf("AlgorithmIdentifier OID 编码非法")
	}
	var paramsDER []byte
	if len(node.Children) > 1 {
		paramsDER = node.Children[1].FullBytes
	}
	return AlgorithmInfo{
		OID:           oidStr,
		ParametersDER: paramsDER,
		Name:          AlgorithmName(oidStr, paramsDER),
		Display:       AlgorithmDisplayWithOID(oidStr, paramsDER),
		IsPostQuantum: IsPostQuantumOID(oidStr),
	}, nil
}

func parseBitStringContent(node tlvNode) ([]byte, error) {
	if node.Class != 0 || node.Tag != 3 || node.Constructed {
		return nil, fmt.Errorf("不是原始 BIT STRING 类型")
	}
	if len(node.Content) == 0 {
		return nil, fmt.Errorf("空的 BIT STRING")
	}
	padding := int(node.Content[0])
	if padding > 7 {
		return nil, fmt.Errorf("BIT STRING 未使用位数非法 (%d)", padding)
	}
	return node.Content[1:], nil
}

func parseValidityNode(node tlvNode) (time.Time, time.Time, error) {
	if node.Class != 0 || node.Tag != 16 || !node.Constructed || len(node.Children) != 2 {
		return time.Time{}, time.Time{}, fmt.Errorf("Validity 不是包含两个时间的 SEQUENCE")
	}
	nb, err := parseASN1TimeNode(node.Children[0])
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	na, err := parseASN1TimeNode(node.Children[1])
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return nb, na, nil
}

func parseASN1TimeNode(node tlvNode) (time.Time, error) {
	s := string(node.Content)
	switch node.Tag {
	case 23: // UTCTime
		for _, layout := range []string{"060102150405Z", "0601021504Z", "060102150405-0700", "060102150405"} {
			if t, err := time.Parse(layout, s); err == nil {
				// RFC 5280 4.1.2.5.1: YY >= 50 解释为 19YY，YY < 50 解释为 20YY（Go 标准库 time.Parse 06 默认 1969 分界，此处严格对齐 RFC 5280）
				if len(s) >= 2 && s[0] >= '5' && s[0] <= '6' && t.Year() >= 2050 {
					t = t.AddDate(-100, 0, 0)
				}
				return t.UTC(), nil
			}
		}
	case 24: // GeneralizedTime
		for _, layout := range []string{"20060102150405Z", "20060102150405.999999999Z", "20060102150405-0700", "20060102150405"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("不支持的时间编码 (Tag=%d, Value=%q)", node.Tag, s)
}

func parseExtensionsNode(contextNode tlvNode) ([]pkix.Extension, error) {
	if len(contextNode.Children) == 0 || contextNode.Children[0].Class != 0 || contextNode.Children[0].Tag != 16 {
		return nil, fmt.Errorf("Extensions 缺少内层 SEQUENCE")
	}
	seq := contextNode.Children[0]
	var out []pkix.Extension
	for i, item := range seq.Children {
		if !item.Constructed || len(item.Children) < 2 {
			return nil, fmt.Errorf("第 %d 个扩展项结构非法", i+1)
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(item.Children[0].FullBytes, &oid); err != nil {
			return nil, fmt.Errorf("第 %d 个扩展项 OID 非法: %w", i+1, err)
		}
		idx := 1
		critical := false
		if idx < len(item.Children) && item.Children[idx].Class == 0 && item.Children[idx].Tag == 1 {
			if len(item.Children[idx].Content) > 0 && item.Children[idx].Content[0] != 0 {
				critical = true
			}
			idx++
		}
		if idx >= len(item.Children) || item.Children[idx].Class != 0 || item.Children[idx].Tag != 4 {
			return nil, fmt.Errorf("第 %d 个扩展项缺少 extnValue OCTET STRING", i+1)
		}
		out = append(out, pkix.Extension{
			Id:       oid,
			Critical: critical,
			Value:    item.Children[idx].Content,
		})
	}
	return out, nil
}

// DescribePublicKey 解析并描述证书公钥（完整对齐 certglass 的 publicKeyDescription 抗量子字节展示与经典算法位长计算）
func DescribePublicKey(alg AlgorithmInfo, rawSPKI, keyBytes []byte) PublicKeyDetails {
	details := PublicKeyDetails{
		RawSPKI:    rawSPKI,
		KeyBytes:   keyBytes,
		ByteLength: len(keyBytes),
	}

	switch {
	case alg.OID == "1.2.840.113549.1.1.1" || alg.OID == "1.2.840.113549.1.1.10":
		// RSA / RSA-PSS: SPKI BIT STRING 内部为 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
		bits, modBytes, exp, ok := parseRSAPublicKeyDER(keyBytes)
		if ok {
			details.BitLength = bits
			details.Summary = fmt.Sprintf("RSA (%d Bits)", bits)
			details.ExtraDetail = fmt.Sprintf("算法族: RSA (%d Bits)\n公钥指数 (e): %s\n模数 (Modulus, %d 字节):\n%s",
				bits, exp.String(), len(modBytes), FormatHexBlock(modBytes, false))
		} else {
			details.Summary = "RSA"
			details.ExtraDetail = FormatHexBlock(keyBytes, false)
		}

	case alg.OID == "1.2.840.10040.4.1":
		// DSA: SPKI BIT STRING 内部为 INTEGER y
		if node, err := parseExactTLV(keyBytes); err == nil && node.Class == 0 && node.Tag == 2 {
			bits := significantBitLength(node.Content)
			details.BitLength = bits
			details.Summary = fmt.Sprintf("DSA (%d Bits)", bits)
			details.ExtraDetail = fmt.Sprintf("DSA 公钥 y (%d Bits):\n%s", bits, FormatHexBlock(node.Content, false))
		} else {
			details.Summary = "DSA"
			details.ExtraDetail = FormatHexBlock(keyBytes, false)
		}

	case alg.OID == "1.2.840.10045.2.1" || alg.OID == "1.2.156.10197.1.301":
		// ECDSA / SM2: 根据曲线参数区分 SM2 与 NIST ECDSA，按未压缩/压缩椭圆曲线点计算位长
		curveOID := CurveOIDFromDER(alg.ParametersDER)
		curveName := CurveOIDNames[curveOID]
		if curveName == "" && curveOID != "" {
			curveName = curveOID
		}
		family := "ECDSA"
		if alg.OID == "1.2.156.10197.1.301" || curveOID == "1.2.156.10197.1.301" {
			family = "SM2"
			if curveName == "" {
				curveName = "SM2"
			}
		}
		bits, pointDetail, ok := parseECPointInfo(keyBytes, curveOID)
		if ok {
			details.BitLength = bits
			details.Summary = fmt.Sprintf("%s (%d Bits)", family, bits)
			if curveName != "" {
				details.ExtraDetail = fmt.Sprintf("椭圆曲线: %s\n%s", curveName, pointDetail)
			} else {
				details.ExtraDetail = pointDetail
			}
		} else {
			details.Summary = family
			details.ExtraDetail = FormatHexBlock(keyBytes, false)
		}

	case alg.OID == "1.3.101.112":
		details.BitLength = 256
		details.Summary = "Ed25519 (256 Bits)"
		details.ExtraDetail = fmt.Sprintf("Ed25519 原始公钥 (%d 字节):\n%s", len(keyBytes), FormatHexBlock(keyBytes, false))
	case alg.OID == "1.3.101.110":
		details.BitLength = 256
		details.Summary = "X25519 (256 Bits)"
		details.ExtraDetail = fmt.Sprintf("X25519 原始公钥 (%d 字节):\n%s", len(keyBytes), FormatHexBlock(keyBytes, false))
	case alg.OID == "1.3.101.113":
		details.BitLength = 456
		details.Summary = "Ed448 (456 Bits)"
		details.ExtraDetail = fmt.Sprintf("Ed448 原始公钥 (%d 字节):\n%s", len(keyBytes), FormatHexBlock(keyBytes, false))
	case alg.OID == "1.3.101.111":
		details.BitLength = 448
		details.Summary = "X448 (448 Bits)"
		details.ExtraDetail = fmt.Sprintf("X448 原始公钥 (%d 字节):\n%s", len(keyBytes), FormatHexBlock(keyBytes, false))

	case alg.IsPostQuantum:
		// 抗量子算法（ML-DSA、SLH-DSA、ML-KEM、Falcon、Dilithium）：
		// SPKI BIT STRING 直接承载原始公钥字节流，不套用传统 RSA 式 Bits 概念，显示规范名称 + 实际字节数
		details.Summary = fmt.Sprintf("%s (%d 字节)", alg.Name, len(keyBytes))
		var sb strings.Builder
		if spec, ok := PostQuantumSpecs[alg.OID]; ok {
			sb.WriteString(fmt.Sprintf("抗量子算法参数集: %s\n标准规范: %s | 安全等级: %s\n", spec.Name, spec.Standard, spec.SecurityCategory))
			if spec.ExpectedPubKeyLen > 0 {
				if len(keyBytes) == spec.ExpectedPubKeyLen {
					sb.WriteString(fmt.Sprintf("公钥长度校验: %d 字节（符合 %s 标准长度）\n", len(keyBytes), spec.Name))
				} else {
					sb.WriteString(fmt.Sprintf("公钥实际长度: %d 字节（%s 标准纯公钥为 %d 字节）\n", len(keyBytes), spec.Name, spec.ExpectedPubKeyLen))
				}
			} else {
				sb.WriteString(fmt.Sprintf("公钥实际长度: %d 字节\n", len(keyBytes)))
			}
		} else {
			sb.WriteString(fmt.Sprintf("抗量子公钥 (%s): %d 字节\n", alg.Name, len(keyBytes)))
		}
		sb.WriteString("原始公钥字节 (SPKI BIT STRING Hex):\n")
		sb.WriteString(FormatHexBlockPreview(keyBytes, 256, false))
		details.ExtraDetail = sb.String()

	default:
		if len(keyBytes) > 0 {
			details.Summary = fmt.Sprintf("%s (%d 字节)", alg.Name, len(keyBytes))
		} else {
			details.Summary = alg.Name
		}
		details.ExtraDetail = fmt.Sprintf("原始公钥字节 (%d 字节):\n%s", len(keyBytes), FormatHexBlockPreview(keyBytes, 256, false))
	}

	return details
}

func parseRSAPublicKeyDER(keyBytes []byte) (bits int, modulus []byte, exponent *big.Int, ok bool) {
	node, err := parseExactTLV(keyBytes)
	if err != nil || node.Class != 0 || node.Tag != 16 || !node.Constructed || len(node.Children) < 2 {
		return 0, nil, nil, false
	}
	modNode := node.Children[0]
	expNode := node.Children[1]
	if modNode.Class != 0 || modNode.Tag != 2 || expNode.Class != 0 || expNode.Tag != 2 {
		return 0, nil, nil, false
	}
	sigMod := trimLeadingZeroForPositiveSerial(modNode.Content)
	return significantBitLength(modNode.Content), sigMod, new(big.Int).SetBytes(expNode.Content), true
}

func parseECPointInfo(keyBytes []byte, curveOID string) (bits int, detail string, ok bool) {
	if len(keyBytes) < 2 {
		return 0, "", false
	}
	switch keyBytes[0] {
	case 0x04:
		if (len(keyBytes)-1)%2 != 0 {
			return 0, "", false
		}
		coordLen := (len(keyBytes) - 1) / 2
		bits = coordLen * 8
		if curveOID == "1.3.132.0.35" && coordLen == 66 {
			bits = 521
		}
		x := hex.EncodeToString(keyBytes[1 : 1+coordLen])
		y := hex.EncodeToString(keyBytes[1+coordLen:])
		return bits, fmt.Sprintf("未压缩点 (0x04, 每坐标 %d 字节)\nX: %s\nY: %s", coordLen, x, y), true
	case 0x02, 0x03:
		coordLen := len(keyBytes) - 1
		bits = coordLen * 8
		if curveOID == "1.3.132.0.35" && coordLen == 66 {
			bits = 521
		}
		return bits, fmt.Sprintf("压缩点 (0x%02X)\nX: %s", keyBytes[0], hex.EncodeToString(keyBytes[1:])), true
	default:
		return 0, "", false
	}
}

func significantBitLength(content []byte) int {
	i := 0
	for i < len(content) && content[i] == 0 {
		i++
	}
	if i >= len(content) {
		return 0
	}
	bits := (len(content) - 1 - i) * 8
	b := content[i]
	for b != 0 {
		bits++
		b >>= 1
	}
	return bits
}

func trimLeadingZeroForPositiveSerial(b []byte) []byte {
	for len(b) > 1 && b[0] == 0x00 {
		b = b[1:]
	}
	return b
}

func cleanEncodedString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func decodeBase64OrHex(cleaned string) (decoded []byte, isHex bool, err error) {
	// 若全部为十六进制字符且长度偶数，注意：纯十六进制串也可能是合法 Base64，但 X.509 DER 十六进制必然以 "30" 开头（Base64 的 "30..." 解码首字节为 0xDF，绝不是 0x30！）
	if len(cleaned)%2 == 0 && (strings.HasPrefix(cleaned, "30") || strings.HasPrefix(cleaned, "308")) {
		if h, hexErr := hex.DecodeString(cleaned); hexErr == nil && len(h) >= 4 && h[0] == 0x30 {
			return h, true, nil
		}
	}

	padded := cleaned
	if rem := len(padded) % 4; rem == 2 {
		padded += "=="
	} else if rem == 3 {
		padded += "="
	}

	if b, b64Err := base64.StdEncoding.DecodeString(padded); b64Err == nil {
		return b, false, nil
	}
	if b, urlErr := base64.URLEncoding.DecodeString(padded); urlErr == nil {
		return b, false, nil
	}
	if h, hexErr := hex.DecodeString(cleaned); hexErr == nil {
		return h, true, nil
	}
	return nil, false, fmt.Errorf("既不是有效的 Base64 也不是有效的 Hex 编码")
}

// CheckParentChildRelation 校验证书链中子证书与父证书的结构与签名关系（兼容抗量子证书链）
func CheckParentChildRelation(child, parent *ParsedCertificate) (sigSummary string, structSummary string) {
	// 1. 结构链匹配（Issuer == Subject 及 AKI == SKI）
	dnMatched := bytes.Equal(child.RawIssuer, parent.RawSubject) || child.Issuer == parent.Subject

	akiMatched := true
	if len(child.AuthorityKeyId) > 0 && len(parent.SubjectKeyId) > 0 {
		akiMatched = bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId)
	}

	if dnMatched && akiMatched {
		structSummary = "✅ 颁发者/主体 DN 与密钥标识符 (AKI/SKI) 匹配"
	} else if !dnMatched {
		structSummary = fmt.Sprintf("❌ 颁发者 DN (%s) 与上级主体 DN (%s) 不匹配", child.Issuer, parent.Subject)
	} else {
		structSummary = "❌ 子证书 AKI 与上级证书 SKI 不匹配"
	}

	// 2. 密码学验签检查
	if child.TypedCert != nil && parent.TypedCert != nil &&
		child.TypedCert.SignatureAlgorithm != gm.UnknownSignatureAlgorithm &&
		parent.TypedCert.PublicKeyAlgorithm != gm.UnknownPublicKeyAlgorithm &&
		parent.TypedCert.PublicKey != nil {
		if err := child.TypedCert.CheckSignatureFrom(parent.TypedCert); err != nil {
			sigSummary = fmt.Sprintf("❌ 签名验证失败: %v", err)
		} else {
			sigSummary = "✅ 密码学签名验证通过"
		}
		return sigSummary, structSummary
	}

	if child.SignatureAlgorithm.IsPostQuantum || parent.PublicKeyAlgorithm.IsPostQuantum {
		sigSummary = fmt.Sprintf("ℹ️ 抗量子签名算法 %s（当前运行时未内置密码学验签器，已完成证书链结构关联校验）", child.SignatureAlgorithm.Name)
	} else {
		sigSummary = fmt.Sprintf("ℹ️ 算法 %s 暂未内置密码学验签支持（已完成结构关联校验）", child.SignatureAlgorithm.Name)
	}
	return sigSummary, structSummary
}
