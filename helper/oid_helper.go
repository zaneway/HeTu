package helper

import (
	"encoding/asn1"
	"fmt"
	"strings"
)

// BilingualName 中英文双语名称定义
type BilingualName struct {
	Chinese string
	English string
}

// PQKeySpec 抗量子算法参数规范说明（仅用于展示参考，不替代证书实际编码长度）
type PQKeySpec struct {
	Name              string
	Standard          string
	SecurityCategory  string
	ExpectedPubKeyLen int // 标准公钥字节数（0 表示不固定）
	ExpectedSigLen    int // 标准签名字节数（0 表示可变，如 Falcon）
}

// DNAttributeNames X.509 专有名称 (DN) 属性 OID 映射
var DNAttributeNames = map[string]BilingualName{
	"2.5.4.3":                    {Chinese: "通用名称", English: "Common Name"},
	"2.5.4.4":                    {Chinese: "姓氏", English: "Surname"},
	"2.5.4.5":                    {Chinese: "序列号", English: "Serial Number"},
	"2.5.4.6":                    {Chinese: "国家", English: "Country"},
	"2.5.4.7":                    {Chinese: "地区", English: "Locality"},
	"2.5.4.8":                    {Chinese: "省/州", English: "State or Province"},
	"2.5.4.9":                    {Chinese: "街道", English: "Street Address"},
	"2.5.4.10":                   {Chinese: "组织", English: "Organization"},
	"2.5.4.11":                   {Chinese: "部门", English: "Organizational Unit"},
	"2.5.4.12":                   {Chinese: "职务", English: "Title"},
	"2.5.4.42":                   {Chinese: "名字", English: "Given Name"},
	"1.2.840.113549.1.9.1":       {Chinese: "电子邮件", English: "Email Address"},
	"0.9.2342.19200300.100.1.1":  {Chinese: "用户ID", English: "User ID"},
	"0.9.2342.19200300.100.1.25": {Chinese: "域组件", English: "Domain Component"},
}

// DNAttributeShortNames X.509 DN 属性缩写
var DNAttributeShortNames = map[string]string{
	"2.5.4.3":                    "CN",
	"2.5.4.4":                    "SN",
	"2.5.4.5":                    "serialNumber",
	"2.5.4.6":                    "C",
	"2.5.4.7":                    "L",
	"2.5.4.8":                    "ST",
	"2.5.4.9":                    "street",
	"2.5.4.10":                   "O",
	"2.5.4.11":                   "OU",
	"2.5.4.12":                   "title",
	"2.5.4.42":                   "GN",
	"1.2.840.113549.1.9.1":       "emailAddress",
	"0.9.2342.19200300.100.1.1":  "UID",
	"0.9.2342.19200300.100.1.25": "DC",
}

// AlgorithmOIDNames 公钥算法、签名算法与哈希算法 OID 规范名称映射（对齐 certglass 及 NIST FIPS 203/204/205、GM/T 标准）
var AlgorithmOIDNames = map[string]string{
	// RSA 系列
	"1.2.840.113549.1.1.1":  "RSA",
	"1.2.840.113549.1.1.2":  "MD2 with RSA",
	"1.2.840.113549.1.1.4":  "MD5 with RSA",
	"1.2.840.113549.1.1.5":  "SHA-1 with RSA",
	"1.2.840.113549.1.1.7":  "RSAES-OAEP",
	"1.2.840.113549.1.1.8":  "MGF1",
	"1.2.840.113549.1.1.10": "RSA-PSS",
	"1.2.840.113549.1.1.11": "SHA-256 with RSA",
	"1.2.840.113549.1.1.12": "SHA-384 with RSA",
	"1.2.840.113549.1.1.13": "SHA-512 with RSA",
	"1.2.840.113549.1.1.14": "SHA-224 with RSA",
	"1.2.840.113549.1.1.15": "SHA-512/224 with RSA",
	"1.2.840.113549.1.1.16": "SHA-512/256 with RSA",

	// DSA 系列
	"1.2.840.10040.4.1":      "DSA",
	"1.2.840.10040.4.3":      "DSA with SHA-1",
	"2.16.840.1.101.3.4.3.1": "DSA with SHA-224",
	"2.16.840.1.101.3.4.3.2": "DSA with SHA-256",

	// ECDSA 系列
	"1.2.840.10045.2.1":   "ECDSA",
	"1.2.840.10045.4.1":   "ECDSA with SHA-1",
	"1.2.840.10045.4.3.1": "ECDSA with SHA-224",
	"1.2.840.10045.4.3.2": "ECDSA with SHA-256",
	"1.2.840.10045.4.3.3": "ECDSA with SHA-384",
	"1.2.840.10045.4.3.4": "ECDSA with SHA-512",

	// EdDSA / Montgomery (RFC 8410)
	"1.3.101.110": "X25519",
	"1.3.101.111": "X448",
	"1.3.101.112": "Ed25519",
	"1.3.101.113": "Ed448",

	// 国密算法 (GM/T 0006)
	"1.2.156.10197.1.104": "SM4",
	"1.2.156.10197.1.301": "SM2",
	"1.2.156.10197.1.401": "SM3",
	"1.2.156.10197.1.501": "SM2 with SM3",
	"1.2.156.10197.1.502": "SM2 with SHA-1",
	"1.2.156.10197.1.503": "SM2 with SHA-256",
	"1.2.156.10197.1.504": "SM2 with SM3 (key exchange)",

	// NIST CSOR 纯 ML-DSA (FIPS 204 / RFC 9881)
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",

	// NIST CSOR 纯 SLH-DSA (FIPS 205)，s=small，f=fast
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",

	// NIST CSOR Pre-Hash HashML-DSA (FIPS 204)
	"2.16.840.1.101.3.4.3.32": "HashML-DSA-44-with-SHA512",
	"2.16.840.1.101.3.4.3.33": "HashML-DSA-65-with-SHA512",
	"2.16.840.1.101.3.4.3.34": "HashML-DSA-87-with-SHA512",

	// NIST CSOR ML-KEM 密钥封装机制 (FIPS 203)
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",

	// Open Quantum Safe (OQS) Falcon 标识符（保留原始 OID 以支持互操作）
	"1.3.9999.3.11": "Falcon-512",
	"1.3.9999.3.14": "Falcon-1024",
	"1.3.9999.3.6":  "Falcon-512 (OQS Legacy)",
	"1.3.9999.3.9":  "Falcon-1024 (OQS Legacy)",

	// OQS / Round-3 Dilithium 常见实验证书兼容标识符
	"1.3.6.1.4.1.2.267.7.4.4": "Dilithium2",
	"1.3.6.1.4.1.2.267.7.6.5": "Dilithium3",
	"1.3.6.1.4.1.2.267.7.8.7": "Dilithium5",

	// 常见哈希算法 OID
	"1.3.14.3.2.26":           "SHA-1",
	"2.16.840.1.101.3.4.2.1":  "SHA-256",
	"2.16.840.1.101.3.4.2.2":  "SHA-384",
	"2.16.840.1.101.3.4.2.3":  "SHA-512",
	"2.16.840.1.101.3.4.2.4":  "SHA-224",
	"2.16.840.1.101.3.4.2.8":  "SHA3-256",
	"2.16.840.1.101.3.4.2.9":  "SHA3-384",
	"2.16.840.1.101.3.4.2.10": "SHA3-512",
	"2.16.840.1.101.3.4.2.11": "SHAKE128",
	"2.16.840.1.101.3.4.2.12": "SHAKE256",

	// PKCS#7 / CMS 内容类型 OID
	"1.2.840.113549.1.7.1":    "PKCS#7 Data",
	"1.2.840.113549.1.7.2":    "PKCS#7 SignedData",
	"1.2.840.113549.1.7.3":    "PKCS#7 EnvelopedData",
	"1.2.156.10197.6.1.4.2.1": "SM2 Data",
	"1.2.156.10197.6.1.4.2.2": "SM2 SignedData",
	"1.2.156.10197.6.1.4.2.3": "SM2 EnvelopedData",
}

// PostQuantumSpecs 抗量子算法标准参数表
var PostQuantumSpecs = map[string]PQKeySpec{
	"2.16.840.1.101.3.4.3.17": {Name: "ML-DSA-44", Standard: "NIST FIPS 204", SecurityCategory: "NIST Level 2", ExpectedPubKeyLen: 1312, ExpectedSigLen: 2420},
	"2.16.840.1.101.3.4.3.18": {Name: "ML-DSA-65", Standard: "NIST FIPS 204", SecurityCategory: "NIST Level 3", ExpectedPubKeyLen: 1952, ExpectedSigLen: 3309},
	"2.16.840.1.101.3.4.3.19": {Name: "ML-DSA-87", Standard: "NIST FIPS 204", SecurityCategory: "NIST Level 5", ExpectedPubKeyLen: 2592, ExpectedSigLen: 4627},
	"2.16.840.1.101.3.4.3.32": {Name: "HashML-DSA-44-with-SHA512", Standard: "NIST FIPS 204 (Pre-Hash)", SecurityCategory: "NIST Level 2", ExpectedPubKeyLen: 1312, ExpectedSigLen: 2420},
	"2.16.840.1.101.3.4.3.33": {Name: "HashML-DSA-65-with-SHA512", Standard: "NIST FIPS 204 (Pre-Hash)", SecurityCategory: "NIST Level 3", ExpectedPubKeyLen: 1952, ExpectedSigLen: 3309},
	"2.16.840.1.101.3.4.3.34": {Name: "HashML-DSA-87-with-SHA512", Standard: "NIST FIPS 204 (Pre-Hash)", SecurityCategory: "NIST Level 5", ExpectedPubKeyLen: 2592, ExpectedSigLen: 4627},

	"2.16.840.1.101.3.4.3.20": {Name: "SLH-DSA-SHA2-128s", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 1 (Small)", ExpectedPubKeyLen: 32, ExpectedSigLen: 7856},
	"2.16.840.1.101.3.4.3.21": {Name: "SLH-DSA-SHA2-128f", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 1 (Fast)", ExpectedPubKeyLen: 32, ExpectedSigLen: 17088},
	"2.16.840.1.101.3.4.3.22": {Name: "SLH-DSA-SHA2-192s", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 3 (Small)", ExpectedPubKeyLen: 48, ExpectedSigLen: 16224},
	"2.16.840.1.101.3.4.3.23": {Name: "SLH-DSA-SHA2-192f", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 3 (Fast)", ExpectedPubKeyLen: 48, ExpectedSigLen: 35664},
	"2.16.840.1.101.3.4.3.24": {Name: "SLH-DSA-SHA2-256s", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 5 (Small)", ExpectedPubKeyLen: 64, ExpectedSigLen: 29792},
	"2.16.840.1.101.3.4.3.25": {Name: "SLH-DSA-SHA2-256f", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 5 (Fast)", ExpectedPubKeyLen: 64, ExpectedSigLen: 49856},
	"2.16.840.1.101.3.4.3.26": {Name: "SLH-DSA-SHAKE-128s", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 1 (Small)", ExpectedPubKeyLen: 32, ExpectedSigLen: 7856},
	"2.16.840.1.101.3.4.3.27": {Name: "SLH-DSA-SHAKE-128f", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 1 (Fast)", ExpectedPubKeyLen: 32, ExpectedSigLen: 17088},
	"2.16.840.1.101.3.4.3.28": {Name: "SLH-DSA-SHAKE-192s", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 3 (Small)", ExpectedPubKeyLen: 48, ExpectedSigLen: 16224},
	"2.16.840.1.101.3.4.3.29": {Name: "SLH-DSA-SHAKE-192f", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 3 (Fast)", ExpectedPubKeyLen: 48, ExpectedSigLen: 35664},
	"2.16.840.1.101.3.4.3.30": {Name: "SLH-DSA-SHAKE-256s", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 5 (Small)", ExpectedPubKeyLen: 64, ExpectedSigLen: 29792},
	"2.16.840.1.101.3.4.3.31": {Name: "SLH-DSA-SHAKE-256f", Standard: "NIST FIPS 205", SecurityCategory: "NIST Level 5 (Fast)", ExpectedPubKeyLen: 64, ExpectedSigLen: 49856},

	"2.16.840.1.101.3.4.4.1": {Name: "ML-KEM-512", Standard: "NIST FIPS 203", SecurityCategory: "NIST Level 1", ExpectedPubKeyLen: 800},
	"2.16.840.1.101.3.4.4.2": {Name: "ML-KEM-768", Standard: "NIST FIPS 203", SecurityCategory: "NIST Level 3", ExpectedPubKeyLen: 1184},
	"2.16.840.1.101.3.4.4.3": {Name: "ML-KEM-1024", Standard: "NIST FIPS 203", SecurityCategory: "NIST Level 5", ExpectedPubKeyLen: 1568},

	"1.3.9999.3.11": {Name: "Falcon-512", Standard: "OQS Falcon (非 NIST CSOR 分支)", SecurityCategory: "NIST Level 1", ExpectedPubKeyLen: 897},
	"1.3.9999.3.14": {Name: "Falcon-1024", Standard: "OQS Falcon (非 NIST CSOR 分支)", SecurityCategory: "NIST Level 5", ExpectedPubKeyLen: 1793},
	"1.3.9999.3.6":  {Name: "Falcon-512 (OQS Legacy)", Standard: "OQS Falcon Legacy", SecurityCategory: "NIST Level 1", ExpectedPubKeyLen: 897},
	"1.3.9999.3.9":  {Name: "Falcon-1024 (OQS Legacy)", Standard: "OQS Falcon Legacy", SecurityCategory: "NIST Level 5", ExpectedPubKeyLen: 1793},

	"1.3.6.1.4.1.2.267.7.4.4": {Name: "Dilithium2", Standard: "CRYSTALS-Dilithium Round 3", SecurityCategory: "NIST Level 2", ExpectedPubKeyLen: 1312, ExpectedSigLen: 2420},
	"1.3.6.1.4.1.2.267.7.6.5": {Name: "Dilithium3", Standard: "CRYSTALS-Dilithium Round 3", SecurityCategory: "NIST Level 3", ExpectedPubKeyLen: 1952, ExpectedSigLen: 3293},
	"1.3.6.1.4.1.2.267.7.8.7": {Name: "Dilithium5", Standard: "CRYSTALS-Dilithium Round 3", SecurityCategory: "NIST Level 5", ExpectedPubKeyLen: 2592, ExpectedSigLen: 4595},
}

// CurveOIDNames 椭圆曲线参数 OID 映射
var CurveOIDNames = map[string]string{
	"1.2.840.10045.3.1.7": "P-256",
	"1.3.132.0.34":        "P-384",
	"1.3.132.0.35":        "P-521",
	"1.3.132.0.10":        "secp256k1",
	"1.2.156.10197.1.301": "SM2",
}

// ExtensionOIDNames X.509 标准扩展 OID 映射
var ExtensionOIDNames = map[string]BilingualName{
	"2.5.29.9":                 {Chinese: "主体目录属性", English: "Subject Directory Attributes"},
	"2.5.29.14":                {Chinese: "主题密钥标识符", English: "Subject Key Identifier"},
	"2.5.29.15":                {Chinese: "密钥用法", English: "Key Usage"},
	"2.5.29.17":                {Chinese: "主题备用名称", English: "Subject Alternative Name"},
	"2.5.29.18":                {Chinese: "颁发者备用名称", English: "Issuer Alternative Name"},
	"2.5.29.19":                {Chinese: "基本约束", English: "Basic Constraints"},
	"2.5.29.20":                {Chinese: "CRL 编号", English: "CRL Number"},
	"2.5.29.21":                {Chinese: "吊销原因", English: "Reason Code"},
	"2.5.29.30":                {Chinese: "名称约束", English: "Name Constraints"},
	"2.5.29.31":                {Chinese: "CRL 分发点", English: "CRL Distribution Points"},
	"2.5.29.32":                {Chinese: "证书策略", English: "Certificate Policies"},
	"2.5.29.35":                {Chinese: "颁发机构密钥标识符", English: "Authority Key Identifier"},
	"2.5.29.37":                {Chinese: "扩展密钥用法", English: "Extended Key Usage"},
	"1.3.6.1.5.5.7.1.1":        {Chinese: "颁发机构信息访问", English: "Authority Information Access"},
	"1.3.6.1.5.5.7.1.11":       {Chinese: "主体信息访问", English: "Subject Information Access"},
	"1.3.6.1.4.1.11129.2.4.2":  {Chinese: "证书透明度 SCT 列表", English: "Signed Certificate Timestamp List"},
	"1.2.156.112562.2.3.2.4":   {Chinese: "增量证书描述符", English: "DeltaCertificateDescriptor"},
	"2.16.840.1.114027.80.6.1": {Chinese: "增量证书描述符", English: "DeltaCertificateDescriptor"},
}

// ExtendedKeyUsageOIDNames 扩展密钥用法 (EKU) OID 映射
var ExtendedKeyUsageOIDNames = map[string]BilingualName{
	"1.3.6.1.5.5.7.3.1":       {Chinese: "服务器身份验证", English: "serverAuth"},
	"1.3.6.1.5.5.7.3.2":       {Chinese: "客户端身份验证", English: "clientAuth"},
	"1.3.6.1.5.5.7.3.3":       {Chinese: "代码签名", English: "codeSigning"},
	"1.3.6.1.5.5.7.3.4":       {Chinese: "电子邮件保护", English: "emailProtection"},
	"1.3.6.1.5.5.7.3.5":       {Chinese: "IPsec 端系统", English: "ipsecEndSystem"},
	"1.3.6.1.5.5.7.3.6":       {Chinese: "IPsec 隧道终止", English: "ipsecTunnel"},
	"1.3.6.1.5.5.7.3.7":       {Chinese: "IPsec 用户", English: "ipsecUser"},
	"1.3.6.1.5.5.7.3.8":       {Chinese: "时间戳", English: "timeStamping"},
	"1.3.6.1.5.5.7.3.9":       {Chinese: "OCSP 响应签名", English: "OCSPSigning"},
	"2.5.29.37.0":             {Chinese: "任意扩展用途", English: "anyExtendedKeyUsage"},
	"1.3.6.1.4.1.311.10.3.1":  {Chinese: "Microsoft 内核代码签名", English: "Microsoft Kernel Code Signing"},
	"1.3.6.1.4.1.311.10.3.12": {Chinese: "文档签名", English: "Document Signing"},
}

// AccessMethodOIDNames AIA / SIA 访问方法 OID 映射
var AccessMethodOIDNames = map[string]BilingualName{
	"1.3.6.1.5.5.7.48.1": {Chinese: "OCSP 服务", English: "OCSP"},
	"1.3.6.1.5.5.7.48.2": {Chinese: "CA 证书签发者", English: "CA Issuers"},
	"1.3.6.1.5.5.7.48.3": {Chinese: "时间戳服务", English: "Time Stamping"},
	"1.3.6.1.5.5.7.48.5": {Chinese: "CA 存储库 / CRL 分发", English: "CA Repository"},
}

// PolicyQualifierOIDNames 证书策略限定词 OID 映射
var PolicyQualifierOIDNames = map[string]BilingualName{
	"1.3.6.1.5.5.7.2.1": {Chinese: "CPS 指针", English: "CPS URI"},
	"1.3.6.1.5.5.7.2.2": {Chinese: "用户通知", English: "User Notice"},
}

// IsPostQuantumOID 判断 OID 是否属于抗量子密码算法
func IsPostQuantumOID(oid string) bool {
	if _, ok := PostQuantumSpecs[oid]; ok {
		return true
	}
	return false
}

// IsPublicStandardExtension 判断扩展 OID 是否属于公开标准分支（X.509 2.5.29.* 或 PKIX 1.3.6.1.5.5.7.1.*）
func IsPublicStandardExtension(oid string) bool {
	return strings.HasPrefix(oid, "2.5.29.") || strings.HasPrefix(oid, "1.3.6.1.5.5.7.1.")
}

// CurveOIDFromDER 从 AlgorithmIdentifier.Parameters DER 字节中解析命名曲线 OID
func CurveOIDFromDER(der []byte) string {
	if len(der) < 2 {
		return ""
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(der, &oid)
	if err != nil || len(rest) != 0 {
		return ""
	}
	return oid.String()
}

// rsaPSSHashFromDER 尝试从 RSA-PSS 参数中提取哈希算法名称
func rsaPSSHashFromDER(der []byte) string {
	if len(der) < 2 {
		return ""
	}
	type pssParams struct {
		Hash asn1.RawValue `asn1:"optional,explicit,tag:0"`
	}
	var params pssParams
	if _, err := asn1.Unmarshal(der, &params); err != nil || len(params.Hash.Bytes) == 0 {
		return ""
	}
	var hashAlg struct {
		Algorithm asn1.ObjectIdentifier
	}
	if _, err := asn1.Unmarshal(params.Hash.Bytes, &hashAlg); err != nil {
		return ""
	}
	if name, ok := AlgorithmOIDNames[hashAlg.Algorithm.String()]; ok {
		return name
	}
	return hashAlg.Algorithm.String()
}

// AlgorithmName 根据 OID 与可选参数返回规范算法名称（对齐 certglass OIDNames.algorithmName）
func AlgorithmName(oid string, parametersDER []byte) string {
	if oid == "" {
		return "未知算法"
	}
	if oid == "1.2.840.10045.2.1" && len(parametersDER) > 0 {
		if curveOID := CurveOIDFromDER(parametersDER); curveOID != "" {
			curveName, ok := CurveOIDNames[curveOID]
			if !ok {
				curveName = curveOID
			}
			return fmt.Sprintf("ECDSA（%s）", curveName)
		}
	}
	if oid == "1.2.840.113549.1.1.10" && len(parametersDER) > 0 {
		if hashName := rsaPSSHashFromDER(parametersDER); hashName != "" {
			return fmt.Sprintf("RSA-PSS（%s）", hashName)
		}
	}
	if name, ok := AlgorithmOIDNames[oid]; ok {
		return name
	}
	return fmt.Sprintf("未知算法（%s）", oid)
}

// AlgorithmDisplayWithOID 返回包含规范算法名与原始点分 OID 的展示文本
func AlgorithmDisplayWithOID(oid string, parametersDER []byte) string {
	if oid == "" {
		return "未知算法"
	}
	if oid == "1.2.840.10045.2.1" && len(parametersDER) > 0 {
		if curveOID := CurveOIDFromDER(parametersDER); curveOID != "" {
			curveName, ok := CurveOIDNames[curveOID]
			if !ok {
				curveName = curveOID
			}
			return fmt.Sprintf("ECDSA（%s） (%s, 曲线 %s)", curveName, oid, curveOID)
		}
	}
	if name, ok := AlgorithmOIDNames[oid]; ok {
		if oid == "1.2.840.113549.1.1.10" && len(parametersDER) > 0 {
			if hashName := rsaPSSHashFromDER(parametersDER); hashName != "" {
				return fmt.Sprintf("RSA-PSS（%s） (%s)", hashName, oid)
			}
		}
		return fmt.Sprintf("%s (%s)", name, oid)
	}
	return fmt.Sprintf("未知算法 (%s)", oid)
}

// LookupOIDName 在所有注册表中查找任意 OID 的可读名称（用于 ASN.1 树展示）
func LookupOIDName(oid string) (string, bool) {
	if name, ok := AlgorithmOIDNames[oid]; ok {
		return name, true
	}
	if name, ok := CurveOIDNames[oid]; ok && oid != "1.2.156.10197.1.301" {
		return "Curve " + name, true
	}
	if attr, ok := DNAttributeNames[oid]; ok {
		if short, hasShort := DNAttributeShortNames[oid]; hasShort {
			return fmt.Sprintf("%s / %s", short, attr.Chinese), true
		}
		return fmt.Sprintf("%s / %s", attr.English, attr.Chinese), true
	}
	if ext, ok := ExtensionOIDNames[oid]; ok {
		return fmt.Sprintf("%s (%s)", ext.Chinese, ext.English), true
	}
	if eku, ok := ExtendedKeyUsageOIDNames[oid]; ok {
		return fmt.Sprintf("%s (%s)", eku.Chinese, eku.English), true
	}
	if aia, ok := AccessMethodOIDNames[oid]; ok {
		return fmt.Sprintf("%s (%s)", aia.Chinese, aia.English), true
	}
	if pq, ok := PolicyQualifierOIDNames[oid]; ok {
		return fmt.Sprintf("%s (%s)", pq.Chinese, pq.English), true
	}
	return "", false
}
