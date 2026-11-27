package helper

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// encodeTLV 构造测试用 DER TLV 字节
func encodeTLV(tag byte, content []byte) []byte {
	var out []byte
	out = append(out, tag)
	l := len(content)
	switch {
	case l < 0x80:
		out = append(out, byte(l))
	case l <= 0xFF:
		out = append(out, 0x81, byte(l))
	case l <= 0xFFFF:
		out = append(out, 0x82, byte(l>>8), byte(l&0xFF))
	default:
		out = append(out, 0x83, byte(l>>16), byte((l>>8)&0xFF), byte(l&0xFF))
	}
	out = append(out, content...)
	return out
}

func encodeOIDDER(dotted string) []byte {
	parts := strings.Split(dotted, ".")
	ints := make([]int, len(parts))
	for i, p := range parts {
		var v int
		fmt.Sscanf(p, "%d", &v)
		ints[i] = v
	}
	b, err := asn1.Marshal(asn1.ObjectIdentifier(ints))
	if err != nil {
		panic(err)
	}
	return b
}

func buildSyntheticCertDER(pubKeyAlgOID string, pubKeyParamsDER []byte, pubKeyRaw []byte, sigAlgOID string, sigRaw []byte, extensionsDER []byte) []byte {
	cnAttr := encodeTLV(0x30, append(encodeOIDDER("2.5.4.3"), encodeTLV(0x0C, []byte("PQC-Test-Cert"))...))
	name := encodeTLV(0x30, encodeTLV(0x31, cnAttr))

	nb := encodeTLV(0x17, []byte("260101000000Z"))
	na := encodeTLV(0x18, []byte("20560510155959Z"))
	validity := encodeTLV(0x30, append(nb, na...))

	algContent := encodeOIDDER(pubKeyAlgOID)
	if len(pubKeyParamsDER) > 0 {
		algContent = append(algContent, pubKeyParamsDER...)
	}
	spkiAlg := encodeTLV(0x30, algContent)
	spkiKey := encodeTLV(0x03, append([]byte{0x00}, pubKeyRaw...))
	spki := encodeTLV(0x30, append(spkiAlg, spkiKey...))

	sigAlg := encodeTLV(0x30, encodeOIDDER(sigAlgOID))

	var tbsBody []byte
	tbsBody = append(tbsBody, encodeTLV(0xA0, encodeTLV(0x02, []byte{0x02}))...) // v3
	tbsBody = append(tbsBody, encodeTLV(0x02, []byte{0x2E, 0x69, 0xCE, 0x21})...)
	tbsBody = append(tbsBody, sigAlg...)
	tbsBody = append(tbsBody, name...)
	tbsBody = append(tbsBody, validity...)
	tbsBody = append(tbsBody, name...)
	tbsBody = append(tbsBody, spki...)
	if len(extensionsDER) > 0 {
		tbsBody = append(tbsBody, encodeTLV(0xA3, encodeTLV(0x30, extensionsDER))...)
	}

	tbs := encodeTLV(0x30, tbsBody)
	sigBitString := encodeTLV(0x03, append([]byte{0x00}, sigRaw...))
	return encodeTLV(0x30, append(append(tbs, sigAlg...), sigBitString...))
}

func TestPostQuantumOIDsAndPublicKeyLengths(t *testing.T) {
	cases := []struct {
		oid        string
		wantName   string
		pubKeySize int
		sigSize    int
	}{
		{"2.16.840.1.101.3.4.3.17", "ML-DSA-44", 1312, 2420},
		{"2.16.840.1.101.3.4.3.18", "ML-DSA-65", 1952, 3309},
		{"2.16.840.1.101.3.4.3.19", "ML-DSA-87", 2592, 4627},
		{"2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", 32, 7856},
		{"2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f", 32, 17088},
		{"2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s", 48, 16224},
		{"2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f", 48, 35664},
		{"2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s", 64, 29792},
		{"2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f", 64, 49856},
		{"2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s", 32, 7856},
		{"2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f", 32, 17088},
		{"2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s", 48, 16224},
		{"2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f", 48, 35664},
		{"2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s", 64, 29792},
		{"2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f", 64, 49856},
		{"2.16.840.1.101.3.4.3.32", "HashML-DSA-44-with-SHA512", 1312, 2420},
		{"2.16.840.1.101.3.4.4.2", "ML-KEM-768", 1184, 2420},
		{"1.3.9999.3.11", "Falcon-512", 897, 666},
		{"1.3.9999.3.14", "Falcon-1024", 1793, 1280},
	}

	for _, tc := range cases {
		t.Run(tc.wantName, func(t *testing.T) {
			pubKey := bytes.Repeat([]byte{0xA5}, tc.pubKeySize)
			sig := bytes.Repeat([]byte{0x5A}, tc.sigSize)
			sigOID := tc.oid
			if strings.HasPrefix(tc.oid, "2.16.840.1.101.3.4.4.") {
				sigOID = "2.16.840.1.101.3.4.3.17" // KEM 证书由签名算法签发
			}

			der := buildSyntheticCertDER(tc.oid, nil, pubKey, sigOID, sig, nil)
			cert, err := ParseCertificateDetailed(der)
			if err != nil {
				t.Fatalf("ParseCertificateDetailed failed: %v", err)
			}

			if cert.PublicKeyAlgorithm.OID != tc.oid {
				t.Errorf("got pubKey OID %q, want %q", cert.PublicKeyAlgorithm.OID, tc.oid)
			}
			if cert.PublicKeyAlgorithm.Name != tc.wantName {
				t.Errorf("got pubKey Name %q, want %q", cert.PublicKeyAlgorithm.Name, tc.wantName)
			}
			wantSummary := fmt.Sprintf("%s (%d 字节)", tc.wantName, tc.pubKeySize)
			if cert.PublicKey.Summary != wantSummary {
				t.Errorf("got PublicKey.Summary %q, want %q", cert.PublicKey.Summary, wantSummary)
			}
			if cert.PublicKey.BitLength != 0 {
				t.Errorf("PQC BitLength should be 0, got %d", cert.PublicKey.BitLength)
			}
			if len(cert.PublicKey.KeyBytes) != tc.pubKeySize {
				t.Errorf("got KeyBytes len %d, want %d", len(cert.PublicKey.KeyBytes), tc.pubKeySize)
			}
			if len(cert.SignatureBytes) != tc.sigSize {
				t.Errorf("got SignatureBytes len %d, want %d", len(cert.SignatureBytes), tc.sigSize)
			}
			if cert.ParseStatus != "partial" {
				t.Errorf("expected partial status for PQC cert, got %q", cert.ParseStatus)
			}

			// 同时验证 ASN.1 树对超大抗量子签名（如 49856 字节 SLH-DSA）及 OID 的解析
			asn1Root := ParseAsn1(der)
			if asn1Root.Error != "" {
				t.Errorf("ParseAsn1 failed on %s cert: %s", tc.wantName, asn1Root.Error)
			}
			oidText, err := ParseObjectIdentifierSafe(encodeOIDDER(tc.oid))
			if err != nil || !strings.Contains(oidText, tc.wantName) {
				t.Errorf("ParseObjectIdentifierSafe(%s) = %q, %v; want contains %q", tc.oid, oidText, err, tc.wantName)
			}
		})
	}
}

func TestRealSM2AndRSACertificates(t *testing.T) {
	// 项目内置的真实 BJCA SM2 与 RSA-2048 公开测试证书样本
	sm2B64 := "MIICETCCAbWgAwIBAgINKl81oFaaablKOp0YTjAMBggqgRzPVQGDdQUAMGExCzAJBgNVBAYMAkNOMQ0wCwYDVQQKDARCSkNBMSUwIwYDVQQLDBxCSkNBIEFueXdyaXRlIFRydXN0IFNlcnZpY2VzMRwwGgYDVQQDDBNUcnVzdC1TaWduIFNNMiBDQS0xMB4XDTIwMDgxMzIwMTkzNFoXDTIwMTAyNDE1NTk1OVowHjELMAkGA1UEBgwCQ04xDzANBgNVBAMMBuWGr+i9rDBZMBMGByqGSM49AgEGCCqBHM9VAYItA0IABAIF97Sqq0Rv616L2PjFP3xt16QGJLmi+W8Ht+NLHiXntgUey0Nz+ZVnSUKUMzkKuGTikY3h2v7la20b6lpKo8WjgZIwgY8wCwYDVR0PBAQDAgbAMB0GA1UdDgQWBBSxiaS6z4Uguz3MepS2zblkuAF/LTAfBgNVHSMEGDAWgBTMZyRCGsP4rSes0vLlhIEf6cUvrjBABgNVHSAEOTA3MDUGCSqBHIbvMgICAjAoMCYGCCsGAQUFBwIBFhpodHRwOi8vd3d3LmJqY2Eub3JnLmNuL2NwczAMBggqgRzPVQGDdQUAA0gAMEUCIG6n6PG0BOK1EdFcvetQlC+9QhpsTuTui2wkeqWiPKYWAiEAvqR8Z+tSiYR5DIs7SyHJPWZ+sa8brtQL/1jURvHGxU8="
	rsaB64 := "MIIEfjCCA2agAwIBAgIQefIDuSADkosPySFwsKcsjDANBgkqhkiG9w0BAQsFADBQMQswCQYDVQQGEwJDTjEmMCQGA1UECgwdQkVJSklORyBDRVJUSUZJQ0FURSBBVVRIT1JJVFkxGTAXBgNVBAMMEEJKQ0EgRG9jU2lnbiBDQTMwHhcNMjAxMjA3MDc1MDAwWhcNMjExMjA3MDc1MDAwWjBIMQswCQYDVQQGEwJDTjElMCMGA1UECwwcYmI1Tndlbk5kYVg2ZkhNd1VKUlkvQTFOVDcwPTESMBAGA1UEAwwJ5p2O5Li96ZyeMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzeiCgLXKDzzBsLLHedJKG11m6SotdlynexHe8cI1TmWa3ODerwBHukr5ZkJft3seIQqFHi6xVlNgfOHO5WNgCKpvg/HxRoQshwLDYgeH5KcpH67dv1dl6urqwvwzSE5gmJo1+OGqAl9yeG9X76zkueZUd4v3RrVOoofbTlSBkWoigXH/0mpu/vgxhDRzmksNQvZ+Ay2jisdshpZovH6a+ABYMYMYo4U1o6BfvHBKEPo20TDJ/t0KlVRoHkgiMvtO8NOI5d0cxea5RaOCDT10CGHheqieMibUQnCkB6Yi01aoDQxtG8TshO7uGWoMzqPPs+u44Ym1s2LH51fvTS6bHQIDAQABo4IBWjCCAVYwcQYIKwYBBQUHAQEEZTBjMEAGCCsGAQUFBzAChjRodHRwOi8vcmVwby5iamNhLmNuL2dsb2JhbC9jZXJ0L0JKQ0FfRG9jU2lnbl9DQTMuY3J0MB8GCCsGAQUFBzABhhNodHRwOi8vb2NzcC5iamNhLmNuMB0GA1UdDgQWBBQh7RHFVos8ievEiiAvASMjEmqw+zAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFCA6epfxEmaXv3PW5YXPR9M0GLwyMD0GA1UdIAQ2MDQwMgYJKoEchu8yAgIWMCUwIwYIKwYBBQUHAgEWF2h0dHBzOi8vd3d3LmJqY2EuY24vQ1BTMEQGA1UdHwQ9MDswOaA3oDWGM2h0dHA6Ly9yZXBvLmJqY2EuY24vZ2xvYmFsL2NybC9CSkNBX0RvY1NpZ25fQ0EzLmNybDAOBgNVHQ8BAf8EBAMCBsAwDQYJKoZIhvcNAQELBQADggEBAF5apKpbT9EG+gJP82LKKwbW9/jUJ/9tZEzPKfX4Uqs7YB3DCnM78qLBKvHByP9bUv2L7Yd6ncv9FORJqw6KEJiNz6/wXcNsNN/MYj8tZNonMyTW+tGkoRR0AqPWHZ1Cq+M0LFYuL8uwkMXDPZiHrrwtwNrr5cSsrYiamDyoZAe6MRzBiU9WgpzGWbMPu+IRoYye04Cq/yEVBsHLnUR24wehUVgPJb68tR7j3M3Yc3gSbTb9ymFFfETxaf2qDUelnr7CqhM/Ddj77dnZ86ZUGi95l7SDeEQW56EL9Og4TnLuL7A0tOPZhADwY5mgiQbLiMziO7szirh8wK8R5njJ9gI="

	sm2Container, err := DecodeCertificateContainer(sm2B64)
	if err != nil || len(sm2Container.CertificatesDER) != 1 {
		t.Fatalf("DecodeCertificateContainer(SM2) failed: %v", err)
	}
	sm2Cert, err := ParseCertificateDetailed(sm2Container.CertificatesDER[0])
	if err != nil {
		t.Fatalf("ParseCertificateDetailed(SM2) failed: %v", err)
	}
	if sm2Cert.PublicKey.Summary != "SM2 (256 Bits)" {
		t.Errorf("got SM2 PublicKey.Summary = %q, want %q", sm2Cert.PublicKey.Summary, "SM2 (256 Bits)")
	}
	if sm2Cert.SignatureAlgorithm.Name != "SM2 with SM3" {
		t.Errorf("got SM2 SignatureAlgorithm = %q, want %q", sm2Cert.SignatureAlgorithm.Name, "SM2 with SM3")
	}

	rsaContainer, err := DecodeCertificateContainer(rsaB64)
	if err != nil || len(rsaContainer.CertificatesDER) != 1 {
		t.Fatalf("DecodeCertificateContainer(RSA) failed: %v", err)
	}
	rsaCert, err := ParseCertificateDetailed(rsaContainer.CertificatesDER[0])
	if err != nil {
		t.Fatalf("ParseCertificateDetailed(RSA) failed: %v", err)
	}
	if rsaCert.PublicKey.Summary != "RSA (2048 Bits)" {
		t.Errorf("got RSA PublicKey.Summary = %q, want %q", rsaCert.PublicKey.Summary, "RSA (2048 Bits)")
	}
	if rsaCert.SignatureAlgorithm.Name != "SHA-256 with RSA" {
		t.Errorf("got RSA SignatureAlgorithm = %q, want %q", rsaCert.SignatureAlgorithm.Name, "SHA-256 with RSA")
	}
}

func TestContainerFormatsAndPrivateKeyRejection(t *testing.T) {
	der := buildSyntheticCertDER("1.3.101.112", nil, bytes.Repeat([]byte{0x11}, 32), "1.3.101.112", bytes.Repeat([]byte{0x22}, 64), nil)

	// 1. 无填充 Base64
	rawB64 := strings.TrimRight(base64.StdEncoding.EncodeToString(der), "=")
	c1, err := DecodeCertificateContainer(rawB64)
	if err != nil || len(c1.CertificatesDER) != 1 {
		t.Fatalf("unpadded Base64 decode failed: %v", err)
	}
	edCert, err := ParseCertificateDetailed(c1.CertificatesDER[0])
	if err != nil {
		t.Fatalf("Ed25519 parse failed: %v", err)
	}
	if edCert.PublicKey.Summary != "Ed25519 (256 Bits)" {
		t.Errorf("got %q, want Ed25519 (256 Bits)", edCert.PublicKey.Summary)
	}

	// 2. Hex 编码
	hexInput := hex.EncodeToString(der)
	c2, err := DecodeCertificateContainer(hexInput)
	if err != nil || len(c2.CertificatesDER) != 1 {
		t.Fatalf("hex decode failed: %v", err)
	}

	// 3. 多块 PEM 证书链
	pemBlock := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	c3, err := DecodeCertificateContainer(pemBlock + "\n" + pemBlock)
	if err != nil || len(c3.CertificatesDER) != 2 {
		t.Fatalf("multi-PEM decode failed: %v, count=%d", err, len(c3.CertificatesDER))
	}

	// 4. PKCS#7 (SignedData) 内含 ML-DSA-44 证书链
	mldsaCert1 := buildSyntheticCertDER("2.16.840.1.101.3.4.3.17", nil, bytes.Repeat([]byte{0x33}, 1312), "2.16.840.1.101.3.4.3.17", bytes.Repeat([]byte{0x44}, 2420), nil)
	mldsaCert2 := buildSyntheticCertDER("2.16.840.1.101.3.4.3.17", nil, bytes.Repeat([]byte{0x55}, 1312), "2.16.840.1.101.3.4.3.17", bytes.Repeat([]byte{0x66}, 2420), nil)
	signedDataContent := append(
		encodeTLV(0x02, []byte{0x01}), // version 1
		encodeTLV(0x31, nil)...,       // digestAlgorithms
	)
	signedDataContent = append(signedDataContent, encodeTLV(0x30, encodeOIDDER("1.2.840.113549.1.7.1"))...) // contentInfo
	signedDataContent = append(signedDataContent, encodeTLV(0xA0, append(mldsaCert1, mldsaCert2...))...)    // [0] certificates
	signedDataContent = append(signedDataContent, encodeTLV(0x31, nil)...)                                  // signerInfos
	p7DER := encodeTLV(0x30, append(
		encodeOIDDER("1.2.840.113549.1.7.2"),
		encodeTLV(0xA0, encodeTLV(0x30, signedDataContent))...,
	))

	p7B64 := base64.StdEncoding.EncodeToString(p7DER)
	p7Container, err := DecodeCertificateContainer(p7B64)
	if err != nil || len(p7Container.CertificatesDER) != 2 {
		t.Fatalf("PKCS#7 container decode failed: %v", err)
	}
	parsedP7, err := ParsePKCS7Detailed([]byte(p7B64))
	if err != nil || len(parsedP7.Certificates) != 2 {
		t.Fatalf("ParsePKCS7Detailed failed: %v", err)
	}
	if parsedP7.Certificates[0].PublicKey.Summary != "ML-DSA-44 (1312 字节)" {
		t.Errorf("got %q, want ML-DSA-44 (1312 字节)", parsedP7.Certificates[0].PublicKey.Summary)
	}

	// 5. 私钥 PEM 明确拒绝
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x00}}))
	_, err = DecodeCertificateContainer(privPEM)
	if !errors.Is(err, ErrPrivateKeyInput) {
		t.Errorf("expected ErrPrivateKeyInput for PRIVATE KEY PEM, got: %v", err)
	}
}

func TestStructuredExtensionDecoders(t *testing.T) {
	// 构造覆盖 BasicConstraints、KeyUsage、EKU、SAN、SKI、CRL DP (IMPLICIT [0]) 与未知 Critical 扩展的综合证书
	var exts []byte
	mkExt := func(oid string, critical bool, val []byte) []byte {
		body := encodeOIDDER(oid)
		if critical {
			body = append(body, encodeTLV(0x01, []byte{0xFF})...)
		}
		body = append(body, encodeTLV(0x04, val)...)
		return encodeTLV(0x30, body)
	}

	// Basic Constraints: CA=true, pathLen=0
	exts = append(exts, mkExt("2.5.29.19", true, encodeTLV(0x30, append(encodeTLV(0x01, []byte{0xFF}), encodeTLV(0x02, []byte{0x00})...)))...)
	// Key Usage: digitalSignature (bit 0) + keyCertSign (bit 5) -> 0x84 (unused 2 bits)
	exts = append(exts, mkExt("2.5.29.15", true, encodeTLV(0x03, []byte{0x02, 0x84}))...)
	// EKU: serverAuth + unknown OID 1.2.163
	exts = append(exts, mkExt("2.5.29.37", false, encodeTLV(0x30, append(encodeOIDDER("1.3.6.1.5.5.7.3.1"), encodeTLV(0x06, []byte{0x2A, 0x81, 0x23})...)))...)
	// SAN: DNS=example.com, IPv4=127.0.0.1
	sanVal := encodeTLV(0x30, append(encodeTLV(0x82, []byte("example.com")), encodeTLV(0x87, []byte{127, 0, 0, 1})...))
	exts = append(exts, mkExt("2.5.29.17", false, sanVal)...)
	// CRL DP: RFC 5280 IMPLICIT fullName [0] -> URI [6]
	dpURI := encodeTLV(0x86, []byte("http://crl.example.com/root.crl"))
	dpVal := encodeTLV(0x30, encodeTLV(0x30, encodeTLV(0xA0, encodeTLV(0xA0, dpURI))))
	exts = append(exts, mkExt("2.5.29.31", false, dpVal)...)
	// Unknown Critical Extension: 1.2.163
	exts = append(exts, encodeTLV(0x30, append(append(encodeTLV(0x06, []byte{0x2A, 0x81, 0x23}), encodeTLV(0x01, []byte{0xFF})...), encodeTLV(0x04, encodeTLV(0x0C, []byte("vendor-ext")))...))...)

	der := buildSyntheticCertDER("2.16.840.1.101.3.4.3.18", nil, bytes.Repeat([]byte{0x77}, 1952), "2.16.840.1.101.3.4.3.18", bytes.Repeat([]byte{0x88}, 3309), exts)
	cert, err := ParseCertificateDetailed(der)
	if err != nil {
		t.Fatalf("ParseCertificateDetailed failed: %v", err)
	}

	if !cert.IsCA || !cert.BasicConstraintsValid {
		t.Errorf("expected IsCA=true, BasicConstraintsValid=true")
	}
	if len(cert.ExtensionDetails) != 6 {
		t.Fatalf("got %d extensions, want 6", len(cert.ExtensionDetails))
	}
	if !strings.Contains(cert.ExtensionDetails[0].Summary, "CA 证书") {
		t.Errorf("BasicConstraints summary = %q", cert.ExtensionDetails[0].Summary)
	}
	if !strings.Contains(cert.ExtensionDetails[1].Summary, "数字签名") || !strings.Contains(cert.ExtensionDetails[1].Summary, "证书签名") {
		t.Errorf("KeyUsage summary = %q", cert.ExtensionDetails[1].Summary)
	}
	if !strings.Contains(cert.ExtensionDetails[2].Summary, "服务器身份验证") || !strings.Contains(cert.ExtensionDetails[2].Summary, "1.2.163") {
		t.Errorf("EKU summary = %q", cert.ExtensionDetails[2].Summary)
	}
	if !strings.Contains(cert.ExtensionDetails[3].FormattedText, "example.com") || !strings.Contains(cert.ExtensionDetails[3].FormattedText, "127.0.0.1") {
		t.Errorf("SAN formatted = %q", cert.ExtensionDetails[3].FormattedText)
	}
	if !strings.Contains(cert.ExtensionDetails[4].FormattedText, "http://crl.example.com/root.crl") {
		t.Errorf("CRL DP formatted = %q", cert.ExtensionDetails[4].FormattedText)
	}
	if cert.ExtensionDetails[5].Status != ExtensionRawOnly {
		t.Errorf("expected unknown ext status rawOnly, got %q", cert.ExtensionDetails[5].Status)
	}
	foundUnhandledDiag := false
	for _, d := range cert.Diagnostics {
		if strings.Contains(d, "1.2.163") {
			foundUnhandledDiag = true
		}
	}
	if !foundUnhandledDiag {
		t.Errorf("expected diagnostic for unhandled critical extension 1.2.163, got %v", cert.Diagnostics)
	}
}

// TestCertGlassFixturesCompatibility 当通过环境变量 CERTGLASS_FIXTURES_DIR 指定 certglass 夹具目录时执行互操作回归校验
func TestCertGlassFixturesCompatibility(t *testing.T) {
	fixtureDir := os.Getenv("CERTGLASS_FIXTURES_DIR")
	if fixtureDir == "" {
		t.Skip("CERTGLASS_FIXTURES_DIR not set, skipping optional cross-check")
	}
	if _, err := os.Stat(fixtureDir); err != nil {
		t.Skip("certglass fixtures dir not accessible, skipping optional cross-check")
	}

	p7bBytes, err := os.ReadFile(filepath.Join(fixtureDir, "HardSecondMLDSA44.p7b"))
	if err != nil {
		t.Fatalf("read HardSecondMLDSA44.p7b failed: %v", err)
	}
	container, err := DecodeBinaryCertContainer(p7bBytes)
	if err != nil {
		t.Fatalf("DecodeBinaryCertContainer(HardSecondMLDSA44.p7b) failed: %v", err)
	}
	if len(container.CertificatesDER) != 2 {
		t.Fatalf("got %d certs in HardSecondMLDSA44.p7b, want 2", len(container.CertificatesDER))
	}

	leaf, err := ParseCertificateDetailed(container.CertificatesDER[0])
	if err != nil {
		t.Fatalf("parse ML-DSA-44 leaf failed: %v", err)
	}
	root, err := ParseCertificateDetailed(container.CertificatesDER[1])
	if err != nil {
		t.Fatalf("parse ML-DSA-44 root failed: %v", err)
	}

	if leaf.PublicKeyAlgorithm.OID != "2.16.840.1.101.3.4.3.17" || leaf.SignatureAlgorithm.OID != "2.16.840.1.101.3.4.3.17" {
		t.Errorf("unexpected OIDs: pub=%s sig=%s", leaf.PublicKeyAlgorithm.OID, leaf.SignatureAlgorithm.OID)
	}
	if leaf.PublicKey.Summary != "ML-DSA-44 (1312 字节)" {
		t.Errorf("got leaf PublicKey.Summary = %q, want ML-DSA-44 (1312 字节)", leaf.PublicKey.Summary)
	}
	if len(leaf.SignatureBytes) != 2420 {
		t.Errorf("got leaf signature len = %d, want 2420", len(leaf.SignatureBytes))
	}
	_, structRel := CheckParentChildRelation(leaf, root)
	if !strings.HasPrefix(structRel, "✅") {
		t.Errorf("expected leaf->root structural match, got: %s", structRel)
	}

	// 验证 cg-pss.cer (RSA-PSS) 与 cg-ed.cer (Ed25519) 与 cg-sm2.cer (SM2)
	for _, item := range []struct {
		file    string
		wantAlg string
		wantKey string
	}{
		{"cg-ed.cer", "Ed25519", "Ed25519 (256 Bits)"},
		{"cg-pss.cer", "RSA-PSS", "RSA (2048 Bits)"},
		{"cg-sm2.cer", "ECDSA（SM2）", "SM2 (256 Bits)"},
	} {
		raw, err := os.ReadFile(filepath.Join(fixtureDir, item.file))
		if err != nil {
			t.Fatalf("read %s failed: %v", item.file, err)
		}
		parsed, err := ParseCertificateDetailed(raw)
		if err != nil {
			t.Fatalf("parse %s failed: %v", item.file, err)
		}
		if !strings.Contains(parsed.PublicKeyAlgorithm.Name, item.wantAlg) {
			t.Errorf("%s: got pubAlg=%q, want contains %q", item.file, parsed.PublicKeyAlgorithm.Name, item.wantAlg)
		}
		if parsed.PublicKey.Summary != item.wantKey {
			t.Errorf("%s: got pubKeySummary=%q, want %q", item.file, parsed.PublicKey.Summary, item.wantKey)
		}
	}
}

func TestDeltaCertificateDescriptorExtension(t *testing.T) {
	// 1. 完整字段测试：包含全部 OPTIONAL 字段 ([0] signature, [1] issuer, [2] validity, [3] subject, [4] extensions)
	// 基础证书为 SM2，增量证书描述符 (1.2.156.112562.2.3.2.4) 承载抗量子 ML-DSA-44 (1312 字节公钥 + 2420 字节签名)
	deltaSerial := encodeTLV(0x02, []byte{0x01, 0x23, 0x45, 0x67, 0x89})
	// [0] IMPLICIT AlgorithmIdentifier (ML-DSA-44: 2.16.840.1.101.3.4.3.17)
	deltaSigAlgImplicit := encodeTLV(0xA0, encodeOIDDER("2.16.840.1.101.3.4.3.17"))
	// [1] IMPLICIT Name (直接承载 RDN SET)
	issuerAttr := encodeTLV(0x30, append(encodeOIDDER("2.5.4.3"), encodeTLV(0x0C, []byte("Delta-PQ-CA"))...))
	deltaIssuerImplicit := encodeTLV(0xA1, encodeTLV(0x31, issuerAttr))
	// [2] IMPLICIT Validity
	deltaValidityImplicit := encodeTLV(0xA2, append(
		encodeTLV(0x17, []byte("260101000000Z")),
		encodeTLV(0x18, []byte("20461231235959Z"))...,
	))
	// [3] Name (兼容 X.680 CHOICE 显式 SEQUENCE 包裹场景)
	subjAttr := encodeTLV(0x30, append(encodeOIDDER("2.5.4.3"), encodeTLV(0x0C, []byte("Delta-PQ-Subject"))...))
	deltaSubjectExplicitChoice := encodeTLV(0xA3, encodeTLV(0x30, encodeTLV(0x31, subjAttr)))

	// subjectPublicKeyInfo: ML-DSA-44 (1312 bytes)
	pqPubKey := bytes.Repeat([]byte{0xAB}, 1312)
	deltaSPKI := encodeTLV(0x30, append(
		encodeTLV(0x30, encodeOIDDER("2.16.840.1.101.3.4.3.17")),
		encodeTLV(0x03, append([]byte{0x00}, pqPubKey...))...,
	))

	// [4] IMPLICIT Extensions: SKI (2.5.29.14) + KeyUsage (2.5.29.15)
	innerSKIExt := encodeTLV(0x30, append(
		encodeOIDDER("2.5.29.14"),
		encodeTLV(0x04, encodeTLV(0x04, []byte{0xDE, 0xAD, 0xBE, 0xEF}))...,
	))
	innerKUExt := encodeTLV(0x30, append(
		append(encodeOIDDER("2.5.29.15"), encodeTLV(0x01, []byte{0xFF})...),
		encodeTLV(0x04, encodeTLV(0x03, []byte{0x07, 0x80}))...,
	))
	deltaExtsImplicit := encodeTLV(0xA4, append(innerSKIExt, innerKUExt...))

	// signatureValue: BIT STRING (2420 bytes)
	pqSig := bytes.Repeat([]byte{0xCD}, 2420)
	deltaSigVal := encodeTLV(0x03, append([]byte{0x00}, pqSig...))

	var fullDeltaBody []byte
	fullDeltaBody = append(fullDeltaBody, deltaSerial...)
	fullDeltaBody = append(fullDeltaBody, deltaSigAlgImplicit...)
	fullDeltaBody = append(fullDeltaBody, deltaIssuerImplicit...)
	fullDeltaBody = append(fullDeltaBody, deltaValidityImplicit...)
	fullDeltaBody = append(fullDeltaBody, deltaSubjectExplicitChoice...)
	fullDeltaBody = append(fullDeltaBody, deltaSPKI...)
	fullDeltaBody = append(fullDeltaBody, deltaExtsImplicit...)
	fullDeltaBody = append(fullDeltaBody, deltaSigVal...)
	fullDeltaDER := encodeTLV(0x30, fullDeltaBody)

	// 封装进外层 SM2 证书扩展 (OID: 1.2.156.112562.2.3.2.4, Critical: true)
	deltaExtDER := encodeTLV(0x30, append(
		append(encodeOIDDER("1.2.156.112562.2.3.2.4"), encodeTLV(0x01, []byte{0xFF})...),
		encodeTLV(0x04, fullDeltaDER)...,
	))
	sm2Params := encodeOIDDER("1.2.156.10197.1.301")
	sm2Pub := append([]byte{0x04}, bytes.Repeat([]byte{0x12}, 64)...)
	outerCertDER := buildSyntheticCertDER("1.2.840.10045.2.1", sm2Params, sm2Pub, "1.2.156.10197.1.501", bytes.Repeat([]byte{0x34}, 64), deltaExtDER)

	cert, err := ParseCertificateDetailed(outerCertDER)
	if err != nil {
		t.Fatalf("ParseCertificateDetailed with DeltaCertificateDescriptor failed: %v", err)
	}
	if len(cert.ExtensionDetails) != 1 {
		t.Fatalf("got %d extensions, want 1", len(cert.ExtensionDetails))
	}
	extDetail := cert.ExtensionDetails[0]
	if extDetail.Status != ExtensionInterpreted {
		t.Fatalf("expected ExtensionInterpreted, got %s (%s)", extDetail.Status, extDetail.Summary)
	}
	if extDetail.ChineseName != "增量证书描述符" {
		t.Errorf("got ChineseName %q, want 增量证书描述符", extDetail.ChineseName)
	}
	for _, wantSub := range []string{
		"0123456789",
		"ML-DSA-44 (2.16.840.1.101.3.4.3.17)",
		"CN=Delta-PQ-CA",
		"CN=Delta-PQ-Subject",
		"ML-DSA-44 (1312 字节)",
		"DE AD BE EF",
		"数字签名",
		"2420 字节",
	} {
		if !strings.Contains(extDetail.FormattedText, wantSub) {
			t.Errorf("FormattedText missing %q:\n%s", wantSub, extDetail.FormattedText)
		}
	}
	// 验证标记为 Critical 的已解释 1.2.156.112562.2.3.2.4 不会误报未识别关键扩展
	for _, diag := range cert.Diagnostics {
		if strings.Contains(diag, "1.2.156.112562.2.3.2.4") {
			t.Errorf("unexpected unhandled critical diagnostic: %s", diag)
		}
	}

	// 2. 最小必选字段测试：省略全部 OPTIONAL 字段 ([0]~[4])，仅含 serialNumber + subjectPublicKeyInfo + signatureValue
	var minDeltaBody []byte
	minDeltaBody = append(minDeltaBody, encodeTLV(0x02, []byte{0x09, 0x99})...)
	minDeltaBody = append(minDeltaBody, deltaSPKI...)
	minDeltaBody = append(minDeltaBody, deltaSigVal...)
	minDeltaDER := encodeTLV(0x30, minDeltaBody)

	parsedMin, err := ParseDeltaCertificateDescriptor(minDeltaDER)
	if err != nil {
		t.Fatalf("ParseDeltaCertificateDescriptor(minimal) failed: %v", err)
	}
	if parsedMin.SerialNumberHex != "0999" {
		t.Errorf("got serial %q, want 0999", parsedMin.SerialNumberHex)
	}
	if parsedMin.SignatureAlgorithm != nil || parsedMin.Issuer != nil || parsedMin.Validity != nil || parsedMin.Subject != nil || len(parsedMin.Extensions) != 0 {
		t.Errorf("expected all optional fields to be nil/empty in minimal descriptor")
	}
	if parsedMin.PublicKey.Summary != "ML-DSA-44 (1312 字节)" {
		t.Errorf("got PublicKey.Summary %q, want ML-DSA-44 (1312 字节)", parsedMin.PublicKey.Summary)
	}
	if len(parsedMin.SignatureBytes) != 2420 {
		t.Errorf("got SignatureBytes len %d, want 2420", len(parsedMin.SignatureBytes))
	}

	// 3. 验证 ParseAsn1 对整张证书与内嵌 DeltaCertificateDescriptor 的自动展开与中文语义标注
	asn1Tree := ParseAsn1(outerCertDER)
	if asn1Tree.SemanticLabel != "Certificate (X.509 证书)" {
		t.Errorf("got root SemanticLabel %q, want Certificate (X.509 证书)", asn1Tree.SemanticLabel)
	}
	var allLabels []string
	var collectLabels func(n *ASN1Node)
	collectLabels = func(n *ASN1Node) {
		if n.SemanticLabel != "" {
			allLabels = append(allLabels, n.SemanticLabel)
		}
		for _, ch := range n.Children {
			collectLabels(ch)
		}
	}
	collectLabels(&asn1Tree)
	joinedLabels := strings.Join(allLabels, " | ")
	for _, wantLabel := range []string{
		"tbsCertificate (待签名证书主体)",
		"extensions [3] (证书扩展)",
		"增量证书描述符 (1.2.156.112562.2.3.2.4)",
		"DeltaCertificateDescriptor (增量证书描述符)",
		"subjectPublicKeyInfo (增量公钥信息)",
		"signatureValue (增量签名值)",
	} {
		if !strings.Contains(joinedLabels, wantLabel) {
			t.Errorf("expected ASN.1 semantic label %q in [%s]", wantLabel, joinedLabels)
		}
	}
}
