package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func makeTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func makeTestIntermediateCA(t *testing.T, parent *testCA, cn string, serial int64) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) issue(t *testing.T, cn string, serial int64, notBefore, notAfter time.Time, isServer bool) ([]byte, []byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), cert
}

func (ca *testCA) crl(t *testing.T, revoked []*big.Int) []byte {
	t.Helper()
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, sn := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: sn, RevocationTime: time.Now().Add(-time.Minute)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func writeTestPEM(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func clientWithCert(t *testing.T, caPEM, certPEM, keyPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("无法加载测试 CA")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if certPEM != nil {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func startMTLSServer(t *testing.T, cfg *tls.Config, am *AuthManager, audit *AuditLog) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	store, _ := NewStore(dir, 5, 10*time.Minute)
	astore, _ := NewAnomalyStore(dir, 10*time.Minute)
	t.Cleanup(func() { _ = astore.Close() })
	srv := httptest.NewUnstartedServer(NewHandlerWithAuth(store, astore, am, audit))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// P1-6 / P1-7：生产模式强制 mTLS，开发模式明文 HTTP 仅允许 loopback。
func TestValidateTransportOptions(t *testing.T) {
	if err := validateProductionCredentialSources(Options{Mode: "production", Token: "agent-secret"}); err == nil {
		t.Fatal("production 禁止明文 Agent Token 参数")
	}
	if err := validateProductionCredentialSources(Options{Mode: "production", AdminToken: "admin-secret"}); err == nil {
		t.Fatal("production 禁止明文管理员 Token 参数")
	}
	if err := validateProductionCredentialSources(Options{Mode: "production", AgentCredentialFile: "/etc/sentinel/agents.txt", TokenFile: "/etc/sentinel/token.txt"}); err == nil {
		t.Fatal("production 不允许模糊配置两个 Agent 凭据源")
	}
	if err := validateProductionCredentialSources(Options{Mode: "development", Token: "dev-token"}); err != nil {
		t.Fatalf("development 可保留本机演示 Token 参数: %v", err)
	}
	dir := t.TempDir()
	ca := makeTestCA(t, "test-ca")
	serverCert, serverKey, _ := ca.issue(t, "localhost", 10, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), true)
	certP := writeTestPEM(t, dir, "server.pem", serverCert)
	keyP := writeTestPEM(t, dir, "server-key.pem", serverKey)
	caP := writeTestPEM(t, dir, "ca.pem", ca.pem)
	crlP := writeTestPEM(t, dir, "client.crl", ca.crl(t, nil))

	loopbackOK := []string{"127.0.0.1:8443", "[::1]:8443", "127.0.0.1:0"}
	for _, l := range loopbackOK {
		if !isLoopbackListen(l) {
			t.Fatalf("%s 应识别为 loopback", l)
		}
	}
	loopbackBad := []string{"", ":8443", "0.0.0.0:8443", "[::]:8443", "10.0.0.5:8443", "192.168.1.1:8443"}
	for _, l := range loopbackBad {
		if isLoopbackListen(l) {
			t.Fatalf("%s 不得识别为 loopback", l)
		}
	}

	// production 无 client-ca -> 拒绝
	if _, _, err := validateTransportOptions(&Options{
		Mode: "production", Listen: ":8443", TLSCert: certP, TLSKey: keyP,
	}); err == nil {
		t.Fatal("production 缺少 --client-ca 必须拒绝")
	}
	// production 禁止 allow-insecure-http
	if _, _, err := validateTransportOptions(&Options{
		Mode: "production", Listen: "127.0.0.1:8443", AllowInsecureHTTP: true,
	}); err == nil {
		t.Fatal("production 禁止明文 HTTP")
	}
	// development 明文 HTTP 仅 loopback
	for _, l := range loopbackBad {
		if _, _, err := validateTransportOptions(&Options{
			Mode: "development", Listen: l, AllowInsecureHTTP: true,
		}); err == nil {
			t.Fatalf("development 明文 HTTP 绑定 %s 必须拒绝", l)
		}
	}
	for _, l := range loopbackOK {
		if _, _, err := validateTransportOptions(&Options{
			Mode: "development", Listen: l, AllowInsecureHTTP: true,
		}); err != nil {
			t.Fatalf("development 明文 HTTP 绑定 %s 应允许: %v", l, err)
		}
	}
	// production 缺 CRL 时不能声称可以拒绝已吊销证书。
	if _, _, err := validateTransportOptions(&Options{
		Mode: "production", Listen: ":8443", TLSCert: certP, TLSKey: keyP, ClientCA: caP,
	}); err == nil {
		t.Fatal("production 缺少 --client-crl 必须拒绝")
	}
	// production 完整 mTLS 与 CRL -> 允许
	cfg, useTLS, err := validateTransportOptions(&Options{
		Mode: "production", Listen: ":8443", TLSCert: certP, TLSKey: keyP, ClientCA: caP, ClientCRL: crlP,
	})
	if err != nil || !useTLS || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("production mTLS 配置应通过: useTLS=%v err=%v", useTLS, err)
	}
}

// P1-6：mTLS 证书校验（无证书/不可信 CA/过期/吊销）与证书身份绑定。
func TestMTLSCertificateValidationAndIdentityBinding(t *testing.T) {
	dir := t.TempDir()
	ca := makeTestCA(t, "sentinel-ca")
	otherCA := makeTestCA(t, "untrusted-ca")
	serverCert, serverKey, _ := ca.issue(t, "localhost", 10, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), true)
	agentACert, agentAKey, _ := ca.issue(t, "agent-a", 101, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	agentASameCN, agentASameCNKey, _ := ca.issue(t, "agent-a", 105, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	agentBCert, agentBKey, _ := ca.issue(t, "agent-b", 102, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	adminCert, adminKey, _ := ca.issue(t, "admin", 103, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	untrustedCert, untrustedKey, _ := otherCA.issue(t, "agent-a", 201, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	expiredCert, expiredKey, _ := ca.issue(t, "agent-a", 104, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour), false)
	crlPEM := ca.crl(t, []*big.Int{big.NewInt(101)})

	cfg, err := buildServerTLSConfigWithCRL(
		writeTestPEM(t, dir, "server.pem", serverCert),
		writeTestPEM(t, dir, "server-key.pem", serverKey),
		writeTestPEM(t, dir, "ca.pem", ca.pem),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := NewCredentialStore("", []string{"agent-a:agent-a-secret-token-0123456789"}, false)
	if err != nil {
		t.Fatal(err)
	}
	am, err := NewAuthManager(creds, []string{"admin:admin:admin-secret-token-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	am.SetEnforceMTLS(true)
	audit, err := NewAuditLog(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	srv := startMTLSServer(t, cfg, am, audit)

	hb := model.Heartbeat{AgentID: "agent-a", SentAt: time.Now(), Hostname: "host-a"}
	post := func(cli *http.Client, path, tok string, body any) *http.Response {
		data, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("请求失败: %v", err)
		}
		return resp
	}
	get := func(cli *http.Client, path, tok string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("请求失败: %v", err)
		}
		return resp
	}

	// 1) 无客户端证书：TLS 握手必须失败。
	noCert := clientWithCert(t, ca.pem, nil, nil)
	if _, err := noCert.Get(srv.URL + "/healthz"); err == nil {
		t.Fatal("无客户端证书必须无法连接")
	}
	// 2) 不可信 CA 签发证书：握手失败。
	untrusted := clientWithCert(t, ca.pem, untrustedCert, untrustedKey)
	if _, err := untrusted.Get(srv.URL + "/healthz"); err == nil {
		t.Fatal("不可信 CA 证书必须无法连接")
	}
	// 3) 过期证书：握手失败。
	expired := clientWithCert(t, ca.pem, expiredCert, expiredKey)
	if _, err := expired.Get(srv.URL + "/healthz"); err == nil {
		t.Fatal("过期客户端证书必须无法连接")
	}
	// 4) 有效 agent-a 证书 + agent-a Token：成功。
	validA := clientWithCert(t, ca.pem, agentACert, agentAKey)
	resp := post(validA, "/api/v1/agent/heartbeat", "agent-a-secret-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("有效证书与 Token 应 200，实际 %d", resp.StatusCode)
	}
	// 5) Agent A 使用 Agent B 的证书身份：必须 403。
	validB := clientWithCert(t, ca.pem, agentBCert, agentBKey)
	resp = post(validB, "/api/v1/agent/heartbeat", "agent-a-secret-token-0123456789", hb)
	var body map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || body["error"] != string(AuthCertMismatch) {
		t.Fatalf("证书身份与 AgentID 不一致应 403，实际 %d %v", resp.StatusCode, body)
	}
	// 6) 管理端 API：证书 CN 与管理员 Subject 不一致拒绝，一致通过。
	resp = get(validA, "/api/v1/overview", "admin-secret-token-0123456789")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent 证书访问管理 API 应 403，实际 %d", resp.StatusCode)
	}
	validAdmin := clientWithCert(t, ca.pem, adminCert, adminKey)
	resp = get(validAdmin, "/api/v1/overview", "admin-secret-token-0123456789")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("匹配证书的管理员应 200，实际 %d", resp.StatusCode)
	}

	// 7) CRL 吊销检查：吊销 agent-a 证书后连接必须失败。
	crlCfg, err := buildServerTLSConfigWithCRL(
		writeTestPEM(t, dir, "server2.pem", serverCert),
		writeTestPEM(t, dir, "server2-key.pem", serverKey),
		writeTestPEM(t, dir, "ca2.pem", ca.pem),
		writeTestPEM(t, dir, "client.crl", crlPEM),
	)
	if err != nil {
		t.Fatal(err)
	}
	srvCRL := startMTLSServer(t, crlCfg, am, audit)
	crlClient := clientWithCert(t, ca.pem, agentACert, agentAKey)
	crlClient.Timeout = 2 * time.Second
	resp, err = crlClient.Post(srvCRL.URL+"/api/v1/agent/heartbeat", "application/json", bytes.NewReader(mustJSON(hb)))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("已吊销证书即使携带有效 Agent Token 也必须在 TLS 层拒绝，状态码 %d", resp.StatusCode)
	}
	if _, res := creds.Authenticate("agent-a-secret-token-0123456789", "agent-a", time.Now()); res != AuthOK {
		t.Fatalf("证书吊销不应偷偷撤销独立 Agent Token，本测试 Token 应仍有效: %s", res)
	}
	// 同 CN 但不同序列号/公钥的证书按自己的序列号判定，未吊销者可继续使用有效 Token。
	sameCNClient := clientWithCert(t, ca.pem, agentASameCN, agentASameCNKey)
	resp = post(sameCNClient, "/api/v1/agent/heartbeat", "agent-a-secret-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("同 CN 的另一张未吊销证书应通过 CRL 与 Token 检查，实际 %d", resp.StatusCode)
	}
	// 未吊销的 agent-b 证书在 CRL 开启时仍可握手（随后因身份不匹配返回 403）。
	resp = post(clientWithCert(t, ca.pem, agentBCert, agentBKey), "/api/v1/agent/heartbeat", "agent-a-secret-token-0123456789", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("未吊销证书应完成握手并被身份绑定拒绝，实际 %d", resp.StatusCode)
	}
}

func TestVerifyClientCRLRequiresCurrentValidityWindow(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		crl  *x509.RevocationList
	}{
		{"missing_next_update", &x509.RevocationList{ThisUpdate: now.Add(-time.Minute)}},
		{"missing_this_update", &x509.RevocationList{NextUpdate: now.Add(time.Hour)}},
		{"expired", &x509.RevocationList{ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(-time.Hour)}},
		{"not_yet_valid", &x509.RevocationList{ThisUpdate: now.Add(time.Hour), NextUpdate: now.Add(2 * time.Hour)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyClientCRL(tc.crl, nil); err == nil {
				t.Fatal("过期、缺少有效期或尚未生效的 CRL 必须被拒绝")
			}
		})
	}
}

func parseTestCRL(t *testing.T, data []byte) *x509.RevocationList {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("测试 CRL PEM 无效")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

func TestClientCRLIssuerSignatureAndSerialChecks(t *testing.T) {
	caA := makeTestCA(t, "client-ca-a")
	caB := makeTestCA(t, "client-ca-b")
	_, _, leaf := caA.issue(t, "agent-a", 401, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	chains := [][]*x509.Certificate{{leaf, caA.cert}}

	if err := verifyClientCRL(parseTestCRL(t, caB.crl(t, nil)), chains); err == nil {
		t.Fatal("由不匹配 CA 签发的 CRL 必须拒绝")
	}
	validCRL := parseTestCRL(t, caA.crl(t, nil))
	if err := verifyClientCRL(validCRL, chains); err != nil {
		t.Fatalf("有效 CRL 未列出客户端序列号时应通过: %v", err)
	}
	// 相同公钥但不同 Subject 的 CA 可以验证签名，却不是该证书链声明的 CRL issuer。
	otherSubjectTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(402), Subject: pkix.Name{CommonName: "same-key-different-subject"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	otherSubjectDER, err := x509.CreateCertificate(rand.Reader, otherSubjectTemplate, otherSubjectTemplate, &caA.key.PublicKey, caA.key)
	if err != nil {
		t.Fatal(err)
	}
	otherSubjectCert, err := x509.ParseCertificate(otherSubjectDER)
	if err != nil {
		t.Fatal(err)
	}
	wrongIssuerCRL := parseTestCRL(t, (&testCA{cert: otherSubjectCert, key: caA.key}).crl(t, nil))
	if err := verifyClientCRL(wrongIssuerCRL, chains); err == nil {
		t.Fatal("同公钥但 Issuer DN 不匹配的 CRL 必须拒绝")
	}
	validCRL.Signature[len(validCRL.Signature)-1] ^= 0x01
	if err := verifyClientCRL(validCRL, chains); err == nil {
		t.Fatal("CRL 签名被修改后必须拒绝")
	}
}

func TestClientCRLUsesLeafIssuingIntermediate(t *testing.T) {
	root := makeTestCA(t, "root-ca")
	intermediateA := makeTestIntermediateCA(t, root, "intermediate-a", 501)
	intermediateB := makeTestIntermediateCA(t, root, "intermediate-b", 502)
	_, _, leaf := intermediateA.issue(t, "agent-a", 503, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	chain := [][]*x509.Certificate{{leaf, intermediateA.cert, root.cert}}
	if err := verifyClientCRL(parseTestCRL(t, intermediateA.crl(t, nil)), chain); err != nil {
		t.Fatalf("直接签发客户端证书的中间 CA CRL 应有效: %v", err)
	}
	if err := verifyClientCRL(parseTestCRL(t, intermediateB.crl(t, nil)), chain); err == nil {
		t.Fatal("不同中间 CA 的 CRL 必须拒绝")
	}
	if err := verifyClientCRL(parseTestCRL(t, root.crl(t, nil)), chain); err == nil {
		t.Fatal("叶子由中间 CA 签发时，不得把根 CA CRL 当作叶子撤销列表")
	}
	_, _, leafFromB := intermediateB.issue(t, "agent-b", 504, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	chainFromB := [][]*x509.Certificate{{leafFromB, intermediateB.cert, root.cert}}
	if err := verifyClientCRL(parseTestCRL(t, intermediateA.crl(t, nil)), chainFromB); err == nil {
		t.Fatal("由另一中间 CA 签发的客户端证书不得使用 intermediate-a 的 CRL")
	}
	if err := verifyClientCRL(parseTestCRL(t, intermediateB.crl(t, nil)), chainFromB); err != nil {
		t.Fatalf("客户端证书应使用其直接签发中间 CA 的 CRL: %v", err)
	}
}

func TestClientCRLReloadRequiresServerRestart(t *testing.T) {
	dir := t.TempDir()
	ca := makeTestCA(t, "reload-ca")
	serverCert, serverKey, _ := ca.issue(t, "localhost", 601, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), true)
	_, _, clientCert := ca.issue(t, "agent-a", 602, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	certPath := writeTestPEM(t, dir, "server.pem", serverCert)
	keyPath := writeTestPEM(t, dir, "server-key.pem", serverKey)
	caPath := writeTestPEM(t, dir, "client-ca.pem", ca.pem)
	crlPath := writeTestPEM(t, dir, "client.crl", ca.crl(t, nil))
	chains := [][]*x509.Certificate{{clientCert, ca.cert}}

	oldConfig, err := buildServerTLSConfigWithCRL(certPath, keyPath, caPath, crlPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := oldConfig.VerifyPeerCertificate(nil, chains); err != nil {
		t.Fatalf("启动时有效 CRL 应允许证书: %v", err)
	}
	if err := os.WriteFile(crlPath, ca.crl(t, []*big.Int{clientCert.SerialNumber}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := oldConfig.VerifyPeerCertificate(nil, chains); err != nil {
		t.Fatalf("运行中的配置应继续使用启动时载入的 CRL 快照: %v", err)
	}
	newConfig, err := buildServerTLSConfigWithCRL(certPath, keyPath, caPath, crlPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := newConfig.VerifyPeerCertificate(nil, chains); err == nil {
		t.Fatal("重启重载新 CRL 后已吊销证书必须拒绝")
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
