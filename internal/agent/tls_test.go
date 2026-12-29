package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

type testPKI struct {
	caCertFile    string
	clientCert    string
	clientKey     string
	serverCert    tls.Certificate
	caPool        *x509.CertPool
	caPEM         []byte
	clientCertPEM []byte
	clientKeyPEM  []byte
}

func writePEMFile(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sentinel-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func issueCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool, ips []net.IP, dns []string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = ips
		tmpl.DNSNames = dns
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func makeTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()
	ca, caKey, caPEM := newTestCA(t)
	srvPEM, srvKeyPEM := issueCert(t, ca, caKey, "sentinel-server", true, []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	cliPEM, cliKeyPEM := issueCert(t, ca, caKey, "sentinel-agent", false, nil, nil)
	srvCert, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	p := testPKI{
		caCertFile:    filepath.Join(dir, "ca.pem"),
		clientCert:    filepath.Join(dir, "client.pem"),
		clientKey:     filepath.Join(dir, "client-key.pem"),
		serverCert:    srvCert,
		caPool:        x509.NewCertPool(),
		caPEM:         caPEM,
		clientCertPEM: cliPEM,
		clientKeyPEM:  cliKeyPEM,
	}
	if !p.caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA PEM 无效")
	}
	if err := os.WriteFile(p.caCertFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.clientCert, cliPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.clientKey, cliKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// 任务书遗留项：Agent 原生 HTTPS / mTLS / Token 轮换。
// 验证：私有 CA 校验 + 客户端证书 mTLS + Token 文件热轮换（无需重启 Agent）。
func TestAgentMTLSAndTokenRotation(t *testing.T) {
	pki := makeTestPKI(t)
	var mu sync.Mutex
	var seenTokens []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenTokens = append(seenTokens, r.Header.Get("Authorization"))
		mu.Unlock()
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opt := Options{
		Server:    srv.URL,
		Timeout:   5 * time.Second,
		TokenFile: tokenFile,
		TLSCACert: pki.caCertFile,
		TLSCert:   pki.clientCert,
		TLSKey:    pki.clientKey,
		Token:     "static-fallback",
	}
	hc, err := buildHTTPClient(opt)
	if err != nil {
		t.Fatalf("buildHTTPClient: %v", err)
	}
	opt.HTTPClient = hc

	if err := postJSON(context.Background(), opt, "/api/v1/agent/heartbeat", model.Heartbeat{AgentID: "tls-01", SentAt: time.Now()}); err != nil {
		t.Fatalf("mTLS 上报应成功: %v", err)
	}
	// 轮换 Token：只改文件，不重建客户端/不重启 Agent。
	if err := os.WriteFile(tokenFile, []byte("token-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := postJSON(context.Background(), opt, "/api/v1/agent/heartbeat", model.Heartbeat{AgentID: "tls-01", SentAt: time.Now()}); err != nil {
		t.Fatalf("轮换 Token 后上报应成功: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), seenTokens...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "Bearer token-v1" || got[1] != "Bearer token-v2" {
		t.Fatalf("应使用文件中的 Token 并热轮换: %v", got)
	}

	// 不带客户端证书：mTLS 握手/请求必须失败。
	noCert := opt
	noCert.TLSCert, noCert.TLSKey = "", ""
	noCert.HTTPClient, _ = buildHTTPClient(noCert)
	if err := postJSON(context.Background(), noCert, "/api/v1/agent/heartbeat", model.Heartbeat{AgentID: "tls-01"}); err == nil {
		t.Fatalf("未提供客户端证书时 mTLS 应失败")
	}

	// 错误的 CA：服务端证书校验必须失败（不能静默降级为不校验）。
	otherCA, otherKey, otherPEM := newTestCA(t)
	_ = otherCA
	_ = otherKey
	badCA := filepath.Join(dir, "bad-ca.pem")
	if err := os.WriteFile(badCA, otherPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := opt
	bad.TLSCACert = badCA
	bad.HTTPClient, _ = buildHTTPClient(bad)
	if err := postJSON(context.Background(), bad, "/api/v1/agent/heartbeat", model.Heartbeat{AgentID: "tls-01"}); err == nil {
		t.Fatalf("CA 不匹配时 HTTPS 校验必须失败")
	}
}

func TestBuildHTTPClientValidationAndTokenFallback(t *testing.T) {
	// 只配置 cert 不配置 key → 报错。
	if _, err := buildHTTPClient(Options{TLSCert: "a.pem"}); err == nil {
		t.Fatalf("--tls-cert 与 --tls-key 未成对应报错")
	}
	// 未配置任何 TLS 参数 → nil 客户端（使用默认）。
	if hc, err := buildHTTPClient(Options{}); err != nil || hc != nil {
		t.Fatalf("无 TLS 参数应返回 nil,nil: hc=%v err=%v", hc, err)
	}
	// 未配置 Token 文件时可保留本机开发模式的 Token 值。
	if got, err := resolveToken(Options{Token: "fallback"}); err != nil || got != "fallback" {
		t.Fatalf("开发模式 Token 读取错误: got=%q err=%v", got, err)
	}
	// 一旦配置 Token 文件，缺失或不安全时不得回退到 --token。
	missing := Options{Token: "fallback", TokenFile: filepath.Join(t.TempDir(), "missing")}
	if got, err := resolveToken(missing); err == nil || got != "" {
		t.Fatalf("Token 文件缺失不得回退到明文 Token: got=%q err=%v", got, err)
	}
	if err := validateAgentTokenSource(Options{Server: "https://sentinel.example", Token: "inline-secret"}); err == nil {
		t.Fatal("HTTPS Agent 不得通过命令行/环境变量传入 Token")
	}

	path := filepath.Join(t.TempDir(), "agent.token")
	if err := os.WriteFile(path, []byte("file-token-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveToken(Options{Server: "https://sentinel.example", TokenFile: path}); err != nil || got != "file-token-0123456789" {
		t.Fatalf("安全 Token 文件应可读取: got=%q err=%v", got, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveToken(Options{TokenFile: path}); err == nil {
			t.Fatal("权限过宽的 Token 文件必须拒绝")
		}
	}
}
