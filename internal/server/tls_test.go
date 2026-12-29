package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
)

func TestParseTokensAndCheckTokenSet(t *testing.T) {
	dir := t.TempDir()
	tf := filepath.Join(dir, "tokens")
	if err := os.WriteFile(tf, []byte("# 轮换中\nold-1\n\nnew-2\nold-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokens, err := parseTokens("legacy-0, old-1", tf)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"legacy-0", "old-1", "new-2"}
	if len(tokens) != len(want) {
		t.Fatalf("Token 解析错误: %v", tokens)
	}
	for i := range want {
		if tokens[i] != want[i] {
			t.Fatalf("Token 解析顺序/去重错误: %v", tokens)
		}
	}
	mkReq := func(tok string) *http.Request {
		r, _ := http.NewRequest(http.MethodPost, "http://x/api/v1/agent/heartbeat", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		return r
	}
	for _, tok := range want {
		if !checkTokenSet(mkReq(tok), tokens) {
			t.Fatalf("有效 Token %q 应通过", tok)
		}
	}
	if checkTokenSet(mkReq("wrong"), tokens) || checkTokenSet(mkReq(""), tokens) {
		t.Fatalf("无效/缺失 Token 应拒绝")
	}
	if checkTokenSet(mkReq(""), nil) {
		t.Fatalf("未配置 Token 时必须拒绝，不允许无鉴权运行")
	}
	// X-Agent-Token 头兼容。
	r, _ := http.NewRequest(http.MethodPost, "http://x/", nil)
	r.Header.Set("X-Agent-Token", "new-2")
	if !checkTokenSet(r, tokens) {
		t.Fatalf("X-Agent-Token 头应支持")
	}
}

// 轮换期新旧 Token 并存：服务端同时接受两个 Token，错误 Token 仍 401。
func TestMultiTokenAuth(t *testing.T) {
	_, _, srv := newTestServer(t, "old-token,new-token")
	hb := model.Heartbeat{AgentID: "rot-01", SentAt: time.Now(), Hostname: "rot-01"}
	for _, tok := range []string{"old-token", "new-token"} {
		resp := postJSON(t, srv.URL+"/api/v1/agent/heartbeat", tok, hb)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Token %q 应 200，实际 %d", tok, resp.StatusCode)
		}
	}
	resp := postJSON(t, srv.URL+"/api/v1/agent/heartbeat", "bad-token", hb)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误 Token 应 401，实际 %d", resp.StatusCode)
	}
}

func TestBuildServerTLSConfig(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sentinel-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  nil,
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certFile := filepath.Join(dir, "server.pem")
	keyFile := filepath.Join(dir, "server-key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// HTTPS（不要求客户端证书）。
	cfg, err := buildServerTLSConfig(certFile, keyFile, "")
	if err != nil {
		t.Fatalf("HTTPS 配置失败: %v", err)
	}
	if cfg.ClientAuth != tls.NoClientCert || len(cfg.Certificates) != 1 || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("HTTPS 配置错误: %+v", cfg)
	}
	// mTLS：配置 client-ca 后要求并校验客户端证书。
	mtls, err := buildServerTLSConfig(certFile, keyFile, certFile)
	if err != nil {
		t.Fatalf("mTLS 配置失败: %v", err)
	}
	if mtls.ClientAuth != tls.RequireAndVerifyClientCert || mtls.ClientCAs == nil {
		t.Fatalf("mTLS 配置错误: %+v", mtls)
	}
	// 错误配置。
	if _, err := buildServerTLSConfig(certFile, "", ""); err == nil {
		t.Fatalf("缺少 --tls-key 应报错")
	}
	badCA := filepath.Join(dir, "bad-ca.pem")
	if err := os.WriteFile(badCA, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildServerTLSConfig(certFile, keyFile, badCA); err == nil {
		t.Fatalf("无效 client-ca 应报错")
	}
}
