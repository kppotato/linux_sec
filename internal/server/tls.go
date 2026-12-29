package server

import (
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// parseTokens 解析 Token 列表：--token 支持逗号分隔多个 Token（轮换期新旧并存），
// --token-file 每行一个（忽略空行与 # 注释）。两者合并去重。
func parseTokens(token, tokenFile string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, t := range strings.Split(token, ",") {
		add(t)
	}
	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return nil, fmt.Errorf("读取 --token-file 失败: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			add(line)
		}
	}
	return out, nil
}

// checkTokenSet 校验请求携带的 Token 是否属于当前有效集合（常量时间比较每个候选，避免时序侧信道）。
// 未配置任何 Token 时拒绝，不允许无鉴权运行。
func checkTokenSet(r *http.Request, tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	got := requestToken(r)
	if got == "" {
		return false
	}
	ok := false
	for _, t := range tokens {
		if subtle.ConstantTimeCompare([]byte(got), []byte(t)) == 1 {
			ok = true
		}
	}
	return ok
}

func requestToken(r *http.Request) string {
	got := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		got = strings.TrimSpace(h[7:])
	}
	if got == "" {
		got = r.Header.Get("X-Agent-Token")
	}
	return got
}

// buildServerTLSConfig 构建服务端 TLS 配置：
//   - certFile/keyFile 必填（服务端证书）；
//   - clientCAFile 非空时开启 mTLS（RequireAndVerifyClientCert），只信任该 CA 签发的客户端证书。
func buildServerTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("--tls-cert 与 --tls-key 必须同时配置")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("加载服务端证书失败: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAFile != "" {
		pem, err := os.ReadFile(clientCAFile)
		if err != nil {
			return nil, fmt.Errorf("读取 --client-ca 失败: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--client-ca 文件不含有效 PEM 证书: %s", clientCAFile)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}
