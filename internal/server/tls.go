package server

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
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
		data, err := readPrivateFile(tokenFile)
		if err != nil {
			return nil, err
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
	return buildServerTLSConfigWithCRL(certFile, keyFile, clientCAFile, "")
}

// buildServerTLSConfigWithCRL 在 mTLS 基础上加载可选客户端证书吊销列表（CRL）。
// 未配置 CRL 时不会谎称支持吊销检查，由启动日志明确输出状态。
func buildServerTLSConfigWithCRL(certFile, keyFile, clientCAFile, clientCRLFile string) (*tls.Config, error) {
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
	if clientCRLFile != "" {
		if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
			return nil, errors.New("--client-crl 需要同时配置 --client-ca 开启 mTLS")
		}
		crlData, err := os.ReadFile(clientCRLFile)
		if err != nil {
			return nil, fmt.Errorf("读取 --client-crl 失败: %w", err)
		}
		block, _ := pem.Decode(crlData)
		if block == nil {
			return nil, fmt.Errorf("--client-crl 文件不含有效 PEM 数据: %s", clientCRLFile)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 --client-crl 失败: %w", err)
		}
		now := time.Now()
		if crl.ThisUpdate.IsZero() || crl.NextUpdate.IsZero() || now.After(crl.NextUpdate) {
			return nil, errors.New("--client-crl 已过期或缺少 ThisUpdate/NextUpdate")
		}
		if now.Before(crl.ThisUpdate) {
			return nil, errors.New("--client-crl 尚未生效")
		}
		cfg.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			return verifyClientCRL(crl, verifiedChains)
		}
	}
	return cfg, nil
}

func verifyClientCRL(crl *x509.RevocationList, chains [][]*x509.Certificate) error {
	if crl == nil {
		return errors.New("客户端 CRL 未加载")
	}
	now := time.Now()
	if crl.ThisUpdate.IsZero() || crl.NextUpdate.IsZero() || now.After(crl.NextUpdate) {
		return errors.New("客户端 CRL 已过期或缺少 ThisUpdate/NextUpdate")
	}
	if now.Before(crl.ThisUpdate) {
		return errors.New("客户端 CRL 尚未生效")
	}
	for _, chain := range chains {
		if len(chain) < 2 {
			continue
		}
		// 普通 CRL 必须由叶子证书的直接签发者签名。不能把更上层 CA 的 CRL
		// 误当成中间 CA 的撤销列表，也不支持未配置的 delegated CRL signer。
		issuer := chain[1]
		if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
			continue
		}
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			continue
		}
		for _, revoked := range crl.RevokedCertificateEntries {
			if revoked.SerialNumber.Cmp(chain[0].SerialNumber) == 0 {
				return errors.New("客户端证书已吊销")
			}
		}
		return nil
	}
	return errors.New("客户端 CRL 签发者与客户端证书直接签发 CA 不匹配或签名无效")
}

// verifiedClientCert 返回 mTLS 已验证的客户端叶子证书。
func verifiedClientCert(r *http.Request) (*x509.Certificate, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil, false
	}
	return r.TLS.VerifiedChains[0][0], true
}

// isLoopbackListen 判断是否仅绑定本机回环地址。
// 空 host（如 :8080 / 0.0.0.0:8080 / [::]:8080）与非 loopback IP 均返回 false。
func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	return host == "127.0.0.1" || host == "::1"
}
