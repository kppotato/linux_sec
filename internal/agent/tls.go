package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

// buildHTTPClient 根据 TLS 参数构建上报 HTTP 客户端：
//   - 未配置任何 TLS 参数时返回 nil（使用默认客户端，兼容内网 HTTP）；
//   - --tls-ca 指定私有 CA（自签服务端证书校验）；
//   - --tls-cert/--tls-key 指定客户端证书（服务端开启 mTLS 时使用）；
//   - --tls-insecure 仅用于测试，跳过服务端证书校验（启动时会告警）。
func buildHTTPClient(opt Options) (*http.Client, error) {
	hasTLS := opt.TLSCACert != "" || opt.TLSCert != "" || opt.TLSKey != "" || opt.TLSInsecure
	if !hasTLS {
		return nil, nil
	}
	if (opt.TLSCert == "") != (opt.TLSKey == "") {
		return nil, errors.New("--tls-cert 与 --tls-key 必须同时配置")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opt.TLSInsecure {
		cfg.InsecureSkipVerify = true // #nosec G402 -- 仅测试/内网排障显式开启
	}
	if opt.TLSCACert != "" {
		pem, err := os.ReadFile(opt.TLSCACert)
		if err != nil {
			return nil, fmt.Errorf("读取 --tls-ca 失败: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--tls-ca 文件不含有效 PEM 证书: %s", opt.TLSCACert)
		}
		cfg.RootCAs = pool
	}
	if opt.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(opt.TLSCert, opt.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("加载客户端证书失败: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = cfg
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	tr.MaxIdleConnsPerHost = 4
	return &http.Client{Transport: tr}, nil
}

// resolveToken 返回本次请求使用的 Token：
// 配置 --token-file 时每次请求安全重读（拒绝链接、特殊文件、权限过宽及超大文件），
// 文件有误时返回错误且绝不回退到可能暴露在 argv 中的 --token。
func resolveToken(opt Options) (string, error) {
	if opt.TokenFile == "" {
		return strings.TrimSpace(opt.Token), nil
	}
	f, err := openNoFollow(opt.TokenFile)
	if err != nil {
		return "", fmt.Errorf("安全打开 --token-file 失败: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("检查 --token-file 失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("--token-file 必须是普通文件")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("--token-file 权限过宽（需 0600，当前 %04o）", info.Mode().Perm())
	}
	const maxTokenFileBytes = 4096
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("读取 --token-file 失败: %w", err)
	}
	if len(data) > maxTokenFileBytes {
		return "", fmt.Errorf("--token-file 超过 %d 字节上限", maxTokenFileBytes)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("--token-file 为空")
	}
	return token, nil
}

func validateAgentTokenSource(opt Options) error {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(opt.Server)), "https://") && strings.TrimSpace(opt.Token) != "" {
		return errors.New("HTTPS Agent 禁止通过 --token 或 SENTINEL_TOKEN 传递明文凭据，请使用 0600 --token-file")
	}
	token, err := resolveToken(opt)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("必须配置 Agent Token（生产 HTTPS 使用 --token-file）")
	}
	return nil
}
