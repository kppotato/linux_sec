package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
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
// 配置了 --token-file 时每次请求实时读取文件，支持不重启 Agent 轮换 Token；
// 文件不存在/为空时回退到 --token。
func resolveToken(opt Options) string {
	if opt.TokenFile != "" {
		if b, err := os.ReadFile(opt.TokenFile); err == nil {
			if t := strings.TrimSpace(string(b)); t != "" {
				return t
			}
		}
	}
	return opt.Token
}
