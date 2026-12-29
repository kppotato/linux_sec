package server

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"mtime.com/linux_Sentinel_Sec/internal/model"
	"mtime.com/linux_Sentinel_Sec/internal/web"
)

// Options 服务端启动参数。
type Options struct {
	Listen       string
	DataDir      string
	Token        string
	MaxReports   int
	OnlineWindow time.Duration
}

// Execute 解析参数并启动服务端。
func Execute(args []string) int {
	fs := flag.NewFlagSet("sentinel server", flag.ContinueOnError)
	var opt Options
	fs.StringVar(&opt.Listen, "listen", envOr("SENTINEL_LISTEN", ":8080"), "监听地址，如 :8080 或 127.0.0.1:8080")
	fs.StringVar(&opt.DataDir, "data", envOr("SENTINEL_DATA", "./data"), "数据目录（Agent 档案与报告 JSON）")
	fs.StringVar(&opt.Token, "token", envOr("SENTINEL_TOKEN", ""), "Agent 上报鉴权 Token，为空表示不校验（仅建议内网测试使用）")
	fs.IntVar(&opt.MaxReports, "max-reports", 50, "每个 Agent 保留的历史报告数")
	fs.DurationVar(&opt.OnlineWindow, "online-window", 15*time.Minute, "超过该时间未上报视为离线")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "sentinel server —— 主机安全巡检服务端（接收 Agent 上报 + 存储 + REST API + Web 展示）\n\n用法:\n  sentinel server [参数]\n\n参数:\n")
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\n示例:\n  sentinel server --listen :8080 --data ./data --token change-me\n  # 浏览器打开 http://127.0.0.1:8080/ 查看展示页面")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	store, err := NewStore(opt.DataDir, opt.MaxReports, opt.OnlineWindow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化存储失败: %v\n", err)
		return 1
	}
	astore, err := NewAnomalyStore(opt.DataDir, opt.OnlineWindow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[server] 初始化异常存储失败: %v\n", err)
		return 1
	}
	// 退出前停止后台刷盘并落盘剩余入侵节点数据。
	defer astore.Close()
	if opt.Token == "" {
		log.Printf("[server] 警告: 未设置 --token，上报接口不做鉴权")
	}

	srv := &http.Server{
		Addr:              opt.Listen,
		Handler:           NewHandler(store, astore, opt.Token),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[server] 监听 %s，数据目录 %s，展示页面 http://%s/", opt.Listen, opt.DataDir, displayAddr(opt.Listen))
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		log.Println("[server] 收到退出信号，正在关闭...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return 0
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[server] 启动失败: %v\n", err)
			return 1
		}
		return 0
	}
}

// NewHandler 组装路由（便于测试）。store 为旧版全量报告存储（--full-report 调试用），
// astore 为异常优先存储（心跳 + 异常事件 + 展示）。
func NewHandler(store *Store, astore *AnomalyStore, token string) http.Handler {
	mux := http.NewServeMux()

	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if token != "" && !checkToken(r, token) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			next(w, r)
		}
	}

	// ---- Agent 上报：心跳 + 异常事件（主路径） ----
	mux.HandleFunc("POST /api/v1/agent/heartbeat", auth(func(w http.ResponseWriter, r *http.Request) {
		handleHeartbeat(astore, w, r)
	}))
	mux.HandleFunc("POST /api/v1/agent/anomaly", auth(func(w http.ResponseWriter, r *http.Request) {
		handleAnomaly(astore, w, r)
	}))
	mux.HandleFunc("POST /api/v1/agent/incident", auth(func(w http.ResponseWriter, r *http.Request) {
		handleIncident(astore, w, r)
	}))
	// 旧版全量报告上报（Agent --full-report 调试模式保留）
	mux.HandleFunc("POST /api/v1/agent/report", auth(func(w http.ResponseWriter, r *http.Request) {
		handleReport(store, w, r)
	}))

	// ---- Web 展示 / 查询：异常优先 ----
	mux.HandleFunc("GET /api/v1/overview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, astore.Overview())
	})
	mux.HandleFunc("GET /api/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"hosts": astore.ListHosts()})
	})
	mux.HandleFunc("GET /api/v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		h, recs, ok := astore.GetHost(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "host not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"host": h, "anomalies": recs})
	})
	mux.HandleFunc("GET /api/v1/anomalies", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list := astore.ListAnomalies(q.Get("status"), q.Get("severity"), q.Get("agent"), q.Get("q"), limit)
		writeJSON(w, http.StatusOK, map[string]any{"anomalies": list, "total": len(list)})
	})
	mux.HandleFunc("GET /api/v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list := astore.ListIncidents(q.Get("agent"), q.Get("state"), q.Get("severity"), q.Get("q"), limit)
		writeJSON(w, http.StatusOK, map[string]any{"incidents": list, "total": len(list)})
	})
	mux.HandleFunc("GET /api/v1/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		n, ok := astore.GetIncident(r.URL.Query().Get("agent"), r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
			return
		}
		writeJSON(w, http.StatusOK, n)
	})
	mux.HandleFunc("POST /api/v1/incidents/{id}/close", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Agent  string `json:"agent"`
			By     string `json:"by"`
			Reason string `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		agentID := r.URL.Query().Get("agent")
		if agentID == "" {
			agentID = body.Agent
		}
		n, ok := astore.CloseIncident(agentID, r.PathValue("id"), body.By, body.Reason)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": n})
	})

	// ---- 旧版全量报告查询（调试/兼容保留） ----
	mux.HandleFunc("GET /api/v1/agents/{id}/reports", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"reports": store.ListReports(r.PathValue("id"))})
	})
	mux.HandleFunc("GET /api/v1/reports/{reportID}", func(w http.ResponseWriter, r *http.Request) {
		rep, err := store.GetReport(r.URL.Query().Get("agent"), r.PathValue("reportID"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})
	mux.HandleFunc("GET /api/v1/findings", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 200
		if v := q.Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		list := store.SearchFindings(q.Get("severity"), q.Get("check"), q.Get("agent"), q.Get("q"), limit)
		writeJSON(w, http.StatusOK, map[string]any{"findings": list, "total": len(list)})
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "time": time.Now()})
	})
	mux.Handle("/", web.Handler())

	return loggingMiddleware(mux)
}

// decodeBody 读取请求体（支持 gzip），限制压缩前/后大小。
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, out any) error {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	var body io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			return fmt.Errorf("invalid gzip body: %w", err)
		}
		defer zr.Close()
		body = io.LimitReader(zr, limit) // 解压后同样限制，防止压缩炸弹
	}
	return json.NewDecoder(body).Decode(out)
}

func handleHeartbeat(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var hb model.Heartbeat
	if err := decodeBody(w, r, 1<<20, &hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if err := astore.ApplyHeartbeat(&hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": hb.AgentID})
}

func handleAnomaly(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var rep model.AnomalyReport
	if err := decodeBody(w, r, 8<<20, &rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	accepted, err := astore.ApplyAnomalies(&rep)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": rep.AgentID, "accepted": accepted})
}

func handleIncident(astore *AnomalyStore, w http.ResponseWriter, r *http.Request) {
	var rep model.IncidentReport
	if err := decodeBody(w, r, 8<<20, &rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if rep.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 agent_id"})
		return
	}
	accepted, err := astore.ApplyIncidents(&rep)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent_id": rep.AgentID, "accepted": accepted})
}

func handleReport(store *Store, w http.ResponseWriter, r *http.Request) {
	var rep model.AgentReport
	if err := decodeBody(w, r, 32<<20, &rep); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	idx, err := store.SaveReport(&rep)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"agent_id":  rep.AgentID,
		"report_id": rep.ReportID,
		"score":     idx.Score,
		"summary":   idx.Summary,
	})
}

func checkToken(r *http.Request, token string) bool {
	got := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		got = strings.TrimSpace(h[7:])
	}
	if got == "" {
		got = r.Header.Get("X-Agent-Token")
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func displayAddr(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return "127.0.0.1" + listen
	}
	return listen
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
