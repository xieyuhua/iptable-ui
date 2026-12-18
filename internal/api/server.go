package api

import (
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"firewall-ui/internal/ai"
	"firewall-ui/internal/auth"
	"firewall-ui/internal/backup"
	"firewall-ui/internal/config"
	"firewall-ui/internal/dns"
	"firewall-ui/internal/haproxy"
	"firewall-ui/internal/notify"
	"firewall-ui/internal/sys"
)

// Options 组装 HTTP 服务的依赖。
type Options struct {
	Store      *config.Store
	ScriptPath string
	Backups    *backup.Manager
	Service    *sys.Service
	Static     fs.FS // 内嵌的前端构建产物
	Auth       *auth.Store
	Sessions   *auth.SessionManager
	AI         *ai.Client
	Notify     *notify.Notifier
	HAProxy    *haproxy.Store
	HAProxySvc *haproxy.Service
	DNS        *dns.Manager
	Mode       string
	Version    string
}

// Server 提供 REST API 与静态前端。
type Server struct {
	opts      Options
	startedAt time.Time
	throttle  *auth.LoginThrottle
}

func NewServer(opts Options) *Server {
	return &Server{opts: opts, startedAt: time.Now(), throttle: auth.NewLoginThrottle()}
}

// Handler 返回挂载好路由的 http.Handler。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 认证接口（无需登录）
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("POST /api/account", s.handleUpdateAccount)

	mux.HandleFunc("GET /api/meta", s.handleMeta)
	mux.HandleFunc("GET /api/config", s.handleGetConfig)
	mux.HandleFunc("PUT /api/config", s.handlePutConfig)
	mux.HandleFunc("GET /api/script", s.handleScript)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/apply", s.handleApply)

	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/bans", s.handleBans)
	mux.HandleFunc("GET /api/rule-logs", s.handleRuleLogs)

	mux.HandleFunc("GET /api/conflicts", s.handleConflicts)
	mux.HandleFunc("GET /api/tools", s.handleTools)
	mux.HandleFunc("POST /api/tools/run", s.handleRunTool)

	mux.HandleFunc("GET /api/security/scan", s.handleSecurityScan)

	mux.HandleFunc("GET /api/logs/sources", s.handleLogSources)
	mux.HandleFunc("PUT /api/logs/sources", s.handleSetLogSources)
	mux.HandleFunc("POST /api/logs/analyze", s.handleLogAnalyze)
	mux.HandleFunc("POST /api/logs/stream", s.handleLogStream)

	mux.HandleFunc("GET /api/ai/status", s.handleAIStatus)
	mux.HandleFunc("PUT /api/ai/config", s.handleAIConfig)
	mux.HandleFunc("POST /api/ai/analyze", s.handleAIAnalyze)
	mux.HandleFunc("POST /api/ai/chat", s.handleAIChat)

	mux.HandleFunc("GET /api/notify/status", s.handleNotifyStatus)
	mux.HandleFunc("PUT /api/notify/config", s.handleNotifyConfig)
	mux.HandleFunc("POST /api/notify/test", s.handleNotifyTest)

	mux.HandleFunc("GET /api/haproxy/config", s.handleHAProxyConfig)
	mux.HandleFunc("PUT /api/haproxy/config", s.handleSaveHAProxyConfig)
	mux.HandleFunc("GET /api/haproxy/preview", s.handleHAProxyPreview)
	mux.HandleFunc("POST /api/haproxy/check", s.handleHAProxyCheck)
	mux.HandleFunc("POST /api/haproxy/apply", s.handleHAProxyApply)

	mux.HandleFunc("GET /api/dns", s.handleDNSStatus)
	mux.HandleFunc("PUT /api/dns", s.handleDNSSave)
	mux.HandleFunc("GET /api/ipset", s.handleIPSets)
	mux.HandleFunc("POST /api/ipset", s.handleCreateIPSet)
	mux.HandleFunc("GET /api/ipset/{name}", s.handleIPSetMembers)
	mux.HandleFunc("DELETE /api/ipset/{name}", s.handleDestroyIPSet)
	mux.HandleFunc("POST /api/ipset/{name}/rename", s.handleRenameIPSet)
	mux.HandleFunc("POST /api/ipset/{name}/flush", s.handleFlushIPSet)
	mux.HandleFunc("POST /api/ipset/{name}/members", s.handleAddMember)
	mux.HandleFunc("DELETE /api/ipset/{name}/members/{member}", s.handleDelMember)
	mux.HandleFunc("PUT /api/ipset/{name}/members/{member}", s.handleUpdateMember)

	mux.HandleFunc("GET /api/backups", s.handleListBackups)
	mux.HandleFunc("POST /api/backups", s.handleCreateBackup)
	mux.HandleFunc("GET /api/backups/{id}/download", s.handleDownloadBackup)
	mux.HandleFunc("GET /api/backups/{id}/files/{name}", s.handleViewBackupFile)
	mux.HandleFunc("POST /api/backups/{id}/restore", s.handleRestoreBackup)
	mux.HandleFunc("POST /api/backups/{id}/apply", s.handleApplyBackup)
	mux.HandleFunc("DELETE /api/backups/{id}", s.handleDeleteBackup)

	// 静态前端（SPA：未知路径回落到 index.html）
	staticFS := s.opts.Static
	fileServer := http.FileServer(http.FS(staticFS))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// 未知 /api/ 路由应返回 JSON 404，而不是回落成 index.html。
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "接口不存在"})
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(staticFS, p); err != nil {
			// 非静态资源 → 交给前端路由（index.html 不缓存，保证发版后立即生效）
			index, err := fs.ReadFile(staticFS, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write(index)
			return
		}
		// Vite 产物文件名带内容指纹，可长期强缓存；index.html 不缓存
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else if strings.HasSuffix(p, ".html") {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileServer.ServeHTTP(w, r)
	})

	return s.auth(gzipMiddleware(mux))
}

// gzipMiddleware 对文本类响应做 gzip 压缩（前端 JS/CSS 收益最大）。
func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		// 仅压缩静态资源与 JSON，避免压缩已压缩内容或流式响应
		if !(strings.HasPrefix(r.URL.Path, "/assets/") || strings.HasPrefix(r.URL.Path, "/api/")) {
			next.ServeHTTP(w, r)
			return
		}
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		// 注意：只有真正使用了 gzip 时才可 Close，否则会向响应尾部写入
		// gzip 头/尾字节，污染 zip 等不可压缩响应（下载文件损坏）。
		gw := &gzipResponseWriter{ResponseWriter: w, gz: gz}
		defer func() {
			if gw.compressing {
				_ = gz.Close()
			}
		}()
		next.ServeHTTP(gw, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	// compressing 表示本次响应实际启用了 gzip（决定是否 Close gz）
	compressing bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	// 跳过不可压缩类型
	ct := g.Header().Get("Content-Type")
	if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "application/zip") ||
		strings.HasPrefix(ct, "application/octet-stream") {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.compressing = true
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.Header().Del("Content-Length")
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if !g.compressing {
		return g.ResponseWriter.Write(b)
	}
	return g.gz.Write(b)
}

// Flush 让 io.Copy 之类能正常刷新。
func (g *gzipResponseWriter) Flush() {
	if g.compressing {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// auth 要求 /api/ 接口必须登录，放行登录相关的公开接口与静态前端。
func (s *Server) auth(next http.Handler) http.Handler {
	public := map[string]bool{
		"/api/login":   true,
		"/api/session": true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || public[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := s.opts.Sessions.FromRequest(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "未登录或会话已过期"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- 认证处理 ----

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// 按来源 IP 限制爆破
	key := clientIP(r)
	if wait, ok := s.throttle.Allow(key); !ok {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "尝试过于频繁，请稍后再试（约 " + wait.Round(time.Second).String() + "）",
		})
		return
	}
	if err := s.opts.Auth.Verify(body.Username, body.Password); err != nil {
		s.throttle.Fail(key)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "用户名或密码错误"})
		return
	}
	s.throttle.Success(key)
	sess := s.opts.Sessions.Create(body.Username)
	s.opts.Sessions.SetCookie(w, sess)
	writeJSON(w, http.StatusOK, map[string]string{"username": sess.Username})
}

// clientIP 取来源 IP。若经反向代理，优先 X-Forwarded-For 的首个地址。
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.opts.Sessions.FromRequest(r); ok {
		s.opts.Sessions.Delete(sess.Token)
	}
	s.opts.Sessions.ClearCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"message": "已退出登录"})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.opts.Sessions.FromRequest(r); ok {
		writeJSON(w, http.StatusOK, map[string]any{"loggedIn": true, "username": sess.Username})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"loggedIn": false})
}

func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.opts.Sessions.FromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "未登录"})
		return
	}
	var body struct {
		Username    string `json:"username"`
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Username == "" {
		body.Username = sess.Username
	}
	// 改密码或改用户名都必须校验旧密码，防止会话被劫持后直接篡改账号
	changingName := body.Username != sess.Username
	if body.NewPassword != "" || changingName {
		if err := s.opts.Auth.Verify(sess.Username, body.OldPassword); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "原密码不正确"})
			return
		}
	}
	if err := s.opts.Auth.Update(body.Username, body.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// 改密/改名后使旧会话失效，让用户重新登录
	s.opts.Sessions.DropUser(sess.Username)
	s.opts.Sessions.DropUser(body.Username)
	s.opts.Sessions.ClearCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"message": "账号已更新，请重新登录"})
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   s.opts.Version,
		"mode":      s.opts.Mode,
		"uptimeSec": int(time.Since(s.startedAt).Seconds()),
		"uid":       os.Getuid(),
		"isRoot":    os.Getuid() == 0,
		"authOn":    true,
		"script":    s.opts.ScriptPath,
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	c, err := s.opts.Store.Load()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var c config.Config
	if err := decodeJSON(r, &c); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// 先校验，校验通过后才做预保存备份，避免无效请求产生垃圾备份。
	c.Normalize()
	if errs := c.Validate(); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "配置校验失败", "details": errs})
		return
	}
	if _, err := s.opts.Backups.Create("编辑配置前自动备份", false); err != nil {
		log.Printf("预保存备份失败(忽略): %v", err)
	}

	if err := s.opts.Store.Save(c); err != nil {
		writeErr(w, err)
		return
	}

	saved, _ := s.opts.Store.Load()
	if err := os.WriteFile(s.opts.ScriptPath, []byte(saved.Render()), 0o755); err != nil {
		writeErr(w, fmt.Errorf("写入脚本失败: %w", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"config": saved,
		"script": saved.Render(),
	})
}

func (s *Server) handleScript(w http.ResponseWriter, r *http.Request) {
	c, err := s.opts.Store.Load()
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, c.Render())
}

// handleStats 返回首页统计：封禁数量、流量、端口配置概览。
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	bans, _ := sys.ListBans()
	byReason := map[string]int{}
	var totalBytes int64
	for _, b := range bans {
		byReason[b.Reason]++
		totalBytes += b.Bytes
	}

	traffic, trafficErr := sys.ReadTraffic()
	var rx, tx int64
	for _, t := range traffic {
		rx += t.RxBytes
		tx += t.TxBytes
	}

	cfg, _ := s.opts.Store.Load()
	openTCP := 0
	if len(cfg.OpenPorts.TCP) > 0 {
		openTCP = len(cfg.OpenPorts.TCP)
	}
	wlGroups := len(cfg.Whitelist)
	wlIPs := 0
	for _, g := range cfg.Whitelist {
		wlIPs += len(g.Entries)
	}

	resp := map[string]any{
		"banCount":        len(bans),
		"banByReason":     byReason,
		"banBytes":        totalBytes,
		"rxBytes":         rx,
		"txBytes":         tx,
		"traffic":         traffic,
		"openTCP":         openTCP,
		"openUDP":         len(cfg.OpenPorts.UDP),
		"whitelistGroups": wlGroups,
		"whitelistIPs":    wlIPs,
		"scannerRules":    len(cfg.Scanner.Rules),
		"rateGroups":      len(cfg.RateLimits),
		"script":          s.opts.ScriptPath,
		"mode":            s.opts.Mode,
		"version":         s.opts.Version,
		"uptimeSec":       int(time.Since(s.startedAt).Seconds()),
	}
	// 规则日志聚合统计（用于总览）：默认最近 24 小时；支持 15m/1h/7d/custom（from/to）
	topN := cfg.RuleLogTopN
	if topN <= 0 {
		topN = 20
	}
	var customFrom, customTo int64
	if v := r.URL.Query().Get("from"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			customFrom = n
		}
	}
	if v := r.URL.Query().Get("to"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			customTo = n
		}
	}
	resp["ruleLog"] = sys.RuleLogSummaryStatsWindow(r.URL.Query().Get("range"), customFrom, customTo, topN)

	if trafficErr != nil {
		resp["trafficAvailable"] = false
		resp["trafficError"] = trafficErr.Error()
	} else {
		resp["trafficAvailable"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleBans 返回当前封禁列表与最近封禁日志。
func (s *Server) handleBans(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2000 {
			limit = n
		}
	}
	bans, err := sys.ListBans()
	if err != nil {
		writeErr(w, err)
		return
	}
	events, _ := sys.ReadBanEvents(limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"bans":    bans,
		"events":  events,
		"logPath": sys.BanLogPath(),
	})
}

// handleRuleLogs 返回各策略（高频拉黑/端口限速/连接数/ICMP/端口扫描）的命中日志。
func (s *Server) handleRuleLogs(w http.ResponseWriter, r *http.Request) {
	q := sys.RuleLogQuery{
		Kind:    r.URL.Query().Get("kind"),
		Keyword: r.URL.Query().Get("keyword"),
	}
	if v := r.URL.Query().Get("page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			q.Page = n
		}
	}
	if v := r.URL.Query().Get("pageSize"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			q.PageSize = n
		}
	}
	// 时间筛选：from/to（Unix 秒）或 range 快捷值（1h/24h/7d/30d）
	if v := r.URL.Query().Get("range"); v != "" {
		now := time.Now().Unix()
		var span int64
		switch v {
		case "1h":
			span = 3600
		case "24h":
			span = 86400
		case "7d":
			span = 7 * 86400
		case "30d":
			span = 30 * 86400
		}
		if span > 0 {
			q.From = now - span
			q.To = now
		}
	}
	if v := r.URL.Query().Get("from"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			q.From = n
		}
	}
	if v := r.URL.Query().Get("to"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			q.To = n
		}
	}
	// 兼容旧参数 limit：等价于 pageSize（page=1）
	if q.PageSize == 0 {
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				q.PageSize = n
			}
		}
	}
	writeJSON(w, http.StatusOK, sys.ReadRuleLogsPage(q))
}

// handleTools 返回内置运维工具清单（含安装状态）与分类。
func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"tools":      sys.ToolList(),
		"categories": sys.ToolCategories(),
	})
}

// handleRunTool 执行白名单内的工具示例。
func (s *Server) handleRunTool(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string   `json:"name"`
		Args []string `json:"args"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	out, err := sys.RunTool(body.Name, body.Args)
	if err != nil {
		// 参数不被允许属客户端问题
		if err.Error() == "不允许的工具或参数" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error(), "output": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"output": out})
}

// handleSecurityScan 执行只读安全检查。
func (s *Server) handleSecurityScan(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, sys.ScanSecurity())
}

// handleLogSources 返回白名单日志来源。
func (s *Server) handleLogSources(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"sources": sys.ListLogSources()})
}

// handleSetLogSources 更新白名单日志来源。
func (s *Server) handleSetLogSources(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sources []sys.LogSource `json:"sources"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := sys.SetLogSources(body.Sources); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "已保存", "sources": sys.ListLogSources()})
}

// handleLogAnalyze 分析白名单内的某个日志文件。
func (s *Server) handleLogAnalyze(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path  string `json:"path"`
		TailN int    `json:"tailN"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := sys.AnalyzeLog(body.Path, body.TailN)
	if err != nil {
		// 白名单外 → 400；文件不存在/不可读属正常数据状态，返回 200 + error 供前端提示
		if strings.Contains(err.Error(), "白名单") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error(), "path": body.Path, "tail": []string{}})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleLogStream 增量读取日志（供实时刷新与关键词搜索）。
func (s *Server) handleLogStream(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path     string `json:"path"`
		Offset   int64  `json:"offset"`
		Keyword  string `json:"keyword"`
		Limit    int    `json:"limit"`
		MaxBytes int64  `json:"maxBytes"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	chunk, err := sys.SearchLog(body.Path, sys.SearchOptions{
		Offset: body.Offset, Keyword: body.Keyword, Limit: body.Limit, MaxBytes: body.MaxBytes,
	})
	if err != nil {
		if strings.Contains(err.Error(), "白名单") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error(), "path": body.Path, "lines": []string{}})
		return
	}
	writeJSON(w, http.StatusOK, chunk)
}

// handleAIConfig 后台配置 AI（OpenAI 兼容）。API Key 可不填表示保留原值。
func (s *Server) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	if s.opts.AI == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "AI 组件未初始化"})
		return
	}
	var body struct {
		Enabled     bool    `json:"enabled"`
		BaseURL     string  `json:"baseUrl"`
		Model       string  `json:"model"`
		APIKey      string  `json:"apiKey"`
		MaxTokens   int     `json:"maxTokens"`
		Temperature float64 `json:"temperature"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// 校验 baseUrl 只允许 http/https，避免 SSRF 例外协议
	body.BaseURL = strings.TrimSpace(body.BaseURL)
	if body.BaseURL != "" && !strings.HasPrefix(body.BaseURL, "http://") && !strings.HasPrefix(body.BaseURL, "https://") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "baseUrl 必须以 http:// 或 https:// 开头"})
		return
	}
	cur := s.opts.AI.Snapshot()
	key := strings.TrimSpace(body.APIKey)
	if key == "" {
		key = cur.APIKey // 留空 = 保留现有密钥
	}
	cfg := ai.Config{
		Enabled: body.Enabled, BaseURL: body.BaseURL, Model: strings.TrimSpace(body.Model),
		APIKey: key, MaxTokens: body.MaxTokens, Temperature: body.Temperature,
	}
	if cfg.MaxTokens < 0 {
		cfg.MaxTokens = 0
	}
	if err := s.opts.AI.UpdateConfig(cfg); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "AI 配置已保存", "status": s.opts.AI.Status()})
}

// handleAIStatus 返回 AI 功能状态（不含密钥）。
func (s *Server) handleAIStatus(w http.ResponseWriter, r *http.Request) {
	if s.opts.AI == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "ready": false})
		return
	}
	writeJSON(w, http.StatusOK, s.opts.AI.Status())
}

// handleDNSStatus 返回当前 resolv.conf 状态与解析结果。
func (s *Server) handleDNSStatus(w http.ResponseWriter, r *http.Request) {
	if s.opts.DNS == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "DNS 组件未初始化"})
		return
	}
	st, err := s.opts.DNS.Status()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleDNSSave 保存 DNS 配置（校验通过才写入；写前自动备份）。
func (s *Server) handleDNSSave(w http.ResponseWriter, r *http.Request) {
	if s.opts.DNS == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "DNS 组件未初始化"})
		return
	}
	var body struct {
		Nameservers []string `json:"nameservers"`
		Search      []string `json:"search"`
		Domain      string   `json:"domain"`
		Options     []string `json:"options"`
		Force       bool     `json:"force"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := dns.Config{Nameservers: body.Nameservers, Search: body.Search, Domain: body.Domain, Options: body.Options}
	if err := s.opts.DNS.Save(cfg, body.Force); err != nil {
		if ve, ok := err.(*dns.ValidationError); ok {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "DNS 配置校验失败", "details": ve.Errs})
			return
		}
		writeErr(w, err)
		return
	}
	st, _ := s.opts.DNS.Status()
	writeJSON(w, http.StatusOK, map[string]any{"message": "DNS 配置已保存", "status": st})
}

// handleHAProxyConfig 返回 HAProxy 端口转发配置。
func (s *Server) handleHAProxyConfig(w http.ResponseWriter, r *http.Request) {
	if s.opts.HAProxy == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy 组件未初始化"})
		return
	}
	cfg, err := s.opts.HAProxy.Load()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":    cfg,
		"cfgFile":   s.haproxyCfgFile(),
		"available": s.haproxyAvailable(),
	})
}

// handleSaveHAProxyConfig 保存 HAProxy 规则配置（校验通过才落盘）。
func (s *Server) handleSaveHAProxyConfig(w http.ResponseWriter, r *http.Request) {
	if s.opts.HAProxy == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy 组件未初始化"})
		return
	}
	var cfg haproxy.Config
	if err := decodeJSON(r, &cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.opts.HAProxy.Save(cfg); err != nil {
		if ve, ok := err.(*haproxy.ValidationError); ok {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "HAProxy 配置校验失败", "details": ve.Errs})
			return
		}
		writeErr(w, err)
		return
	}
	saved, _ := s.opts.HAProxy.Load()
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

// handleHAProxyPreview 返回渲染后的 haproxy.cfg 文本。
func (s *Server) handleHAProxyPreview(w http.ResponseWriter, r *http.Request) {
	if s.opts.HAProxy == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy 组件未初始化"})
		return
	}
	cfg, err := s.opts.HAProxy.Load()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"config": cfg.Render()})
}

// handleHAProxyCheck 校验当前配置（字段校验 + haproxy -c）。
func (s *Server) handleHAProxyCheck(w http.ResponseWriter, r *http.Request) {
	if s.opts.HAProxy == nil || s.opts.HAProxySvc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy 组件未初始化"})
		return
	}
	cfg, err := s.opts.HAProxy.Load()
	if err != nil {
		writeErr(w, err)
		return
	}
	msg, err := s.opts.HAProxySvc.Check(cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "output": msg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

// handleHAProxyApply 写入 haproxy.cfg 并重载 HAProxy。
func (s *Server) handleHAProxyApply(w http.ResponseWriter, r *http.Request) {
	if s.opts.HAProxy == nil || s.opts.HAProxySvc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "HAProxy 组件未初始化"})
		return
	}
	cfg, err := s.opts.HAProxy.Load()
	if err != nil {
		writeErr(w, err)
		return
	}
	msg, err := s.opts.HAProxySvc.Apply(cfg)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
}

func (s *Server) haproxyCfgFile() string {
	if s.opts.HAProxySvc != nil {
		return s.opts.HAProxySvc.ConfigFile
	}
	return ""
}

func (s *Server) haproxyAvailable() bool {
	_, err := exec.LookPath("haproxy")
	return err == nil
}

// handleNotifyStatus 返回企业微信通知状态（webhook 掩码）。
func (s *Server) handleNotifyStatus(w http.ResponseWriter, r *http.Request) {
	if s.opts.Notify == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "configured": false})
		return
	}
	writeJSON(w, http.StatusOK, s.opts.Notify.Status())
}

// handleNotifyConfig 保存企业微信通知配置。webhook 留空表示保留原值。
func (s *Server) handleNotifyConfig(w http.ResponseWriter, r *http.Request) {
	if s.opts.Notify == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "通知组件未初始化"})
		return
	}
	var body struct {
		Enabled      bool   `json:"enabled"`
		Webhook      string `json:"webhook"`
		NotifyScan   bool   `json:"notifyScan"`
		NotifyRate   bool   `json:"notifyRate"`
		IntervalSec  int    `json:"intervalSec"`
		MaxPerMinute int    `json:"maxPerMinute"`
		MentionAll   bool   `json:"mentionAll"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cur := s.opts.Notify.Snapshot()
	wh := strings.TrimSpace(body.Webhook)
	if wh == "" {
		wh = cur.Webhook // 留空保留原值
	}
	cfg := notify.Config{
		Enabled: body.Enabled, Webhook: wh,
		NotifyScan: body.NotifyScan, NotifyRate: body.NotifyRate,
		IntervalSec: body.IntervalSec, MaxPerMinute: body.MaxPerMinute,
		MentionAll: body.MentionAll, Secret: cur.Secret,
	}
	if err := s.opts.Notify.Update(cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "通知配置已保存", "status": s.opts.Notify.Status()})
}

// handleNotifyTest 发送一条测试消息（验证 webhook 是否可用）。
func (s *Server) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	if s.opts.Notify == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "通知组件未初始化"})
		return
	}
	cfg := s.opts.Notify.Snapshot()
	if cfg.Webhook == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "尚未配置 webhook，请先保存配置"})
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	content := "✅ **防火墙管理界面 · 测试消息**\n> 企业微信机器人推送已配置成功\n> 时间：" + now
	if err := s.opts.Notify.SendMarkdown(content, true); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "测试消息已发送，请检查企业微信群"})
}

// handleAIChat 多轮对话：默认注入当前 ipset 与规则日志/日志文件作为上下文。
func (s *Server) handleAIChat(w http.ResponseWriter, r *http.Request) {
	if s.opts.AI == nil || !s.opts.AI.Status()["ready"].(bool) {
		writeJSON(w, http.StatusOK, map[string]any{"error": "AI 分析未启用或未配置", "ready": false})
		return
	}
	var body struct {
		Message string           `json:"message"`
		History []ai.ChatMessage `json:"history"`
		Path    string           `json:"path"` // 可选：要分析的日志文件（白名单）
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(body.Message) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "消息不能为空"})
		return
	}
	// 组装系统提示 + 实时上下文
	sysPrompt := s.buildAIContext(body.Path)
	answer, reasoning, err := s.opts.AI.Chat(sysPrompt, body.History, body.Message)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error(), "ready": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": answer, "reasoning": reasoning, "ready": true})
}

// buildAIContext 汇总当前 ipset 封禁、规则日志统计/最近记录、以及（可选）日志文件尾部。
func (s *Server) buildAIContext(logPath string) string {
	var b strings.Builder
	nl := "\n"
	b.WriteString("你是资深 Linux 防火墙与运维工程师，请基于以下实时系统上下文回答用户问题，用简洁中文给出结论、可能原因、排查步骤与修复建议。" + nl + nl)

	// 1) 当前封禁（ipset）
	if bans, err := sys.ListBans(); err == nil && len(bans) > 0 {
		b.WriteString("## 当前封禁 IP (ipset)" + nl)
		limit := len(bans)
		if limit > 20 {
			limit = 20
		}
		for _, x := range bans[:limit] {
			b.WriteString(fmt.Sprintf("- %s 集合=%s 原因=%s 剩余=%ds 命中包=%d%s", x.IP, x.Set, x.Reason, x.Timeout, x.Packets, nl))
		}
		if len(bans) > limit {
			b.WriteString(fmt.Sprintf("- …共 %d 条%s", len(bans), nl))
		}
		b.WriteString(nl)
	} else {
		b.WriteString("## 当前封禁 IP" + nl + "（无）" + nl + nl)
	}

	// 2) 规则日志统计（最近）
	if sum := sys.RuleLogSummaryStats(0, 0, 5); sum != nil && sum.Available {
		b.WriteString("## 规则日志统计" + nl)
		b.WriteString(fmt.Sprintf("- 总计 %d 条；", sum.Total))
		for k, label := range sum.Kinds {
			b.WriteString(fmt.Sprintf("%s=%d ", label, sum.Counts[k]))
		}
		b.WriteString(nl)
		if len(sum.TopSources) > 0 {
			b.WriteString("- 来源IP Top: ")
			for _, it := range sum.TopSources {
				b.WriteString(fmt.Sprintf("%s(%d) ", it.Name, it.Count))
			}
			b.WriteString(nl)
		}
		if len(sum.TopPorts) > 0 {
			b.WriteString("- 目的端口 Top: ")
			for _, it := range sum.TopPorts {
				b.WriteString(fmt.Sprintf("%s(%d) ", it.Name, it.Count))
			}
			b.WriteString(nl)
		}
		if pg := sys.ReadRuleLogsPage(sys.RuleLogQuery{Page: 1, PageSize: 10}); pg != nil && len(pg.Entries) > 0 {
			b.WriteString("- 最近规则日志:" + nl)
			for _, e := range pg.Entries {
				b.WriteString(fmt.Sprintf("  [%s] %s src=%s dpt=%s proto=%s%s", e.Time, e.KindTag, e.Source, e.Port, e.Proto, nl))
			}
		}
		b.WriteString(nl)
	}

	// 3) 日志文件尾部（若指定了白名单路径）
	if logPath != "" {
		if res, err := sys.AnalyzeLog(logPath, 120); err == nil {
			b.WriteString("## 日志文件（" + logPath + "）末尾" + nl)
			for _, line := range res.Tail {
				b.WriteString(line + nl)
			}
			b.WriteString(nl)
		}
	}
	return b.String()
}

// handleAIAnalyze 把日志（或指定来源的日志）交给 AI 分析。
// 若未显式提供内容，可从白名单日志来源读取。
func (s *Server) handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	if s.opts.AI == nil || !s.opts.AI.Status()["ready"].(bool) {
		writeJSON(w, http.StatusOK, map[string]any{"error": "AI 分析未启用或未配置", "ready": false})
		return
	}
	var body struct {
		Path     string `json:"path"`     // 白名单日志路径（可选）
		Content  string `json:"content"`  // 直接提供的内容（可选）
		Question string `json:"question"` // 分析诉求
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	content := body.Content
	if content == "" && body.Path != "" {
		res, err := sys.AnalyzeLog(body.Path, 300)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		content = strings.Join(res.Tail, "\n")
	}
	if strings.TrimSpace(content) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "没有可分析的日志内容"})
		return
	}
	answer, err := s.opts.AI.Analyze(content, body.Question)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error(), "ready": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": answer, "ready": true})
}

// handleConflicts 检测可能与本脚本冲突的其他防火墙/网络管理工具。
func (s *Server) handleConflicts(w http.ResponseWriter, r *http.Request) {
	report := sys.DetectConflicts()
	writeJSON(w, http.StatusOK, report)
}

// handleIPSets 列出所有 ipset 集合。
func (s *Server) handleIPSets(w http.ResponseWriter, r *http.Request) {
	if !sys.IPSetAvailable() {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"error":     "ipset 命令不可用",
		})
		return
	}
	sets, err := sys.ListIPSets()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"error":     err.Error(),
		})
		return
	}
	if sets == nil {
		sets = []sys.IPSet{} // 始终返回数组，避免前端 v-for 收到 null
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"sets":      sets,
	})
}

// handleIPSetMembers 返回指定集合的成员列表。
func (s *Server) handleIPSetMembers(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !sys.IPSetAvailable() {
		writeJSON(w, http.StatusOK, map[string]any{
			"name": name, "entries": []any{}, "error": "ipset 命令不可用",
		})
		return
	}
	entries, err := sys.ListIPSetMembers(name)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"name": name, "entries": []any{}, "error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "entries": entries})
}

// ---- ipset 增删改 ----

func (s *Server) requireIPS(w http.ResponseWriter) bool {
	if !sys.IPSetAvailable() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ipset 命令不可用"})
		return false
	}
	return true
}

func (s *Server) handleCreateIPSet(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	var body struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Timeout int    `json:"timeout"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := sys.CreateIPSet(body.Name, body.Type, body.Timeout); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已创建集合 " + body.Name})
}

func (s *Server) handleDestroyIPSet(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	name := r.PathValue("name")
	if err := sys.DestroyIPSet(name); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已删除集合 " + name})
}

func (s *Server) handleRenameIPSet(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := sys.RenameIPSet(r.PathValue("name"), body.Name); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已重命名"})
}

func (s *Server) handleFlushIPSet(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	name := r.PathValue("name")
	if err := sys.FlushIPSet(name); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已清空 " + name})
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	var body struct {
		Value   string `json:"value"`
		Timeout int    `json:"timeout"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := sys.AddIPSetMember(r.PathValue("name"), body.Value, body.Timeout); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已添加"})
}

func (s *Server) handleDelMember(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	if err := sys.DelIPSetMember(r.PathValue("name"), r.PathValue("member")); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已删除成员"})
}

func (s *Server) handleUpdateMember(w http.ResponseWriter, r *http.Request) {
	if !s.requireIPS(w) {
		return
	}
	var body struct {
		Value   string `json:"value"`
		Timeout int    `json:"timeout"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	old := r.PathValue("member")
	if body.Value == "" {
		body.Value = old
	}
	if err := sys.UpdateIPSetMember(r.PathValue("name"), old, body.Value, body.Timeout); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已修改"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := sys.CaptureRules()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"error":     err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"files":     snap,
	})
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	_ = decodeJSON(r, &body)

	// 应用前先备份（含运行时规则快照）。
	if _, err := s.opts.Backups.Create("应用前自动备份", true); err != nil {
		log.Printf("应用前备份失败(忽略): %v", err)
	}

	svc := s.opts.Service
	if body.Mode != "" {
		opts := svc.Opts
		opts.Mode = body.Mode
		if newSvc, err := sys.NewService(opts); err == nil {
			svc = newSvc
		}
	}

	msg, err := svc.Apply()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	list, err := s.opts.Backups.List()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": list})
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason    string `json:"reason"`
		WithRules bool   `json:"withRules"`
	}
	_ = decodeJSON(r, &body)
	if body.Reason == "" {
		body.Reason = "手动备份"
	}
	meta, err := s.opts.Backups.Create(body.Reason, body.WithRules)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := s.opts.Backups.Get(id)
	if err != nil {
		if errors.Is(err, backup.ErrInvalidID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "备份不存在: " + id})
			return
		}
		writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="firewall-backup-%s.zip"`, meta.ID))
	zw := zip.NewWriter(w)
	if err := s.opts.Backups.Zip(id, zw); err != nil {
		log.Printf("打包备份失败: %v", err)
	}
	if err := zw.Close(); err != nil {
		log.Printf("关闭 zip 失败: %v", err)
	}
}

func (s *Server) handleViewBackupFile(w http.ResponseWriter, r *http.Request) {
	content, err := s.opts.Backups.ReadFile(r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		if errors.Is(err, backup.ErrInvalidID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "备份文件不存在"})
			return
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"content": content})
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.opts.Backups.Get(id); err != nil {
		if errors.Is(err, backup.ErrInvalidID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "备份不存在: " + id})
		return
	}
	// 恢复前也做一次当前状态备份。
	if _, err := s.opts.Backups.Create("恢复前自动备份", false); err != nil {
		log.Printf("恢复前备份失败(忽略): %v", err)
	}
	if err := s.opts.Backups.RestoreFiles(id); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已恢复配置与脚本"})
}

// handleApplyBackup 恢复备份后立即执行其中的脚本，一步到位。
func (s *Server) handleApplyBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.opts.Backups.Get(id); err != nil {
		if errors.Is(err, backup.ErrInvalidID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "备份不存在: " + id})
		return
	}
	if _, err := s.opts.Backups.Create("应用备份前自动备份", true); err != nil {
		log.Printf("应用备份前备份失败(忽略): %v", err)
	}
	if err := s.opts.Backups.RestoreFiles(id); err != nil {
		writeErr(w, err)
		return
	}
	msg, err := s.opts.Service.Apply()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已恢复并应用备份: " + msg})
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.opts.Backups.Get(id); err != nil {
		if errors.Is(err, backup.ErrInvalidID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "备份不存在: " + id})
		return
	}
	if err := s.opts.Backups.Delete(id); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "已删除"})
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("请求体解析失败: %w", err)
	}
	return nil
}

// EnsureDir 便捷创建目录（供 main 启动时调用）。
func EnsureDir(dir string) error {
	return os.MkdirAll(filepath.Clean(dir), 0o755)
}
