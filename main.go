package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"firewall-ui/internal/ai"
	"firewall-ui/internal/api"
	"firewall-ui/internal/auth"
	"firewall-ui/internal/backup"
	"firewall-ui/internal/config"
	"firewall-ui/internal/dns"
	"firewall-ui/internal/haproxy"
	"firewall-ui/internal/notify"
	"firewall-ui/internal/sys"
)

//go:embed all:web/dist
var staticFS embed.FS

// version 由构建脚本通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

func main() {
	var (
		addr        = flag.String("addr", ":8004", "监听地址")
		configPath  = flag.String("config", "/www/firewall/firewall.json", "配置文件路径")
		scriptPath  = flag.String("script", "/www/go/new.sh", "生成的 new.sh 路径")
		backupDir   = flag.String("backup", "/www/firewall/backups", "备份目录")
		mode        = flag.String("mode", "systemd", "应用模式: systemd(脱离会话+systemd-run) | direct(syscall.Exec)；旧值 timer 仍兼容")
		timerName   = flag.String("unit", "firewall-apply", "systemd-run transient unit 名")
		accountPath = flag.String("account", "", "账号文件路径（默认与配置同目录的 account.json）")
		envUser     = flag.String("env-user", "FW_UI_USER", "初始用户名的环境变量名")
		envPass     = flag.String("env-pass", "FW_UI_PASSWORD", "初始密码的环境变量名；为空则随机生成并打印")
		printScript = flag.Bool("print-script", false, "把渲染后的 new.sh 输出到 stdout 后退出（用于导出/打包）")
		// AI 日志分析（OpenAI 兼容）。默认关闭。
		aiEnabled = flag.Bool("ai-enabled", false, "启用 AI 日志分析（需同时配置 base-url/model 与 API Key）")
		aiBaseURL = flag.String("ai-base-url", "https://api.openai.com/v1", "AI 服务地址（OpenAI 兼容）")
		aiModel   = flag.String("ai-model", "", "AI 模型名，如 gpt-4o-mini")
		aiKeyEnv  = flag.String("ai-key-env", "FW_UI_AI_KEY", "AI API Key 所在环境变量名")
		// HAProxy 端口转发
		haproxyCfg  = flag.String("haproxy-cfg", "/etc/haproxy/haproxy.cfg", "HAProxy 配置文件路径（应用时写入并重载）")
		haproxyData = flag.String("haproxy-data", "", "HAProxy 规则配置路径（默认与配置同目录 haproxy.json）")
		// DNS（resolv.conf）
		dnsConf = flag.String("dns-conf", "/etc/resolv.conf", "DNS 配置文件路径（保存时写入，写前备份）")
	)
	flag.Parse()

	// 导出脚本模式：不启动服务、不写任何文件。
	if *printScript {
		c, err := config.NewStore(*configPath).Load()
		if err != nil {
			log.Fatalf("加载配置失败: %v", err)
		}
		fmt.Print(c.Render())
		return
	}

	store := config.NewStore(*configPath)
	// 首次启动时生成默认配置与脚本。
	if _, err := os.Stat(*configPath); os.IsNotExist(err) {
		if err := store.Save(config.Default()); err != nil {
			log.Fatalf("写入默认配置失败: %v", err)
		}
		log.Printf("已生成默认配置: %s", *configPath)
	}
	c, err := store.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*scriptPath), 0o755); err != nil {
		log.Fatalf("创建脚本目录失败: %v", err)
	}
	if err := os.WriteFile(*scriptPath, []byte(c.Render()), 0o755); err != nil {
		log.Fatalf("写入脚本失败: %v", err)
	}

	svc, err := sys.NewService(sys.CreateOptions{
		ScriptPath: *scriptPath,
		WorkDir:    "/",
		Mode:       *mode,
		TimerName:  *timerName,
		DBus:       os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "unix:path=/run/systemd/private",
	})
	if err != nil {
		log.Fatalf("初始化执行服务失败: %v", err)
	}

	backups := &backup.Manager{
		Dir:        *backupDir,
		ConfigPath: *configPath,
		ScriptPath: *scriptPath,
		Capture:    sys.CaptureRules,
	}
	if err := api.EnsureDir(*backupDir); err != nil {
		log.Fatalf("创建备份目录失败: %v", err)
	}

	// 永久封禁条目的封禁时间需要本地记录（ipset 无法反推）
	sys.SetBanTimeFile(filepath.Join(filepath.Dir(*configPath), "ban-time.json"))

	// ---- 账号认证 ----
	accPath := *accountPath
	if accPath == "" {
		accPath = filepath.Join(filepath.Dir(*configPath), "account.json")
	}
	var envUserVal, envPassVal string
	if *envUser != "" {
		envUserVal = os.Getenv(*envUser)
	}
	if *envPass != "" {
		envPassVal = os.Getenv(*envPass)
	}
	authStore, generatedPass, err := auth.Open(accPath, envUserVal, envPassVal)
	if err != nil {
		log.Fatalf("初始化账号失败: %v", err)
	}
	if generatedPass != "" {
		fmt.Println()
		fmt.Println("==============================================================")
		fmt.Printf("  首次启动，已随机生成登录密码（请立即保存）\n")
		fmt.Printf("  用户名: %s\n", authStore.Username())
		fmt.Printf("  密码:   %s\n", generatedPass)
		fmt.Printf("  账号文件: %s\n", accPath)
		fmt.Println("  登录后可在界面中修改账号密码")
		fmt.Println("==============================================================")
		fmt.Println()
	}
	sessions := auth.NewSessionManager(12 * time.Hour)

	// ---- 日志白名单与 AI ----
	sys.SetLogSourcesFile(filepath.Join(filepath.Dir(*configPath), "log-sources.json"))
	aiKey := ""
	if *aiKeyEnv != "" {
		aiKey = os.Getenv(*aiKeyEnv)
	}
	aiClient := ai.New(ai.Config{
		Enabled: *aiEnabled,
		BaseURL: *aiBaseURL,
		Model:   *aiModel,
		APIKey:  aiKey,
	})
	// 界面可后台配置 AI，配置持久化到同目录 ai.json（0600，含密钥）
	aiClient.SetConfigPath(filepath.Join(filepath.Dir(*configPath), "ai.json"))

	// ---- 企业微信机器人通知 ----
	notifier := notify.New()
	notifier.SetConfigPath(filepath.Join(filepath.Dir(*configPath), "notify.json"))
	notifyMonitor := notify.NewMonitor(notifier)
	notifyMonitor.Start()
	defer notifyMonitor.Stop()

	// ---- HAProxy 端口转发配置 ----
	hpPath := *haproxyData
	if hpPath == "" {
		hpPath = filepath.Join(filepath.Dir(*configPath), "haproxy.json")
	}
	hpStore := haproxy.NewStore(hpPath)
	hpSvc := &haproxy.Service{
		ConfigFile: *haproxyCfg,
		BackupDir:  *backupDir,
	}

	// ---- DNS 配置管理（resolv.conf）----
	dnsMgr := &dns.Manager{
		Path:      *dnsConf,
		BackupDir: filepath.Join(filepath.Dir(*configPath), "dns-backups"),
	}

	sub, err := fs.Sub(staticFS, "web/dist")
	if err != nil {
		log.Fatalf("内嵌静态资源异常: %v", err)
	}

	server := api.NewServer(api.Options{
		Store:      store,
		ScriptPath: *scriptPath,
		Backups:    backups,
		Service:    svc,
		Static:     sub,
		Auth:       authStore,
		Sessions:   sessions,
		AI:         aiClient,
		Notify:     notifier,
		HAProxy:    hpStore,
		HAProxySvc: hpSvc,
		DNS:        dnsMgr,
		Mode:       *mode,
		Version:    version,
	})

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second, // 备份打包/下载可能较慢
		IdleTimeout:       120 * time.Second,
	}

	log.Printf("防火墙管理界面启动: http://%s  (config=%s script=%s mode=%s)",
		*addr, *configPath, *scriptPath, *mode)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("服务启动失败: %v", err)
	}
}
