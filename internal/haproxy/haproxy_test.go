package haproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeAndDefaults(t *testing.T) {
	c := Config{
		Rules: []Rule{
			{ListenPort: 8080, Backends: []string{" 10.0.0.1:80 ", ""}, Mode: "HTTP"},
		},
	}
	c.Normalize()
	r := c.Rules[0]
	if r.Name != "rule-1" {
		t.Fatalf("default name = %q", r.Name)
	}
	if r.Mode != "http" {
		t.Fatalf("mode = %q want http", r.Mode)
	}
	if len(r.Backends) != 1 || r.Backends[0] != "10.0.0.1:80" {
		t.Fatalf("backends trimmed = %v", r.Backends)
	}
	if c.StatsURI != "/stats" {
		t.Fatalf("stats uri = %q", c.StatsURI)
	}
}

func TestValidateErrors(t *testing.T) {
	bad := Config{Rules: []Rule{
		{Name: "bad name!", ListenPort: 70000, Backends: []string{"nohostport"}},
		{Name: "dup", ListenPort: 80, Backends: []string{"10.0.0.1:80"}},
		{Name: "dup", ListenPort: 80, Backends: []string{"10.0.0.1:80"}},
		{Name: "nobackend", ListenPort: 81, Backends: nil},
		{Name: "badbalance", ListenPort: 82, Backends: []string{"10.0.0.1:80"}, Balance: "xxx"},
		{Name: "badcheckpath", ListenPort: 83, Backends: []string{"10.0.0.1:80"}, CheckPath: "nope"},
	}}
	errs := bad.Validate()
	if len(errs) == 0 {
		t.Fatal("expected validation errors")
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"名称", "监听端口", "后端", "重复", "负载均衡", "健康检查路径"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing error about %q: %s", want, joined)
		}
	}

	good := Config{Rules: []Rule{
		{Name: "web", ListenPort: 443, Mode: "http", Backends: []string{"10.0.0.1:80", "10.0.0.2:80"}, Balance: "leastconn", Check: true, CheckPath: "/health", Enabled: true},
	}}
	if errs := good.Validate(); len(errs) != 0 {
		t.Fatalf("good config errors: %v", errs)
	}
}

func TestRenderBasic(t *testing.T) {
	c := Config{
		Enabled:   true,
		StatsPort: 8404,
		StatsURI:  "/stats",
		Rules: []Rule{
			{Name: "web", ListenPort: 80, Mode: "http", Backends: []string{"10.0.0.1:8080", "10.0.0.2:8080"}, Balance: "roundrobin", Check: true, CheckPath: "/health", Enabled: true},
			{Name: "ssh", ListenAddr: "0.0.0.0", ListenPort: 2222, Mode: "tcp", Backends: []string{"192.168.1.10:22"}, Enabled: true},
			{Name: "disabled-one", ListenPort: 9999, Backends: []string{"10.0.0.1:80"}, Enabled: false},
		},
	}
	out := c.Render()
	checks := []string{
		"frontend fe_web", "bind :80", "mode http", "default_backend be_web",
		"backend be_web", "balance roundrobin", "server s1 10.0.0.1:8080 check inter 5s rise 2 fall 3 httpchk GET /health",
		"server s2 10.0.0.2:8080",
		"frontend fe_ssh", "bind 0.0.0.0:2222", "mode tcp", "server s1 192.168.1.10:22",
		"frontend stats", "bind :8404", "stats enable", "stats uri /stats",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("render missing %q\n---\n%s", want, out)
		}
	}
	// 禁用的规则不应渲染
	if strings.Contains(out, "fe_disabled_one") || strings.Contains(out, "9999") {
		t.Errorf("disabled rule should not render: %s", out)
	}
	// tcp 规则不应带 httplog
	if strings.Count(out, "option httplog") != 1 {
		t.Errorf("option httplog should appear only for http rule, got %d", strings.Count(out, "option httplog"))
	}
}

func TestStoreSaveLoad(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "haproxy.json"))
	// 初始为空规则
	c, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled {
		t.Fatal("default disabled")
	}
	// 保存合法配置
	c.Enabled = true
	c.Rules = []Rule{{Name: "web", ListenPort: 80, Backends: []string{"10.0.0.1:80"}, Enabled: true}}
	if err := st.Save(c); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load()
	if err != nil || len(got.Rules) != 1 || got.Rules[0].Name != "web" {
		t.Fatalf("reload wrong: %+v err=%v", got, err)
	}
	// 非法配置应拒绝保存
	bad := Config{Rules: []Rule{{Name: "x", ListenPort: 0, Backends: nil}}}
	if err := st.Save(bad); err == nil {
		t.Fatal("invalid config should fail Save")
	}
}

func TestServicePreviewAndCheckNoBin(t *testing.T) {
	svc := &Service{ConfigFile: filepath.Join(t.TempDir(), "haproxy.cfg")}
	c := Config{Enabled: true, Rules: []Rule{{Name: "web", ListenPort: 80, Backends: []string{"10.0.0.1:80"}, Enabled: true}}}
	if p := svc.Preview(c); !strings.Contains(p, "frontend fe_web") {
		t.Fatalf("preview wrong: %s", p)
	}
	// 无 haproxy 二进制时 Check 应返回 ok（跳过检查）
	msg, err := svc.Check(c)
	if err != nil {
		t.Fatalf("check should pass without haproxy bin: %v", err)
	}
	if msg == "" {
		t.Fatal("check message empty")
	}
}

func TestServiceApplyDisabledDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "haproxy.cfg")
	svc := &Service{ConfigFile: cfgFile}
	// Enabled=false → 不写文件
	c := Config{Enabled: false, Rules: []Rule{{Name: "web", ListenPort: 80, Backends: []string{"10.0.0.1:80"}, Enabled: true}}}
	msg, err := svc.Apply(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "未启用") {
		t.Fatalf("msg = %q", msg)
	}
	if _, err := os.Stat(cfgFile); err == nil {
		t.Fatal("disabled config should not create cfg file")
	}
}

func TestSaveConfigFileWritesRendered(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "haproxy.cfg")
	c := Config{Enabled: true, Rules: []Rule{{Name: "web", ListenPort: 80, Backends: []string{"10.0.0.1:80"}, Enabled: true}}}
	if err := SaveConfigFile(cfgFile, c); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "frontend fe_web") {
		t.Fatalf("file content wrong: %s", data)
	}
}

// 统计页字段：换行/注入字符应被拒绝；用户与密码必须成对；密码应可持久化并渲染。
func TestValidateStatsAuth(t *testing.T) {
	bad := Config{StatsPort: 8404, StatsURI: "/stats\n    bind 0.0.0.0:9999", StatsUser: "admin\n    stats admin if TRUE"}
	if errs := bad.Validate(); len(errs) == 0 {
		t.Fatal("newline in stats fields should be rejected")
	}
	onlyUser := Config{StatsPort: 8404, StatsURI: "/stats", StatsUser: "admin"}
	if errs := onlyUser.Validate(); len(errs) == 0 {
		t.Fatal("stats user without password should be rejected")
	}
	good := Config{StatsPort: 8404, StatsURI: "/stats", StatsUser: "admin", StatsPass: "s3cret"}
	if errs := good.Validate(); len(errs) != 0 {
		t.Fatalf("paired stats auth should pass: %v", errs)
	}
	if out := good.Render(); !strings.Contains(out, "stats auth admin:s3cret") {
		t.Fatalf("render missing stats auth: %s", out)
	}
	// 持久化应保留密码
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "haproxy.json"))
	if err := st.Save(good); err != nil {
		t.Fatalf("save stats auth: %v", err)
	}
	got, err := st.Load()
	if err != nil || got.StatsPass != "s3cret" || got.StatsUser != "admin" {
		t.Fatalf("reload lost stats auth: %+v err=%v", got, err)
	}
}
