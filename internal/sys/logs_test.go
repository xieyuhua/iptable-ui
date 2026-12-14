package sys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogWhitelist(t *testing.T) {
	dir := t.TempDir()
	if !strings.HasPrefix(dir, "/") {
		t.Skip("Windows 临时目录非 Unix 风格，跳过（校验逻辑已在 Linux 验证）")
	}
	logFile := filepath.Join(dir, "app.log")
	content := `2026-01-01 GET / 200
2026-01-01 GET /x 500
2026-01-01 Exception: boom
2026-01-01 timeout while connecting
2026-01-01 Permission denied
`
	if err := os.WriteFile(logFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	SetLogSourcesFile(filepath.Join(dir, "log-sources.json"))
	if err := SetLogSources([]LogSource{{Name: "test", Path: logFile}}); err != nil {
		t.Fatal(err)
	}

	// 白名单外的路径应被拒绝
	if _, err := AnalyzeLog(filepath.Join(dir, "other.log"), 100); err == nil {
		t.Fatal("non-whitelisted path must be rejected")
	}
	// 路径穿越应被白名单拦截
	if _, err := AnalyzeLog(logFile+"../../../etc/passwd", 10); err == nil {
		t.Fatal("path traversal must be rejected")
	}

	res, err := AnalyzeLog(logFile, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Lines != 5 {
		t.Fatalf("lines = %d, want 5", res.Lines)
	}
	if res.TotalErr < 4 {
		t.Fatalf("expected >=4 error lines, got %d (%+v)", res.TotalErr, res.Errors)
	}
}

func TestSetLogSourcesValidation(t *testing.T) {
	dir := t.TempDir()
	SetLogSourcesFile(filepath.Join(dir, "ls.json"))
	if err := SetLogSources([]LogSource{{Name: "x", Path: "relative/path.log"}}); err == nil {
		t.Fatal("relative path should be rejected")
	}
	if err := SetLogSources([]LogSource{{Name: "x", Path: "/var/log/../etc/passwd"}}); err == nil {
		t.Fatal(".. should be rejected")
	}
	if err := SetLogSources([]LogSource{{Name: "", Path: "/var/log/x"}}); err == nil {
		t.Fatal("empty name should be rejected")
	}
	if err := SetLogSources([]LogSource{{Name: "ok", Path: "/var/log/messages"}}); err != nil {
		t.Fatalf("valid source should pass: %v", err)
	}
}
func TestSetLogSourcesRejectsSensitive(t *testing.T) {
	SetLogSourcesFile("")
	for _, bad := range []string{"/etc/shadow", "/etc/passwd", "/etc/ssh/sshd_config", "/root/.ssh/id_rsa", "/proc/self/environ"} {
		if err := SetLogSources([]LogSource{{Name: "x", Path: bad}}); err == nil {
			t.Fatalf("sensitive path %q must be rejected", bad)
		}
	}
	// 正常日志路径应通过
	if err := SetLogSources([]LogSource{{Name: "ok", Path: "/var/log/messages"}}); err != nil {
		t.Fatalf("normal log path should pass: %v", err)
	}
}
