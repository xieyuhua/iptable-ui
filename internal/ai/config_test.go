package ai

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUpdateConfigPersistAndMask(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ai.json")
	c := New(Config{})
	c.SetConfigPath(path)

	// 更新配置（持久化）
	if err := c.UpdateConfig(Config{Enabled: true, BaseURL: "https://api.openai.com/v1", Model: "gpt-4o-mini", APIKey: "sk-secret-1234", MaxTokens: 800}); err != nil {
		t.Fatal(err)
	}
	if !c.Enabled() {
		t.Fatal("should be enabled")
	}
	st := c.Status()
	if st["hasKey"] != true {
		t.Fatalf("hasKey wrong: %v", st)
	}
	// 状态不得泄漏完整密钥
	for _, v := range st {
		if s, ok := v.(string); ok && strings.Contains(s, "sk-secret-1234") {
			t.Fatalf("status leaked key: %v", st)
		}
	}
	if st["keyHint"] != "****1234" {
		t.Fatalf("keyHint = %v", st["keyHint"])
	}

	// 文件权限 600，包含密钥
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows 上 chmod 语义不同，仅在类 Unix 平台断言权限
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file perm = %o, want 600", fi.Mode().Perm())
	}

	// 新客户端从文件加载 → 应恢复配置
	c2 := New(Config{})
	c2.SetConfigPath(path)
	if !c2.Enabled() {
		t.Fatal("reload should be enabled")
	}
	if c2.Snapshot().Model != "gpt-4o-mini" || c2.Snapshot().APIKey != "sk-secret-1234" {
		t.Fatalf("reload wrong: %+v", c2.Snapshot())
	}
}
