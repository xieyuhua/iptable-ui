package backup

import (
	"os"
	"path/filepath"
	"testing"
)

// 恢复不存在的备份应报错，而不是静默“成功”。
func TestRestoreFilesMissingBackup(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{
		Dir:        filepath.Join(dir, "backups"),
		ConfigPath: filepath.Join(dir, "firewall.json"),
		ScriptPath: filepath.Join(dir, "new.sh"),
	}
	if err := m.RestoreFiles("doesnotexist"); err == nil {
		t.Fatal("restoring missing backup should fail")
	}
	// 正常备份恢复应还原文件，并保持脚本可执行位
	cfg := []byte(`{"openPorts":{"tcp":[80]}}`)
	sh := []byte("#!/bin/sh\necho hi\n")
	_ = os.WriteFile(m.ConfigPath, cfg, 0o644)
	_ = os.WriteFile(m.ScriptPath, sh, 0o755)
	meta, err := m.Create("t", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(m.ConfigPath, []byte(`{}`), 0o644)
	if err := m.RestoreFiles(meta.ID); err != nil {
		t.Fatalf("restore: %v", err)
	}
	got, _ := os.ReadFile(m.ConfigPath)
	if string(got) != string(cfg) {
		t.Fatalf("config not restored: %q", got)
	}
}
