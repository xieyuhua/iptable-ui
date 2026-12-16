package dns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRenderRoundTrip(t *testing.T) {
	raw := `# comment
nameserver 8.8.8.8
nameserver 114.114.114.114
search example.com internal.lan
options ndots:2 timeout:2
`
	c := Parse(raw)
	if len(c.Nameservers) != 2 || c.Nameservers[0] != "8.8.8.8" {
		t.Fatalf("nameservers = %v", c.Nameservers)
	}
	if len(c.Search) != 2 || c.Search[1] != "internal.lan" {
		t.Fatalf("search = %v", c.Search)
	}
	if len(c.Options) != 2 {
		t.Fatalf("options = %v", c.Options)
	}
	out := c.Render()
	if !strings.Contains(out, "nameserver 8.8.8.8") || !strings.Contains(out, "search example.com internal.lan") {
		t.Fatalf("render = %s", out)
	}
	// 再解析应一致
	c2 := Parse(out)
	if len(c2.Nameservers) != 2 || len(c2.Search) != 2 {
		t.Fatalf("roundtrip mismatch: %+v", c2)
	}
}

func TestValidate(t *testing.T) {
	bad := Config{
		Nameservers: []string{"not-an-ip", "8.8.8.8"},
		Search:      []string{"bad_domain!"},
		Options:     []string{"ndots:2", "bad option"},
		Domain:      "bad domain",
	}
	errs := bad.Validate()
	if len(errs) == 0 {
		t.Fatal("expected errors")
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"nameserver", "search", "options", "domain"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	empty := Config{}
	if len(empty.Validate()) == 0 {
		t.Fatal("empty nameservers should be invalid")
	}
	good := Config{Nameservers: []string{"8.8.8.8", "2001:4860:4860::8888"}, Search: []string{"example.com"}, Options: []string{"ndots:2"}}
	if errs := good.Validate(); len(errs) != 0 {
		t.Fatalf("good config errors: %v", errs)
	}
}

func TestSaveAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Path: path, BackupDir: filepath.Join(dir, "backups")}
	cfg := Config{Nameservers: []string{"8.8.8.8", "8.8.4.4"}, Search: []string{"example.com"}}
	if err := m.Save(cfg, false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "nameserver 8.8.8.8") {
		t.Fatalf("saved content: %s", data)
	}
	// 备份应含旧内容
	baks, _ := filepath.Glob(filepath.Join(dir, "backups", "resolv.conf.*"))
	if len(baks) != 1 {
		t.Fatalf("backups = %v", baks)
	}
	old, _ := os.ReadFile(baks[0])
	if !strings.Contains(string(old), "1.1.1.1") {
		t.Fatalf("backup content = %s", old)
	}
	// Status 应包含备份
	st, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Backups) != 1 {
		t.Fatalf("status backups = %d", len(st.Backups))
	}
	if st.Config.Nameservers[0] != "8.8.8.8" {
		t.Fatalf("status config = %+v", st.Config)
	}
}

func TestSaveRejectsSymlinkWithoutForce(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.conf")
	_ = os.WriteFile(target, []byte("nameserver 1.1.1.1\n"), 0o644)
	link := filepath.Join(dir, "resolv.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlink not supported:", err)
	}
	m := &Manager{Path: link}
	cfg := Config{Nameservers: []string{"8.8.8.8"}}
	if err := m.Save(cfg, false); err == nil {
		t.Fatal("should refuse to write symlink without force")
	}
	// Status 应识别为符号链接
	st, _ := m.Status()
	if !st.IsSymlink {
		t.Fatal("status should detect symlink")
	}
}

func TestValidateRejectsBadNameserver(t *testing.T) {
	c := Config{Nameservers: []string{"8.8.8.8; rm -rf /"}}
	errs := c.Validate()
	if len(errs) == 0 {
		t.Fatal("should reject injection")
	}
}
