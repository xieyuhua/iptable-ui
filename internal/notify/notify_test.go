package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsWecomWebhook(t *testing.T) {
	yes := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc123"
	if !isWecomWebhook(yes) {
		t.Fatal("valid wecom webhook should pass")
	}
	bad := []string{
		"http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc", // 非 https
		"https://evil.com/cgi-bin/webhook/send?key=abc",
		"https://qyapi.weixin.qq.com/other",
		"",
	}
	for _, u := range bad {
		if isWecomWebhook(u) {
			t.Fatalf("should reject %q", u)
		}
	}
}

func TestMaskWebhook(t *testing.T) {
	m := maskWebhook("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=1234567890abcd")
	if strings.Contains(m, "1234567890") {
		t.Fatalf("key leaked: %s", m)
	}
	if !strings.HasSuffix(m, "abcd") {
		t.Fatalf("should keep last4: %s", m)
	}
}

func TestSendMarkdownSuccess(t *testing.T) {
	var got struct {
		MsgType  string `json:"msgtype"`
		Markdown struct {
			Content string `json:"content"`
		} `json:"markdown"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	n := New()
	// 绕过 webhook 域名校验：直接设置 cfg
	n.cfg = Config{Enabled: true, Webhook: srv.URL + "/send?key=x", MaxPerMinute: 10}
	if err := n.SendMarkdown("hello **wecom**", false); err != nil {
		t.Fatal(err)
	}
	if got.MsgType != "markdown" || !strings.Contains(got.Markdown.Content, "hello") {
		t.Fatalf("payload wrong: %+v", got)
	}
}

func TestSendMarkdownErrorCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":93000,"errmsg":"invalid webhook url"}`))
	}))
	defer srv.Close()
	n := New()
	n.cfg = Config{Enabled: true, Webhook: srv.URL + "/send"}
	err := n.SendMarkdown("x", false)
	if err == nil || !strings.Contains(err.Error(), "93000") {
		t.Fatalf("should return errcode error, got %v", err)
	}
	// 状态记录 lastError
	if st := n.Status(); st["lastError"] == "" {
		t.Fatal("lastError should be recorded")
	}
}

func TestSendRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer srv.Close()
	n := New()
	n.cfg = Config{Enabled: true, Webhook: srv.URL + "/send", MaxPerMinute: 2}
	_ = n.SendMarkdown("1", false)
	_ = n.SendMarkdown("2", false)
	if err := n.SendMarkdown("3", false); err == nil {
		t.Fatal("3rd within a minute should be rate limited")
	}
	// force=true 不受限速
	if err := n.SendMarkdown("force", true); err != nil {
		t.Fatalf("force should bypass limit: %v", err)
	}
}

func TestTryClaimCooldown(t *testing.T) {
	n := New()
	n.cfg = Config{IntervalSec: 60}
	if !n.TryClaim("k1") {
		t.Fatal("first claim should be allowed")
	}
	if n.TryClaim("k1") {
		t.Fatal("second claim within cooldown should be denied")
	}
	if !n.TryClaim("k2") {
		t.Fatal("different key should be allowed")
	}
}

func TestFormatBanAlert(t *testing.T) {
	s := FormatBanAlert("高频访问", "1.2.3.4", "blacklist", "封禁剩余 1h0m0s")
	if !strings.Contains(s, "高频访问") || !strings.Contains(s, "1.2.3.4") || !strings.Contains(s, "blacklist") {
		t.Fatalf("format wrong: %s", s)
	}
}

func TestShouldNotifyByReason(t *testing.T) {
	cfg := Config{NotifyScan: true, NotifyRate: true}
	if !shouldNotify("高频访问", cfg) {
		t.Fatal("high frequency should notify when enabled")
	}
	if !shouldNotify("端口扫描", cfg) {
		t.Fatal("scan should notify when enabled")
	}
	cfg2 := Config{NotifyScan: false, NotifyRate: false}
	if shouldNotify("高频访问", cfg2) || shouldNotify("端口扫描", cfg2) {
		t.Fatal("disabled switches should suppress")
	}
	// 未知原因默认推送
	if !shouldNotify("其他", cfg2) {
		t.Fatal("unknown reason defaults to notify")
	}
}
