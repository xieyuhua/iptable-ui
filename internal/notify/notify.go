package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config 是企业微信机器人推送配置。
type Config struct {
	Enabled      bool   `json:"enabled"`      // 总开关
	Webhook      string `json:"webhook"`      // 企业微信机器人 webhook 地址
	Secret       string `json:"-"`            // 可选：加签 secret（不序列化给前端）
	NotifyScan   bool   `json:"notifyScan"`   // 新扫描封禁推送
	NotifyRate   bool   `json:"notifyRate"`   // 高频拉黑推送
	IntervalSec  int    `json:"intervalSec"`  // 轮询/静默间隔（重复推送冷却）
	MaxPerMinute int    `json:"maxPerMinute"` // 每分钟最多推送条数（限速）
	MentionAll   bool   `json:"mentionAll"`   // 是否 @所有人
}

// persistedConfig 是落盘结构（含 webhook/secret）。
type persistedConfig struct {
	Enabled      bool   `json:"enabled"`
	Webhook      string `json:"webhook"`
	Secret       string `json:"secret"`
	NotifyScan   bool   `json:"notifyScan"`
	NotifyRate   bool   `json:"notifyRate"`
	IntervalSec  int    `json:"intervalSec"`
	MaxPerMinute int    `json:"maxPerMinute"`
	MentionAll   bool   `json:"mentionAll"`
}

// Notifier 管理配置、发送与去重/限速。
type Notifier struct {
	mu       sync.Mutex
	cfg      Config
	cfgPath  string
	client   *http.Client
	sent     map[string]time.Time // 去重：key -> 上次发送时间
	recent   []time.Time          // 限速窗口
	lastErr  string
	lastOKAt time.Time
	sentCnt  int
}

func New() *Notifier {
	return &Notifier{
		client: &http.Client{Timeout: 10 * time.Second},
		sent:   map[string]time.Time{},
		cfg:    Config{IntervalSec: 300, MaxPerMinute: 10, NotifyScan: true, NotifyRate: true},
	}
}

// SetConfigPath 指定持久化文件并加载（0600）。
func (n *Notifier) SetConfigPath(path string) {
	n.mu.Lock()
	n.cfgPath = path
	n.mu.Unlock()
	if data, err := os.ReadFile(path); err == nil {
		var pc persistedConfig
		if json.Unmarshal(data, &pc) == nil {
			n.mu.Lock()
			n.cfg = Config{
				Enabled: pc.Enabled, Webhook: pc.Webhook, Secret: pc.Secret,
				NotifyScan: pc.NotifyScan, NotifyRate: pc.NotifyRate,
				IntervalSec: pc.IntervalSec, MaxPerMinute: pc.MaxPerMinute, MentionAll: pc.MentionAll,
			}
			if n.cfg.IntervalSec <= 0 {
				n.cfg.IntervalSec = 300
			}
			if n.cfg.MaxPerMinute <= 0 {
				n.cfg.MaxPerMinute = 10
			}
			n.mu.Unlock()
		}
	}
}

// Snapshot 返回当前配置副本。
func (n *Notifier) Snapshot() Config {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg
}

// Update 更新配置并持久化。
func (n *Notifier) Update(cfg Config) error {
	cfg.Webhook = strings.TrimSpace(cfg.Webhook)
	if cfg.Enabled || cfg.Webhook != "" {
		if cfg.Webhook == "" {
			return fmt.Errorf("启用通知需要填写企业微信 webhook 地址")
		}
		if !isWecomWebhook(cfg.Webhook) {
			return fmt.Errorf("webhook 必须是企业微信机器人地址（https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...）")
		}
	}
	if cfg.IntervalSec <= 0 {
		cfg.IntervalSec = 300
	}
	if cfg.MaxPerMinute <= 0 {
		cfg.MaxPerMinute = 10
	}
	if cfg.MaxPerMinute > 60 {
		cfg.MaxPerMinute = 60
	}
	n.mu.Lock()
	n.cfg = cfg
	path := n.cfgPath
	n.mu.Unlock()
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		pc := persistedConfig{
			Enabled: cfg.Enabled, Webhook: cfg.Webhook, Secret: cfg.Secret,
			NotifyScan: cfg.NotifyScan, NotifyRate: cfg.NotifyRate,
			IntervalSec: cfg.IntervalSec, MaxPerMinute: cfg.MaxPerMinute, MentionAll: cfg.MentionAll,
		}
		data, err := json.MarshalIndent(pc, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(data, '\n'), 0o600)
	}
	return nil
}

// isWecomWebhook 校验是否为企业微信机器人 webhook。
func isWecomWebhook(u string) bool {
	if !strings.HasPrefix(u, "https://") { // 强约束 https，避免明文
		return false
	}
	pu, err := url.Parse(u)
	if err != nil {
		return false
	}
	return pu.Host == "qyapi.weixin.qq.com" && strings.HasPrefix(pu.Path, "/cgi-bin/webhook/send")
}

// Status 返回前端可见状态（不含 webhook 的 key 完整值，仅掩码）。
func (n *Notifier) Status() map[string]any {
	n.mu.Lock()
	defer n.mu.Unlock()
	return map[string]any{
		"enabled":      n.cfg.Enabled,
		"configured":   n.cfg.Webhook != "",
		"webhookHint":  maskWebhook(n.cfg.Webhook),
		"notifyScan":   n.cfg.NotifyScan,
		"notifyRate":   n.cfg.NotifyRate,
		"intervalSec":  n.cfg.IntervalSec,
		"maxPerMinute": n.cfg.MaxPerMinute,
		"mentionAll":   n.cfg.MentionAll,
		"lastOkAt":     n.lastOKAt,
		"lastError":    n.lastErr,
		"sentCount":    n.sentCnt,
	}
}

func maskWebhook(w string) string {
	if w == "" {
		return ""
	}
	pu, err := url.Parse(w)
	if err != nil {
		return "****"
	}
	key := pu.Query().Get("key")
	if len(key) <= 8 {
		return pu.Scheme + "://" + pu.Host + pu.Path + "?key=****"
	}
	return pu.Scheme + "://" + pu.Host + pu.Path + "?key=****" + key[len(key)-4:]
}

// SendMarkdown 发送 markdown 消息到企业微信群（内容限制 4096 字节）。
// force=true 时忽略"启用"开关/去重/限速（供"测试发送"使用）。
func (n *Notifier) SendMarkdown(content string, force bool) error {
	n.mu.Lock()
	cfg := n.cfg
	n.mu.Unlock()
	if !cfg.Enabled && !force {
		return nil
	}
	if cfg.Webhook == "" {
		return fmt.Errorf("未配置企业微信 webhook")
	}
	if len(content) > 3800 {
		content = content[:3800] + "\n…（内容已截断）"
	}
	if cfg.MentionAll && !force {
		content += "\n<@all>"
	}

	// 限速（非测试）
	if !force && cfg.MaxPerMinute > 0 {
		n.mu.Lock()
		cut := time.Now().Add(-time.Minute)
		keep := n.recent[:0]
		for _, t := range n.recent {
			if t.After(cut) {
				keep = append(keep, t)
			}
		}
		n.recent = keep
		if len(n.recent) >= cfg.MaxPerMinute {
			n.mu.Unlock()
			return fmt.Errorf("推送过于频繁（每分钟上限 %d），已跳过", cfg.MaxPerMinute)
		}
		n.recent = append(n.recent, time.Now())
		n.mu.Unlock()
	}

	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"content": content,
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, cfg.Webhook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		n.recordErr(err)
		return fmt.Errorf("请求企业微信失败: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("企业微信返回 HTTP %d: %s", resp.StatusCode, truncate(string(data), 200))
		n.recordErr(fmt.Errorf("%s", msg))
		return fmt.Errorf("%s", msg)
	}
	// 企业微信返回 {"errcode":0,"errmsg":"ok"}
	var r struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if json.Unmarshal(data, &r) == nil && r.ErrCode != 0 {
		msg := fmt.Sprintf("企业微信错误 %d: %s", r.ErrCode, r.ErrMsg)
		n.recordErr(fmt.Errorf("%s", msg))
		return fmt.Errorf("%s", msg)
	}
	n.recordOK()
	return nil
}

func (n *Notifier) recordErr(err error) {
	n.mu.Lock()
	n.lastErr = err.Error()
	n.mu.Unlock()
}

func (n *Notifier) recordOK() {
	n.mu.Lock()
	n.lastErr = ""
	n.lastOKAt = time.Now()
	n.sentCnt++
	n.mu.Unlock()
}

// MarkSent 用于去重记录：若 key 在 cooldown 内已发送则返回 false（不该再发）。
// 返回 true 表示可以发送并已登记。
func (n *Notifier) TryClaim(key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	cooldown := time.Duration(n.cfg.IntervalSec) * time.Second
	if cooldown <= 0 {
		cooldown = 5 * time.Minute
	}
	if t, ok := n.sent[key]; ok && time.Since(t) < cooldown {
		return false
	}
	n.sent[key] = time.Now()
	// 清理过期
	if len(n.sent) > 5000 {
		cut := time.Now().Add(-cooldown)
		for k, v := range n.sent {
			if v.Before(cut) {
				delete(n.sent, k)
			}
		}
	}
	return true
}

// FormatBanAlert 构造新封禁告警的 markdown 内容。
func FormatBanAlert(reason, ip, set string, detail string) string {
	now := time.Now().Format("2006-01-02 15:04:05")
	emoji := "⚠️"
	if reason == "端口扫描" {
		emoji = "🔍"
	}
	return fmt.Sprintf("%s **防火墙告警：新封禁**\n> 原因：<font color=\"warning\">%s</font>\n> IP：<font color=\"comment\">%s</font>\n> 集合：%s\n> 详情：%s\n> 时间：%s",
		emoji, reason, ip, set, detail, now)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
