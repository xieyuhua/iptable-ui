package notify

import (
	"sync"
	"time"

	"firewall-ui/internal/sys"
)

// Monitor 周期检查 ipset 封禁集合的新增条目并推送到企业微信。
type Monitor struct {
	n *Notifier
	// seen 记录已推送过的 "set|ip"；首次运行只做基线不清零，避免重启后重复推送。
	mu      sync.Mutex
	seen    map[string]bool
	started bool
	stopCh  chan struct{}
}

func NewMonitor(n *Notifier) *Monitor {
	return &Monitor{n: n, seen: map[string]bool{}, stopCh: make(chan struct{})}
}

// Start 启动后台监控（幂等）。
func (m *Monitor) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	// 若之前 Stop 过，stopCh 已关闭，需要重建，否则 loop 会立刻退出
	select {
	case <-m.stopCh:
		m.stopCh = make(chan struct{})
	default:
	}
	m.started = true
	m.mu.Unlock()
	go m.loop()
}

// Stop 停止监控。
func (m *Monitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started {
		return
	}
	m.started = false
	close(m.stopCh)
}

func (m *Monitor) loop() {
	// 首次基线：把当前已有封禁记为已见，不推送（避免上线即刷屏）
	m.baseline()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.checkOnce()
		}
	}
}

func (m *Monitor) baseline() {
	bans, err := sys.ListBans()
	if err != nil {
		return
	}
	m.mu.Lock()
	for _, b := range bans {
		m.seen[b.Set+"|"+b.IP] = true
	}
	m.mu.Unlock()
}

// checkOnce 检查一次新增封禁并推送。
func (m *Monitor) checkOnce() {
	cfg := m.n.Snapshot()
	if !cfg.Enabled || cfg.Webhook == "" {
		return
	}
	bans, err := sys.ListBans()
	if err != nil {
		return
	}
	// 当前存在的 key 集合；用于清理已解封的 seen 记录
	alive := make(map[string]bool, len(bans))
	for _, b := range bans {
		alive[b.Set+"|"+b.IP] = true
	}
	m.mu.Lock()
	for k := range m.seen {
		if !alive[k] {
			delete(m.seen, k) // 已解封 → 允许再次被封时重新推送
		}
	}
	m.mu.Unlock()

	for _, b := range bans {
		key := b.Set + "|" + b.IP
		m.mu.Lock()
		seen := m.seen[key]
		m.mu.Unlock()
		if seen {
			continue
		}
		// 标记为已见（无论是否因开关/冷却跳过，避免反复刷屏）
		m.mu.Lock()
		m.seen[key] = true
		m.mu.Unlock()

		// 按原因过滤：扫描/高频开关（高频拉黑对应 blacklist 集合）
		if !shouldNotify(b.Reason, cfg) {
			continue
		}
		// 冷却去重（同 key 在 interval 内不重复）
		if !m.n.TryClaim("ban:" + key) {
			continue
		}
		detail := "命中后已加入黑名单"
		if b.Timeout > 0 {
			detail = "封禁剩余 " + (time.Duration(b.Timeout) * time.Second).String()
		}
		content := FormatBanAlert(b.Reason, b.IP, b.Set, detail)
		// 防止异常 IP 频繁推送：稍作节流
		_ = m.n.SendMarkdown(content, false)
		time.Sleep(120 * time.Millisecond)
	}
}

// shouldNotify 判断某类封禁原因是否应推送。
func shouldNotify(reason string, cfg Config) bool {
	switch reason {
	case "端口扫描":
		return cfg.NotifyScan
	case "高频访问":
		return cfg.NotifyRate
	default:
		return true
	}
}
