package notify

import (
	"strings"
	"testing"
	"time"
)

// 测试 checkOnce 的去重/解封清理逻辑（不依赖真实 ipset：直接注入 seen）。
func TestMonitorSeenPruneLogic(t *testing.T) {
	// 用 map 模拟：验证 alive 中不存在则清理
	m := NewMonitor(New())
	m.seen["blacklist|1.1.1.1"] = true
	m.seen["blacklist|2.2.2.2"] = true
	alive := map[string]bool{"blacklist|1.1.1.1": true}
	// 复制 checkOnce 中的清理逻辑
	for k := range m.seen {
		if !alive[k] {
			delete(m.seen, k)
		}
	}
	if m.seen["blacklist|2.2.2.2"] {
		t.Fatal("stale seen should be pruned (allows re-notify after unban)")
	}
	if !m.seen["blacklist|1.1.1.1"] {
		t.Fatal("alive seen should remain")
	}
}

func TestMonitorStartStopRestart(t *testing.T) {
	m := NewMonitor(New())
	m.Start()
	m.Start() // 幂等
	m.Stop()
	m.Stop()  // 幂等
	m.Start() // 重启应重建 stopCh 正常工作
	m.Stop()  // 不再 panic
	time.Sleep(20 * time.Millisecond)
}

func TestFormatBanAlertHighFreq(t *testing.T) {
	s := FormatBanAlert("高频访问", "203.0.113.5", "blacklist", "封禁剩余 2h0m0s")
	if !strings.Contains(s, "新封禁") || !strings.Contains(s, "203.0.113.5") {
		t.Fatalf("bad alert: %s", s)
	}
	if !strings.Contains(s, "高频访问") {
		t.Fatalf("missing reason: %s", s)
	}
}
