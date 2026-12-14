package auth

import (
	"sync"
	"time"
)

// LoginThrottle 对登录失败按来源 IP 计数并临时锁定，抵御暴力破解。
// 纯内存实现，进程内有效；重启后清零（配合 systemd 重启策略可接受）。
type LoginThrottle struct {
	mu       sync.Mutex
	attempts map[string]*throttleEntry
	max      int           // 窗口内允许的失败次数
	window   time.Duration // 统计窗口
	lockFor  time.Duration // 超出后锁定时长
}

type throttleEntry struct {
	count int
	first time.Time
	lock  time.Time // 锁定截止时间
}

// NewLoginThrottle 创建默认策略：5 分钟内失败 5 次，锁定 15 分钟。
func NewLoginThrottle() *LoginThrottle {
	return &LoginThrottle{
		attempts: map[string]*throttleEntry{},
		max:      5,
		window:   5 * time.Minute,
		lockFor:  15 * time.Minute,
	}
}

// Allow 判断该来源当前是否允许尝试登录。返回剩余锁定时长（0 表示允许）。
func (t *LoginThrottle) Allow(key string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.attempts[key]
	if e == nil {
		return 0, true
	}
	now := time.Now()
	if now.Before(e.lock) {
		return e.lock.Sub(now), false
	}
	// 锁定已过期或窗口已过，重置
	if now.Sub(e.first) > t.window && now.After(e.lock) {
		delete(t.attempts, key)
	}
	return 0, true
}

// Fail 记录一次失败；达到阈值则锁定。
func (t *LoginThrottle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	e := t.attempts[key]
	if e == nil || now.Sub(e.first) > t.window {
		e = &throttleEntry{first: now}
		t.attempts[key] = e
	}
	e.count++
	if e.count >= t.max {
		e.lock = now.Add(t.lockFor)
	}
	// 简单清理，避免 map 无限增长
	if len(t.attempts) > 10000 {
		for k, v := range t.attempts {
			if now.Sub(v.first) > t.window && now.After(v.lock) {
				delete(t.attempts, k)
			}
		}
	}
}

// Success 登录成功后清除该来源的失败记录。
func (t *LoginThrottle) Success(key string) {
	t.mu.Lock()
	delete(t.attempts, key)
	t.mu.Unlock()
}

// Locked 返回当前被锁定的来源数量（供状态展示）。
func (t *LoginThrottle) Locked() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	n := 0
	for _, e := range t.attempts {
		if now.Before(e.lock) {
			n++
		}
	}
	return n
}
