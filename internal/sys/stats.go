package sys

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BanEntry 是一条封禁记录（来自 ipset 集合）。
type BanEntry struct {
	IP      string `json:"ip"`
	Set     string `json:"set"`
	Reason  string `json:"reason"`
	Timeout int64  `json:"timeout"` // 剩余秒数，0 表示永久
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
	// BanTime 是封禁发生时间（RFC3339）。
	BanTime string `json:"banTime,omitempty"`
	// BanTS 是封禁发生时间的 Unix 秒，便于前端排序。
	BanTS int64 `json:"banTs,omitempty"`
}

// BanEvent 是一条封禁日志（来自内核日志）。
type BanEvent struct {
	Time    string `json:"time"`
	IP      string `json:"ip"`
	Message string `json:"message"`
}

// BanSets 是脚本使用的封禁相关集合（固定项）。
var BanSets = map[string]string{
	"blacklist":    "高频访问",
	"scanneripset": "端口扫描",
}

// banSetReason 返回集合的封禁原因；scanneripset2/3... 归为「端口扫描」。
func banSetReason(set string) (string, bool) {
	if r, ok := BanSets[set]; ok {
		return r, true
	}
	if set == "scanneripset" || strings.HasPrefix(set, "scanneripset") {
		return "端口扫描", true
	}
	return "", false
}

// discoverBanSets 列出当前系统存在的封禁相关集合（blacklist + 所有 scanneripset*）。
func discoverBanSets() []string {
	sets, err := ListIPSets()
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range sets {
		if _, ok := banSetReason(s.Name); ok {
			out = append(out, s.Name)
		}
	}
	return out
}

// banClock 为无法从 ipset 反推封禁时间的条目（如永久黑名单）记录首次发现时间。
// 超时型集合可由 "默认时长 - 剩余时长" 精确推算；永久条目只能以首次观测为准。
type banClock struct {
	mu   sync.Mutex
	path string
	seen map[string]int64 // "set|ip" -> unix 秒
}

var clock = &banClock{seen: map[string]int64{}}

// SetBanTimeFile 指定封禁时间的持久化文件（为空则仅保存在内存）。
func SetBanTimeFile(path string) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.path = path
	clock.loadLocked()
}

func (b *banClock) loadLocked() {
	b.seen = map[string]int64{}
	if b.path == "" {
		return
	}
	data, err := os.ReadFile(b.path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &b.seen)
}

func (b *banClock) saveLocked() {
	if b.path == "" {
		return
	}
	data, err := json.MarshalIndent(b.seen, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(b.path, append(data, '\n'), 0o644)
}

// stamp 为条目补齐封禁时间：能推算的以推算为准，否则用首次观测时间，
// 并清理已解封条目的记录。
func (b *banClock) stamp(entries []BanEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now().Unix()
	changed := false
	alive := make(map[string]bool, len(entries))

	for i := range entries {
		key := entries[i].Set + "|" + entries[i].IP
		alive[key] = true

		derived := entries[i].BanTS
		prev, had := b.seen[key]

		var ts int64
		switch {
		case derived > 0:
			ts = derived
			// 超时型条目以推算值为准，同时记录以便后续参考
			if !had || abs64(prev-ts) > 60 {
				b.seen[key] = ts
				changed = true
			}
		case had:
			ts = prev
		default:
			ts = now
			b.seen[key] = ts
			changed = true
		}

		t := time.Unix(ts, 0)
		entries[i].BanTS = ts
		entries[i].BanTime = t.UTC().Format(time.RFC3339)
	}

	for key := range b.seen {
		if !alive[key] {
			delete(b.seen, key)
			changed = true
		}
	}
	if changed {
		b.saveLocked()
	}
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// ListBans 读取封禁集合内容。ipset list 输出为文本，这里做轻量解析。
func ListBans() ([]BanEntry, error) {
	var out []BanEntry
	// 动态发现所有封禁集合（含 scanneripset2/3/...），避免多规则时遗漏
	sets := discoverBanSets()
	if len(sets) == 0 {
		// 兜底：至少尝试固定集合
		for set := range BanSets {
			sets = append(sets, set)
		}
	}
	for _, set := range sets {
		reason, _ := banSetReason(set)
		entries, err := listSet(set, reason)
		if err != nil {
			continue
		}
		out = append(out, entries...)
	}
	if len(out) == 0 {
		return nil, nil
	}
	clock.stamp(out)
	// 按封禁时间倒序（最新在前）
	sort.Slice(out, func(i, j int) bool { return out[i].BanTS > out[j].BanTS })
	return out, nil
}

func listSet(set, reason string) ([]BanEntry, error) {
	cmd := exec.Command("ipset", "list", set)
	data, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var entries []BanEntry
	var cur *BanEntry
	// 集合默认 timeout（Header 行），用于由剩余时长反推封禁起始时间
	var setDefaultTimeout int64
	now := time.Now()
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "Timeout:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// 头部行: "Header: family inet hashsize 1024 maxelem 65536 timeout 7200"
		if fields[0] == "Header:" {
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "timeout" {
					if v := atoi64(fields[i+1]); v > 0 {
						setDefaultTimeout = v
					}
				}
			}
			continue
		}
		// 条目行形如: "1.2.3.4 timeout 7100 packets 5 bytes 300"
		if isIP(fields[0]) {
			cur = &BanEntry{IP: fields[0], Set: set, Reason: reason}
			for i := 1; i+1 < len(fields); i += 2 {
				switch fields[i] {
				case "timeout":
					cur.Timeout = atoi64(fields[i+1])
				case "packets":
					cur.Packets = atoi64(fields[i+1])
				case "bytes":
					cur.Bytes = atoi64(fields[i+1])
				}
			}
			// banTime = 现在 - (集合总时长 - 剩余时长)；无超时则视为永久，取当前时间
			var start time.Time
			if cur.Timeout > 0 && setDefaultTimeout > 0 {
				elapsed := setDefaultTimeout - cur.Timeout
				if elapsed < 0 {
					elapsed = 0
				}
				start = now.Add(-time.Duration(elapsed) * time.Second)
			} else {
				start = now
			}
			cur.BanTime = start.UTC().Format(time.RFC3339)
			cur.BanTS = start.Unix()
			entries = append(entries, *cur)
		}
	}
	return entries, nil
}

func contains(fields []string, kw string) bool {
	for _, f := range fields {
		if f == kw {
			return true
		}
	}
	return false
}

func isIP(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// BanLogPath 内核日志文件。优先按常见位置探测。
func BanLogPath() string {
	// 允许通过环境变量显式指定内核日志路径（自定义 rsyslog 位置或测试用）
	if p := os.Getenv("FW_UI_KERN_LOG"); p != "" {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	for _, p := range []string{"/var/log/kern.log", "/var/log/messages", "/var/log/syslog"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// ReadBanEvents 从内核日志中提取封禁相关事件（最多 limit 条，倒序）。
// 仅匹配同时包含 "IN=" 或 "SRC=" 且带有 DROP 的行，避免噪音。
func ReadBanEvents(limit int) ([]BanEvent, error) {
	path := BanLogPath()
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// 简单环形缓冲，避免把整份日志读进内存。
	ring := make([]BanEvent, 0, limit)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "SRC=") || !strings.Contains(line, "DROP") {
			continue
		}
		ev := BanEvent{Time: parseKernelTime(line), IP: extractField(line, "SRC="), Message: line}
		if ev.IP == "" {
			continue
		}
		ring = append(ring, ev)
		if len(ring) > limit {
			ring = ring[1:]
		}
	}
	// 倒序
	for i, j := 0, len(ring)-1; i < j; i, j = i+1, j-1 {
		ring[i], ring[j] = ring[j], ring[i]
	}
	return ring, nil
}

func extractField(line, key string) string {
	i := strings.Index(line, key)
	if i < 0 {
		return ""
	}
	rest := line[i+len(key):]
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		end = len(rest)
	}
	return rest[:end]
}

func parseKernelTime(line string) string {
	// 常见格式 "Dec  7 10:00:00 host kernel: ..." 取前 15 个字符
	if len(line) >= 15 {
		return line[:15]
	}
	return time.Now().Format("Jan _2 15:04:05")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// TrafficStat 是网卡流量计数。
type TrafficStat struct {
	Iface   string `json:"iface"`
	RxBytes int64  `json:"rxBytes"`
	TxBytes int64  `json:"txBytes"`
	RxPkts  int64  `json:"rxPkts"`
	TxPkts  int64  `json:"txPkts"`
}

// ReadTraffic 读取 /proc/net/dev，返回各物理网卡累计流量。
func ReadTraffic() ([]TrafficStat, error) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	var out []TrafficStat
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "docker") {
			continue
		}
		f := strings.Fields(parts[1])
		// 需要访问 f[8]、f[9]，至少 10 个字段
		if len(f) < 10 {
			continue
		}
		out = append(out, TrafficStat{
			Iface:   iface,
			RxBytes: atoi64(f[0]),
			RxPkts:  atoi64(f[1]),
			TxBytes: atoi64(f[8]),
			TxPkts:  atoi64(f[9]),
		})
	}
	return out, nil
}
