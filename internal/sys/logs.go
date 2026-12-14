package sys

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// LogSource 是一个可读取的日志来源（白名单）。
type LogSource struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Exists 表示当前是否存在
	Exists bool  `json:"exists"`
	Size   int64 `json:"size"`
}

// logSourceFile 是持久化的白名单配置。
type logSourceStore struct {
	mu      sync.RWMutex
	Path    string      `json:"-"`
	Sources []LogSource `json:"sources"`
}

var logStore = &logSourceStore{}

// SetLogSourcesFile 指定白名单文件路径并加载。
func SetLogSourcesFile(path string) {
	logStore.mu.Lock()
	defer logStore.mu.Unlock()
	logStore.Path = path
	logStore.loadLocked()
}

// DefaultLogSources 是首次使用的建议日志路径。
func defaultLogSources() []LogSource {
	return []LogSource{
		{Name: "系统消息", Path: "/var/log/messages"},
		{Name: "安全日志", Path: "/var/log/secure"},
		{Name: "定时任务", Path: "/var/log/cron"},
		{Name: "Nginx 访问", Path: "/www/wwwlogs/access.log"},
		{Name: "Nginx 错误", Path: "/www/wwwlogs/error.log"},
	}
}

func (s *logSourceStore) loadLocked() {
	s.Sources = nil
	if s.Path != "" {
		if data, err := os.ReadFile(s.Path); err == nil {
			_ = json.Unmarshal(data, s)
		}
	}
	if len(s.Sources) == 0 {
		s.Sources = defaultLogSources()
	}
}

// ListLogSources 返回白名单日志来源及存在状态。
func ListLogSources() []LogSource {
	logStore.mu.RLock()
	sources := append([]LogSource(nil), logStore.Sources...)
	logStore.mu.RUnlock()

	out := make([]LogSource, 0, len(sources))
	for _, src := range sources {
		src.Exists = false
		src.Size = 0
		if fi, err := os.Stat(src.Path); err == nil && !fi.IsDir() {
			src.Exists = true
			src.Size = fi.Size()
		}
		out = append(out, src)
	}
	return out
}

// SetLogSources 更新白名单（仅供配置，需校验路径为绝对路径）。
func SetLogSources(sources []LogSource) error {
	for _, src := range sources {
		// Unix 日志路径始终以 / 开头；用该规则而非 filepath.IsAbs，
		// 以便在 Windows 上开发/测试时也能校验 Unix 风格路径。
		if !strings.HasPrefix(src.Path, "/") {
			return fmt.Errorf("日志路径必须是绝对路径（以 / 开头）: %q", src.Path)
		}
		if strings.Contains(src.Path, "..") {
			return fmt.Errorf("日志路径不允许包含 ..: %q", src.Path)
		}
		if strings.TrimSpace(src.Name) == "" {
			return fmt.Errorf("日志来源名称不能为空")
		}
		if isSensitivePath(src.Path) {
			return fmt.Errorf("拒绝读取敏感文件: %q", src.Path)
		}
	}
	logStore.mu.Lock()
	defer logStore.mu.Unlock()
	logStore.Sources = sources
	if logStore.Path != "" {
		data, err := json.MarshalIndent(logStore, "", "  ")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(logStore.Path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(logStore.Path, append(data, '\n'), 0o644)
	}
	return nil
}

// sensitivePaths 是不允许作为日志来源的系统敏感文件/目录前缀。
var sensitivePaths = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/ssh/",
	"/root/", "/proc/", "/sys/", "/dev/", "/boot/",
	"/etc/ssl/private/", "/etc/pki/", "/var/lib/mysql/",
}

// isSensitivePath 拒绝读取包含凭据/密钥的系统敏感文件。
func isSensitivePath(p string) bool {
	for _, s := range sensitivePaths {
		if p == s || strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// allowedPath 判断给定路径是否在白名单内（精确匹配）。
func allowedPath(path string) bool {
	logStore.mu.RLock()
	defer logStore.mu.RUnlock()
	for _, src := range logStore.Sources {
		if src.Path == path {
			return true
		}
	}
	return false
}

// LogError 是聚合出的错误条目。
type LogError struct {
	Pattern string   `json:"pattern"` // 匹配的关键字/规则名
	Count   int      `json:"count"`
	Samples []string `json:"samples"` // 最多 3 条样例
}

// LogAnalysis 是日志分析结果。
type LogAnalysis struct {
	Source   string     `json:"source"`
	Path     string     `json:"path"`
	Size     int64      `json:"size"`
	Lines    int        `json:"lines"`    // 读取的总行数
	Tail     []string   `json:"tail"`     // 末尾 N 行
	Errors   []LogError `json:"errors"`   // 按规则聚合
	TotalErr int        `json:"totalErr"` // 命中错误规则的总行数
}

var errorPatterns = []struct {
	Name string
	Re   *regexp.Regexp
}{
	{"HTTP 5xx", regexp.MustCompile(`(?:^|\s)["']?5\d\d(?:[\s"']|$)`)},
	{"异常", regexp.MustCompile(`Exception|Traceback|panic:|FATAL`)},
	{"超时", regexp.MustCompile(`(?i)timeout|timed out`)},
	{"连接拒绝", regexp.MustCompile(`(?i)connection refused|connection reset`)},
	{"内存/OOM", regexp.MustCompile(`(?i)out of memory|oom-kill|Cannot allocate memory`)},
	{"磁盘/空间", regexp.MustCompile(`(?i)no space left|disk full|read-only file system`)},
	{"权限", regexp.MustCompile(`(?i)permission denied|access denied|authentication failure`)},
	{"错误级别", regexp.MustCompile(`(?i)\b(error|fail|fatal|critical)\b`)},
}

// SearchOptions 控制增量读取与关键词过滤。
type SearchOptions struct {
	Offset   int64  `json:"offset"`   // 从该字节偏移开始读（0=从头；通常传上次返回的 Offset）
	MaxBytes int64  `json:"maxBytes"` // 本次最多读取字节数（默认 512KB）
	Keyword  string `json:"keyword"`  // 关键词（子串，大小写不敏感；空=不过滤）
	Limit    int    `json:"limit"`    // 最多返回行数（默认 500，防止刷屏）
}

// LogChunk 是一次增量读取的结果。
type LogChunk struct {
	Path      string   `json:"path"`
	Lines     []string `json:"lines"`
	Offset    int64    `json:"offset"`    // 下次读取的起始偏移
	Truncated bool     `json:"truncated"` // 是否因 maxBytes 未读完（前端可立即再来一次）
	Matched   int      `json:"matched"`   // 本次读取中命中关键词的行数（不含 limit 截断部分）
	Read      int      `json:"read"`      // 本次扫描的行数
	FileSize  int64    `json:"fileSize"`  // 文件当前大小
	Rotated   bool     `json:"rotated"`   // 检测到文件变小（轮转），已从头读
}

// SearchLog 从 offset 开始增量读取日志，并按关键词过滤，返回新偏移。
// 用于前端实时刷新：每次把上次的 Offset 传回，即可只拿增量。
func SearchLog(path string, opt SearchOptions) (*LogChunk, error) {
	if !allowedPath(path) {
		return nil, fmt.Errorf("日志路径不在白名单内: %q", path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("无法读取日志文件: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("路径是目录而非文件")
	}

	if opt.MaxBytes <= 0 || opt.MaxBytes > 4<<20 {
		opt.MaxBytes = 512 << 10
	}
	if opt.Limit <= 0 || opt.Limit > 5000 {
		opt.Limit = 500
	}
	offset := opt.Offset
	rotated := false
	if offset < 0 {
		offset = 0
	}
	// 文件变小（轮转/截断）：从头部重读
	if offset > fi.Size() {
		rotated = true
		offset = 0
	}
	// 偏移为 0 且未显式要求增量时，从文件尾部回看最多 512KB，
	// 避免首次加载把巨大日志从头读一遍。
	if offset == 0 && opt.Offset == 0 && fi.Size() > opt.MaxBytes {
		offset = fi.Size() - opt.MaxBytes
		// 跳过可能被截断的首行
		rotated = false
	}
	if offset > fi.Size() {
		offset = 0
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}

	// 只有当前偏移落在行中间时，才需要丢弃第一段半行。
	// 判断方式：读取偏移前一个字节，若是 '\n' 则说明正处行首。
	startedMidLine := false
	if offset > 0 {
		if _, err := f.Seek(offset-1, io.SeekStart); err == nil {
			one := make([]byte, 1)
			if n, _ := f.Read(one); n == 1 && one[0] != '\n' {
				startedMidLine = true
			}
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, err
		}
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	var lines []string
	var read, matched, consumed int64
	keyword := strings.ToLower(strings.TrimSpace(opt.Keyword))
	const maxLine = 8192

	first := true
	for consumed < opt.MaxBytes {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			skip := startedMidLine && first
			first = false
			consumed += int64(len(line))
			if skip {
				if err == io.EOF {
					break
				}
				continue
			}
			read++
			line = strings.TrimRight(line, "\r\n")
			if len(line) > maxLine {
				line = line[:maxLine] + "…"
			}
			if keyword == "" || strings.Contains(strings.ToLower(line), keyword) {
				matched++
				if len(lines) < opt.Limit {
					lines = append(lines, line)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
	}

	newOffset := offset + consumed
	truncated := newOffset < fi.Size()
	if lines == nil {
		lines = []string{}
	}
	return &LogChunk{
		Path:      path,
		Lines:     lines,
		Offset:    newOffset,
		Truncated: truncated,
		Matched:   int(matched),
		Read:      int(read),
		FileSize:  fi.Size(),
		Rotated:   rotated,
	}, nil
}

// AnalyzeLog 读取白名单内的日志，返回尾部内容与错误聚合。
// tailN 为展示的末尾行数（默认 200）。
func AnalyzeLog(path string, tailN int) (*LogAnalysis, error) {
	if !allowedPath(path) {
		return nil, fmt.Errorf("日志路径不在白名单内: %q", path)
	}
	if tailN <= 0 || tailN > 2000 {
		tailN = 200
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("无法读取日志文件: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("路径是目录而非文件")
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// 环形缓冲保存末尾 N 行；同时统计错误模式
	tail := make([]string, 0, tailN)
	buckets := make(map[string]*LogError)
	totalLines := 0
	totalErr := 0
	const maxLine = 4096

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxLine)
	for sc.Scan() {
		line := sc.Text()
		totalLines++
		if len(line) > maxLine {
			line = line[:maxLine]
		}
		tail = append(tail, line)
		if len(tail) > tailN {
			tail = tail[1:]
		}
		for _, p := range errorPatterns {
			if p.Re.MatchString(line) {
				b := buckets[p.Name]
				if b == nil {
					b = &LogError{Pattern: p.Name}
					buckets[p.Name] = b
				}
				b.Count++
				if len(b.Samples) < 3 {
					b.Samples = append(b.Samples, truncate(line, 300))
				}
				totalErr++
				break // 一行只归入首个命中的模式，避免重复计数
			}
		}
	}

	errs := make([]LogError, 0, len(buckets))
	for _, b := range buckets {
		errs = append(errs, *b)
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Count > errs[j].Count })

	src := ""
	logStore.mu.RLock()
	for _, s := range logStore.Sources {
		if s.Path == path {
			src = s.Name
		}
	}
	logStore.mu.RUnlock()

	return &LogAnalysis{
		Source:   src,
		Path:     path,
		Size:     fi.Size(),
		Lines:    totalLines,
		Tail:     tail,
		Errors:   errs,
		TotalErr: totalErr,
	}, nil
}
