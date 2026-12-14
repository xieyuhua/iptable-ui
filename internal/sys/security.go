package sys

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// SecFinding 是一条安全检查结果。
type SecFinding struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"` // ok | info | warn | danger
	Detail   string   `json:"detail"`
	Advice   []string `json:"advice,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// SecReport 是整体安全报告。
type SecReport struct {
	Findings    []SecFinding `json:"findings"`
	DangerCount int          `json:"dangerCount"`
	WarnCount   int          `json:"warnCount"`
	OkCount     int          `json:"okCount"`
}

// ScanSecurity 执行一组只读安全检查，不修改任何系统状态。
func ScanSecurity() SecReport {
	var fs []SecFinding

	fs = append(fs, checkSSHRoot())
	fs = append(fs, checkSSHPasswordAuth())
	fs = append(fs, checkFirewall())
	fs = append(fs, checkEmptyPassword())
	fs = append(fs, checkListeningPorts())
	fs = append(fs, checkSuid())
	fs = append(fs, checkWorldWritable())
	fs = append(fs, checkFailedLogins())
	fs = append(fs, checkKernel())

	r := SecReport{Findings: fs}
	for _, f := range fs {
		switch f.Severity {
		case "danger":
			r.DangerCount++
		case "warn":
			r.WarnCount++
		case "ok":
			r.OkCount++
		}
	}
	return r
}

func checkSSHRoot() SecFinding {
	f := SecFinding{ID: "ssh-root", Title: "SSH 允许 root 登录"}
	content, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		f.Severity = "info"
		f.Detail = "无法读取 /etc/ssh/sshd_config（可能无权限或未安装 SSH）"
		return f
	}
	lines := strings.Split(string(content), "\n")
	permit := ""
	for _, l := range lines {
		s := strings.TrimSpace(l)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "PermitRootLogin") {
			permit = strings.ToLower(fields[1])
			f.Evidence = []string{s}
		}
	}
	if permit == "" {
		permit = "yes" // 默认允许
	}
	if permit == "yes" {
		f.Severity = "warn"
		f.Detail = "PermitRootLogin=yes，允许 root 直接 SSH 登录"
		f.Advice = []string{
			"建议设置为 prohibit-password（仅允许密钥）或 no",
			"改用普通用户 + sudo",
		}
	} else {
		f.Severity = "ok"
		f.Detail = "PermitRootLogin=" + permit
	}
	return f
}

func checkSSHPasswordAuth() SecFinding {
	f := SecFinding{ID: "ssh-passwd-auth", Title: "SSH 密码认证"}
	content, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		f.Severity = "info"
		f.Detail = "无法读取 sshd_config"
		return f
	}
	val := ""
	for _, l := range strings.Split(string(content), "\n") {
		s := strings.TrimSpace(l)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "PasswordAuthentication") {
			val = strings.ToLower(fields[1])
			f.Evidence = []string{s}
		}
	}
	if val == "" || val == "yes" {
		f.Severity = "warn"
		f.Detail = "PasswordAuthentication=yes（或默认），允许密码登录，易受暴力破解"
		f.Advice = []string{"建议改为密钥登录并设置 PasswordAuthentication no", "配合 fail2ban 限制尝试次数"}
	} else {
		f.Severity = "ok"
		f.Detail = "PasswordAuthentication=" + val
	}
	return f
}

func checkFirewall() SecFinding {
	f := SecFinding{ID: "firewall", Title: "防火墙状态"}
	// 只看内核里是否有已启用的过滤规则（iptables-save 有条件）
	if out, err := exec.Command("iptables", "-S").Output(); err == nil {
		s := string(out)
		// 未添加任何规则时通常只有链策略行
		rules := 0
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "-A ") {
				rules++
			}
		}
		if rules == 0 {
			f.Severity = "warn"
			f.Detail = "iptables 未配置任何规则，入站流量可能不受限制"
			f.Advice = []string{"配置防火墙策略（本工具可一键应用 new.sh）"}
		} else {
			f.Severity = "ok"
			f.Detail = fmt.Sprintf("iptables 已有 %d 条规则", rules)
		}
		return f
	}
	f.Severity = "info"
	f.Detail = "无法读取 iptables 规则（可能无权限或未安装）"
	return f
}

func checkEmptyPassword() SecFinding {
	f := SecFinding{ID: "empty-password", Title: "空密码账号"}
	out, err := exec.Command("awk", "-F:", "$2==\"\"{print $1}", "/etc/shadow").Output()
	if err != nil {
		f.Severity = "info"
		f.Detail = "无法读取 /etc/shadow（需要 root）"
		return f
	}
	accs := strings.Fields(string(out))
	if len(accs) > 0 {
		f.Severity = "danger"
		f.Detail = fmt.Sprintf("发现 %d 个空密码账号: %s", len(accs), strings.Join(accs, ", "))
		f.Advice = []string{"为这些账号设置密码或锁定：passwd -l <user>"}
		f.Evidence = accs
	} else {
		f.Severity = "ok"
		f.Detail = "未发现空密码账号"
	}
	return f
}

func checkListeningPorts() SecFinding {
	f := SecFinding{ID: "listen-ports", Title: "监听端口"}
	// ss 优先生成；无则跳过
	out, err := exec.Command("ss", "-tlnH").Output()
	if err != nil {
		f.Severity = "info"
		f.Detail = "无法获取监听端口（ss 不可用）"
		return f
	}
	var ports []string
	risky := map[string]string{"3306": "MySQL", "6379": "Redis", "27017": "MongoDB", "11211": "Memcached", "9200": "Elasticsearch"}
	var exposed []string
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// State Recv-Q Send-Q Local Peer
		if len(fields) < 4 {
			continue
		}
		local := fields[3]
		idx := strings.LastIndex(local, ":")
		if idx < 0 {
			continue
		}
		addr, port := local[:idx], local[idx+1:]
		ports = append(ports, port)
		if name, ok := risky[port]; ok {
			if addr == "0.0.0.0" || addr == "*" || addr == "[::]" || addr == "::" {
				exposed = append(exposed, fmt.Sprintf("%s(%s) 监听 %s", port, name, addr))
			}
		}
	}
	if len(exposed) > 0 {
		f.Severity = "warn"
		f.Detail = "数据库/缓存类服务对外监听: " + strings.Join(exposed, "; ")
		f.Advice = []string{"这些服务建议只监听 127.0.0.1 或在内网，并用防火墙限制来源"}
		f.Evidence = exposed
	} else {
		f.Severity = "ok"
		f.Detail = fmt.Sprintf("监听端口 %d 个，未发现对外暴露的数据库/缓存默认端口", len(ports))
	}
	return f
}

func checkSuid() SecFinding {
	f := SecFinding{ID: "suid", Title: "SUID 可执行文件"}
	out, err := exec.Command("sh", "-c",
		"find /usr/bin /usr/sbin /bin /sbin -xdev -perm -4000 -type f 2>/dev/null | head -50").Output()
	if err != nil {
		f.Severity = "info"
		f.Detail = "SUID 检查失败"
		return f
	}
	var files []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" {
			files = append(files, l)
		}
	}
	if len(files) == 0 {
		f.Severity = "ok"
		f.Detail = "未发现常见目录下的 SUID 文件"
	} else {
		f.Severity = "info"
		f.Detail = fmt.Sprintf("发现 %d 个 SUID 文件（多数为系统正常），请关注陌生文件", len(files))
		f.Evidence = files
	}
	return f
}

var ignoredWW = []string{"/proc", "/sys", "/dev", "/run"}

func checkWorldWritable() SecFinding {
	f := SecFinding{ID: "world-writable", Title: "全局可写文件（敏感目录）"}
	out, err := exec.Command("sh", "-c",
		"find /etc /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -0002 2>/dev/null | head -30").Output()
	if err != nil {
		f.Severity = "info"
		f.Detail = "全局可写检查失败"
		return f
	}
	var files []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l == "" {
			continue
		}
		skip := false
		for _, p := range ignoredWW {
			if strings.HasPrefix(l, p) {
				skip = true
				break
			}
		}
		if !skip {
			files = append(files, l)
		}
	}
	if len(files) > 0 {
		f.Severity = "warn"
		f.Detail = fmt.Sprintf("发现 %d 个敏感目录下的全局可写文件", len(files))
		f.Advice = []string{"去掉不必要 o+w：chmod o-w <file>"}
		f.Evidence = files
	} else {
		f.Severity = "ok"
		f.Detail = "敏感目录未发现全局可写文件"
	}
	return f
}

func checkFailedLogins() SecFinding {
	f := SecFinding{ID: "failed-login", Title: "失败登录"}
	paths := []string{"/var/log/secure", "/var/log/auth.log"}
	var latest []string
	count := 0
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		ring := make([]string, 0, 10)
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			l := sc.Text()
			if strings.Contains(l, "Failed password") || strings.Contains(l, "authentication failure") {
				count++
				ring = append(ring, truncate(l, 160))
				if len(ring) > 10 {
					ring = ring[1:]
				}
			}
		}
		if ring != nil {
			latest = ring
		}
	}
	if count == 0 {
		f.Severity = "ok"
		f.Detail = "未发现失败登录记录（或无日志）"
		return f
	}
	f.Severity = "info"
	f.Detail = fmt.Sprintf("发现约 %d 次失败登录（统计截至日志末尾）", count)
	f.Advice = []string{"大量失败登录说明可能被爆破，建议 fail2ban + 密钥登录"}
	f.Evidence = latest
	return f
}

var kernelRel = regexp.MustCompile(`^(\d+)\.(\d+)\.`)

func checkKernel() SecFinding {
	f := SecFinding{ID: "kernel", Title: "内核版本"}
	out, err := exec.Command("uname", "-r").Output()
	if err != nil {
		f.Severity = "info"
		f.Detail = "无法获取内核版本"
		return f
	}
	ver := strings.TrimSpace(string(out))
	f.Detail = "当前内核 " + ver
	m := kernelRel.FindStringSubmatch(ver)
	if len(m) >= 3 {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		if major < 3 || (major == 3 && minor < 10) {
			f.Severity = "warn"
			f.Detail += "（较旧内核，建议评估 CVE 与升级）"
			f.Advice = []string{"关注内核安全公告，评估升级到发行版最新稳定内核"}
		} else {
			f.Severity = "ok"
		}
	} else {
		f.Severity = "info"
	}
	return f
}
