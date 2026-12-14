package sys

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ConflictCheck 描述一项与其他防火墙/管理系统共存性的检查。
type ConflictCheck struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Detected bool     `json:"detected"`
	Severity string   `json:"severity"` // ok | info | warn | danger
	Detail   string   `json:"detail"`
	Hints    []string `json:"hints,omitempty"`
}

// ConflictReport 是整体检测结果。
type ConflictReport struct {
	Checks []ConflictCheck `json:"checks"`
	// Score: danger 数量，便于前端展示总体风险
	DangerCount int `json:"dangerCount"`
	WarnCount   int `json:"warnCount"`
}

// DetectConflicts 检测可能与本脚本冲突的防火墙/网络管理系统。
// 全部为只读探测，不修改任何系统状态。
func DetectConflicts() ConflictReport {
	var checks []ConflictCheck

	// 1. firewalld
	if active := serviceActive("firewalld"); active {
		checks = append(checks, ConflictCheck{
			ID: "firewalld", Name: "firewalld", Detected: true, Severity: "danger",
			Detail: "firewalld 正在运行。它会在自身 reload/service 重启时清空并重写 INPUT 链，覆盖本脚本规则。",
			Hints:  []string{"停用并屏蔽：systemctl disable --now firewalld", "或改用 firewall-cmd 管理规则"},
		})
	} else {
		checks = append(checks, ConflictCheck{ID: "firewalld", Name: "firewalld", Severity: "ok", Detail: "未运行"})
	}

	// 2. ufw
	if active := serviceActive("ufw"); active || ufwEnabled() {
		checks = append(checks, ConflictCheck{
			ID: "ufw", Name: "ufw", Detected: true, Severity: "danger",
			Detail: "ufw 启用中。ufw 基于 iptables 并维护自己的链，会与本脚本互相覆盖。",
			Hints:  []string{"停用：ufw disable", "若必须用 ufw，请勿再用本脚本应用规则"},
		})
	} else {
		checks = append(checks, ConflictCheck{ID: "ufw", Name: "ufw", Severity: "ok", Detail: "未启用"})
	}

	// 3. nftables 独立规则集
	if nftHasRules() {
		checks = append(checks, ConflictCheck{
			ID: "nftables", Name: "nftables", Detected: true, Severity: "warn",
			Detail: "检测到 nft 规则集非空。若 iptables 使用 nf_tables 后端，两套规则会叠加；若为 legacy 后端则并行生效。",
			Hints:  []string{"查看：nft list ruleset", "确认是否有其他项目在用 nft 直接管理规则"},
		})
	} else {
		checks = append(checks, ConflictCheck{ID: "nftables", Name: "nftables", Severity: "ok", Detail: "无独立 nft 规则集"})
	}

	// 4. iptables 后端类型
	backend := iptablesBackend()
	sev := "info"
	detail := "未检测到 iptables"
	if backend != "" {
		detail = "当前 iptables 后端: " + backend
		if backend == "legacy" {
			detail += "。nft 规则与本脚本规则互不影响，但请确认没有重复的 legacy 规则。"
		} else if backend == "nf_tables" {
			detail += "。新版 iptables 与 nft 共用规则集，nft 规则会叠加生效。"
		}
	}
	checks = append(checks, ConflictCheck{ID: "iptables-backend", Name: "iptables 后端", Severity: sev, Detail: detail})

	// 5. fail2ban
	if active := serviceActive("fail2ban"); active {
		checks = append(checks, ConflictCheck{
			ID: "fail2ban", Name: "fail2ban", Detected: true, Severity: "warn",
			Detail: "fail2ban 正在运行，它会插入自己的链（f2b-*），可能与黑名单逻辑重复或冲突。",
			Hints:  []string{"确认 fail2ban 的 jail 与本脚本限流不重复", "可考虑只保留其中一套封禁机制"},
		})
	} else {
		checks = append(checks, ConflictCheck{ID: "fail2ban", Name: "fail2ban", Severity: "ok", Detail: "未运行"})
	}

	// 6. Docker
	if dockerPresent() {
		dockerRules, _ := capture("iptables-save")
		hasDockerChain := strings.Contains(dockerRules, ":DOCKER ")
		sev := "info"
		detail := "检测到 Docker。Docker 会自行管理 DOCKER/DOCKER-USER 链。"
		var hints []string
		if hasDockerChain {
			detail += " 当前已存在 DOCKER 链。"
			hints = append(hints, "本脚本会执行 iptables -F/-X，可能清掉 Docker 动态链，重启 Docker 可恢复：systemctl restart docker")
			sev = "warn"
		} else {
			hints = append(hints, "若启用 Docker，注意它会绕过部分 INPUT 规则（走 FORWARD/DNAT）")
		}
		checks = append(checks, ConflictCheck{ID: "docker", Name: "Docker", Detected: true, Severity: sev, Detail: detail, Hints: hints})
	} else {
		checks = append(checks, ConflictCheck{ID: "docker", Name: "Docker", Severity: "ok", Detail: "未检测到"})
	}

	// 7. 其他云厂商/宿主机防火墙工具
	for _, tool := range []struct{ id, name, path string }{
		{"csf", "CSF (ConfigServer)", "/usr/sbin/csf"},
		{"shorewall", "Shorewall", "/usr/sbin/shorewall"},
		{"ferm", "ferm", "/usr/sbin/ferm"},
		{"iptables-persistent", "iptables-persistent", "/etc/iptables/rules.v4"},
	} {
		if _, err := os.Stat(tool.path); err == nil {
			checks = append(checks, ConflictCheck{
				ID: tool.id, Name: tool.name, Detected: true, Severity: "warn",
				Detail: "检测到 " + tool.path + "，可能在开机或定时恢复自己的规则。",
				Hints:  []string{"检查其配置是否与本脚本重复，避免开机后规则被覆盖"},
			})
		}
	}

	// 8. 非本脚本的既有 INPUT 规则（可能来自其他管理系统）
	report := ConflictReport{}
	if save, err := capture("iptables-save"); err == nil {
		other := countForeignInputRules(save)
		sev := "ok"
		detail := "未发现额外的 INPUT 规则"
		var hints []string
		if other > 0 {
			sev = "info"
			detail = "检测到 " + itoa(other) + " 条非本脚本的 INPUT 规则（应用后会被清空）。"
			hints = append(hints, "应用前请确认这些规则不是其他系统必需项；可先创建备份")
		}
		checks = append(checks, ConflictCheck{ID: "foreign-rules", Name: "其他既有规则", Severity: sev, Detail: detail, Hints: hints})
	}

	for _, c := range checks {
		switch c.Severity {
		case "danger":
			report.DangerCount++
		case "warn":
			report.WarnCount++
		}
	}
	report.Checks = checks
	return report
}

func serviceActive(name string) bool {
	cmd := exec.Command("systemctl", "is-active", "--quiet", name)
	return cmd.Run() == nil
}

func ufwEnabled() bool {
	if _, err := os.Stat("/usr/sbin/ufw"); err != nil {
		if _, err := os.Stat("/sbin/ufw"); err != nil {
			return false
		}
	}
	cmd := exec.Command("ufw", "status")
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "Status: active")
}

func nftHasRules() bool {
	if _, err := exec.LookPath("nft"); err != nil {
		return false
	}
	out, err := exec.Command("nft", "list", "ruleset").Output()
	if err != nil {
		return false
	}
	s := strings.TrimSpace(string(out))
	// 只有表/链定义也算存在规则集
	return s != "" && !strings.HasPrefix(s, "Error")
}

func iptablesBackend() string {
	out, err := exec.Command("iptables", "--version").Output()
	if err != nil {
		return ""
	}
	s := string(out)
	if strings.Contains(s, "nf_tables") {
		return "nf_tables"
	}
	if strings.Contains(s, "legacy") {
		return "legacy"
	}
	return "unknown"
}

func dockerPresent() bool {
	if _, err := exec.LookPath("docker"); err == nil {
		return true
	}
	if _, err := os.Stat("/var/run/docker.sock"); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", "docker0")); err == nil {
		return true
	}
	return false
}

// countForeignInputRules 统计 iptables-save 中 INPUT 链上不属于本脚本的规则。
// 注意 iptables-save 先声明所有链（:INPUT/:FORWARD/:OUTPUT），随后才是 -A 规则，
// 因此不能靠链声明行切换状态，直接按 "-A INPUT " 前缀判断即可。
func countForeignInputRules(save string) int {
	count := 0
	for _, line := range strings.Split(save, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A INPUT ") {
			continue
		}
		if isManagedRule(line) {
			continue
		}
		count++
	}
	return count
}

// isManagedRule 判断一条 INPUT 规则是否来自 new.sh。
//
// new.sh 自身的 INPUT 规则集合是确定的：
//
//	-i lo
//	-m state --state ESTABLISHED,RELATED
//	-p icmp -j ACCEPT
//	-m set --match-set blockip/blacklist/pubportset/scanneripset
//	-j RATE_LIMIT / trap-scan / RATE_LIMITn / trap-scann
//	-p tcp --multiport --dports ... (本脚本只对开放端口用 multiport)
//	-p tcp --syn -m connlimit
//	-p tcp --syn -m state NEW -j RATE_LIMIT 系列
//	--icmp-type echo-request -m limit
//	-j DROP / -j ACCEPT（兜底）
//
// 只要命中上述特征之一即视为本脚本规则；其余视为外来规则，用于提示用户。
func isManagedRule(line string) bool {
	managed := []string{
		"blockip", "blacklist", "pubportset", "scanneripset",
		"RATE_LIMIT", "trap-scan",
		"--match-set",
		"-m state --state ESTABLISHED,RELATED",
		"-m conntrack --ctstate",
		"-m multiport --dports",
		"-m connlimit",
		"-m recent",
		"--icmp-type",
		"-m limit",
		"-i lo",
	}
	for _, kw := range managed {
		if strings.Contains(line, kw) {
			return true
		}
	}
	// 兜底 DROP/ACCEPT 与纯 ICMP 允许
	if line == "-A INPUT -j DROP" || line == "-A INPUT -p icmp -j ACCEPT" {
		return true
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
