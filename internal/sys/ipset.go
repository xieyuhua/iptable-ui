package sys

import (
	"bufio"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// IPSet 是 ipset 集合的概要信息。
type IPSet struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Revision string `json:"revision"`
	Header   string `json:"header"`
	Entries  int    `json:"entries"`
	// 本工具管理的集合（脚本创建）
	Managed bool `json:"managed"`
	// 用途说明
	Purpose string `json:"purpose,omitempty"`
}

// IPSetEntry 是集合中的一条记录。
type IPSetEntry struct {
	Value   string `json:"value"`
	Timeout int64  `json:"timeout"` // -1 表示永久
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// managedSets 是本脚本创建的集合及用途。
var managedSets = map[string]string{
	"blockip":       "白名单（不受端口限制）",
	"blacklist":     "高频访问拉黑",
	"pubportset":    "端口扫描-视为开放端口",
	"scanneripset":  "端口扫描-扫描者名单",
	"scanneripset2": "端口扫描-规则2",
	"scanneripset3": "端口扫描-规则3",
	"scanneripset4": "端口扫描-规则4",
	"scanneripset5": "端口扫描-规则5",
}

// managedSetPurpose 返回本工具集合的用途说明；scanneripsetN 等动态命名也识别。
func managedSetPurpose(name string) (string, bool) {
	if p, ok := managedSets[name]; ok {
		return p, true
	}
	if strings.HasPrefix(name, "scanneripset") && len(name) > len("scanneripset") {
		if n := name[len("scanneripset"):]; n != "" && isDigits(n) {
			return "端口扫描-规则" + n, true
		}
	}
	return "", false
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(s) > 0
}

// ListIPSets 列出所有 ipset 集合概要。
func ListIPSets() ([]IPSet, error) {
	// 注意：ipset 的 -n（只列名字）与 -t（输出类型/头信息）互斥，
	// 同时使用时 -n 优先，只得到名字、拿不到 Type。这里只用 -t。
	cmd := exec.Command("ipset", "list", "-t")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var sets []IPSet
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "Name:") {
			continue // ipset -t 每条集合一行，以 "Name:" 开头
		}
		// 格式: "Name: blockip  Type: hash:net  Revision: 7  Header: family inet hashsize 1024 maxelem 65536"
		set := IPSet{}
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "Name:":
				set.Name = fields[i+1]
			case "Type:":
				set.Type = fields[i+1]
			case "Revision:":
				set.Revision = fields[i+1]
			case "Header:":
				set.Header = strings.Join(fields[i+1:], " ")
				i = len(fields)
			}
		}
		if set.Name == "" {
			continue
		}
		if purpose, ok := managedSetPurpose(set.Name); ok {
			set.Managed = true
			set.Purpose = purpose
		}
		// 成员数量
		set.Entries = countEntries(set.Name)
		sets = append(sets, set)
	}
	return sets, nil
}

// ListIPSetMembers 返回指定集合的成员。
func ListIPSetMembers(name string) ([]IPSetEntry, error) {
	// 校验名字，避免参数注入
	if name == "" || strings.ContainsAny(name, " \t\n/;|&$`\\'\"") {
		return nil, nil
	}
	cmd := exec.Command("ipset", "list", name)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var entries []IPSetEntry
	inMembers := false
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Members:") {
			inMembers = true
			// 同一行可能带首个成员
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "Members:"))
			if rest != "" {
				if e, ok := parseMember(rest); ok {
					entries = append(entries, e)
				}
			}
			continue
		}
		if !inMembers {
			continue
		}
		if e, ok := parseMember(trimmed); ok {
			entries = append(entries, e)
		}
	}
	return entries, nil
}

func parseMember(line string) (IPSetEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return IPSetEntry{}, false
	}
	e := IPSetEntry{Value: fields[0], Timeout: -1}
	for i := 1; i+1 < len(fields); i += 2 {
		switch fields[i] {
		case "timeout":
			e.Timeout = atoi64(fields[i+1])
		case "packets":
			e.Packets = atoi64(fields[i+1])
		case "bytes":
			e.Bytes = atoi64(fields[i+1])
		}
	}
	return e, true
}

// countEntries 统计集合成员数量。
// 注意 "Members:" 可能与最后一个包头字段同一行，其后也可能紧跟首个成员。
func countEntries(name string) int {
	out, err := exec.Command("ipset", "list", name).Output()
	if err != nil {
		return 0
	}
	s := string(out)
	idx := strings.Index(s, "Members:")
	if idx < 0 {
		return 0
	}
	body := s[idx+len("Members:"):]
	n := 0
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// IPSetAvailable 判断 ipset 命令是否可用。
func IPSetAvailable() bool {
	_, err := exec.LookPath("ipset")
	return err == nil
}

// ---- 增删改（全部通过参数数组调用，避免 shell 注入；并对名称/值做白名单校验） ----

var setTypeRe = regexp.MustCompile(`^(hash:(ip|net|ip,port|net,port|ip,iface|mac)|bitmap:(ip|port)|list:set)$`)
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,30}$`)        // 首字符不得为 -（防选项注入）
var memberRe = regexp.MustCompile(`^[0-9A-Za-z_.:/][0-9A-Za-z_.:/,-]{0,63}$`) // 首字符不得为 -

// CreateIPSet 创建一个集合。
// ipType: hash:ip / hash:net / bitmap:port / list:set 等；timeout>0 时设置默认超时。
func CreateIPSet(name, ipType string, timeout int) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("非法集合名: %q", name)
	}
	if !setTypeRe.MatchString(ipType) {
		return fmt.Errorf("不支持的集合类型: %q", ipType)
	}
	args := []string{"create", name, ipType}
	switch {
	case ipType == "bitmap:port":
		args = append(args, "range", "0-65535")
	case ipType == "hash:ip" || ipType == "hash:net":
		args = append(args, "hashsize", "1024", "maxelem", "65536")
	}
	if timeout > 0 {
		args = append(args, "timeout", strconv.Itoa(timeout))
	}
	return runIpset(args...)
}

// DestroyIPSet 删除集合。
func DestroyIPSet(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("非法集合名: %q", name)
	}
	return runIpset("destroy", name)
}

// RenameIPSet 重命名集合。
func RenameIPSet(from, to string) error {
	if !nameRe.MatchString(from) || !nameRe.MatchString(to) {
		return fmt.Errorf("非法集合名")
	}
	return runIpset("rename", from, to)
}

// AddIPSetMember 向集合添加成员，timeout>0 时设置该成员超时。
func AddIPSetMember(set, member string, timeout int) error {
	if !nameRe.MatchString(set) {
		return fmt.Errorf("非法集合名: %q", set)
	}
	if !memberRe.MatchString(member) {
		return fmt.Errorf("非法成员值: %q", member)
	}
	args := []string{"add", "-exist", set, member}
	if timeout > 0 {
		args = append(args, "timeout", strconv.Itoa(timeout))
	}
	return runIpset(args...)
}

// DelIPSetMember 删除成员。
func DelIPSetMember(set, member string) error {
	if !nameRe.MatchString(set) {
		return fmt.Errorf("非法集合名: %q", set)
	}
	if !memberRe.MatchString(member) {
		return fmt.Errorf("非法成员值: %q", member)
	}
	return runIpset("del", set, member)
}

// UpdateIPSetMember 修改成员：先删旧值再加新值（值相同则只改超时）。
func UpdateIPSetMember(set, oldMember, newMember string, timeout int) error {
	if oldMember != newMember {
		if err := DelIPSetMember(set, oldMember); err != nil {
			return err
		}
		return AddIPSetMember(set, newMember, timeout)
	}
	// 同值改超时：ipset 不支持原地改，删除后重加
	if err := DelIPSetMember(set, oldMember); err != nil {
		return err
	}
	return AddIPSetMember(set, newMember, timeout)
}

// FlushIPSet 清空集合成员但保留集合。
func FlushIPSet(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("非法集合名: %q", name)
	}
	return runIpset("flush", name)
}

func runIpset(args ...string) error {
	cmd := exec.Command("ipset", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("ipset %s 失败: %w", args[0], err)
		}
		return fmt.Errorf("ipset %s 失败: %s", args[0], msg)
	}
	return nil
}
