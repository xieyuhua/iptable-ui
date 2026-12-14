package sys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"time"
)

// ToolExample 是一个可直接执行的命令示例。
type ToolExample struct {
	Label   string   `json:"label"`   // 展示名
	Args    []string `json:"args"`    // 传给程序的参数（不含程序名）
	Desc    string   `json:"desc"`    // 说明
	Timeout int      `json:"timeout"` // 超时秒数（默认 15）
}

// Tool 描述一个运维工具及其安全可执行示例。
type Tool struct {
	Name        string        `json:"name"`        // 程序名
	Title       string        `json:"title"`       // 中文名
	Category    string        `json:"category"`    // 分类
	Summary     string        `json:"summary"`     // 简介
	Installed   bool          `json:"installed"`   // 是否已安装
	InstallCmd  string        `json:"installCmd"`  // 安装命令（示例）
	DocsURL     string        `json:"docsUrl"`     // 官方文档
	Tips        []string      `json:"tips"`        // 使用要点
	Examples    []ToolExample `json:"examples"`    // 示例
	RequiresTTY bool          `json:"requiresTty"` // 交互式（不提供一键执行）
}

// Categories 是分类展示顺序。
var toolCategories = []string{"网络", "磁盘", "系统信息", "性能分析", "进程与调试"}

// toolCatalog 是内置工具清单（只提供固定的安全示例，不接受任意命令）。
var toolCatalog = []Tool{
	{
		Name: "ss", Title: "Socket 统计", Category: "网络",
		Summary:    "查看监听端口、连接状态，替代 netstat。",
		InstallCmd: "yum install -y iproute   # CentOS\\napt install -y iproute2  # Debian/Ubuntu",
		DocsURL:    "https://man7.org/linux/man-pages/man8/ss.8.html",
		Tips: []string{
			"-t TCP / -u UDP / -l 仅监听 / -n 数字显示 / -p 显示进程",
			"state established 过滤已建立连接",
		},
		Examples: []ToolExample{
			{Label: "所有监听端口", Args: []string{"-tlnp"}, Desc: "TCP 监听端口与进程"},
			{Label: "UDP 监听", Args: []string{"-ulnp"}, Desc: "UDP 监听端口"},
			{Label: "已建立连接", Args: []string{"-tnp", "state", "established"}, Desc: "当前 TCP 已建立连接"},
			{Label: "端口占用统计", Args: []string{"-s"}, Desc: "按协议/状态汇总"},
		},
	},
	{
		Name: "lsof", Title: "打开文件/端口", Category: "网络",
		Summary:    "列出进程打开的文件与网络连接，排查端口占用。",
		InstallCmd: "yum install -y lsof\\napt install -y lsof",
		DocsURL:    "https://man7.org/linux/man-pages/man8/lsof.8.html",
		Tips:       []string{"-i :80 查看占用 80 端口", "-p <pid> 查看进程打开的文件", "需 root 才能看全"},
		Examples: []ToolExample{
			{Label: "TCP 连接", Args: []string{"-nP", "-i", "TCP"}, Desc: "所有 TCP 连接"},
			{Label: "监听端口", Args: []string{"-nP", "-i", "TCP", "-s", "TCP:LISTEN"}, Desc: "TCP 监听"},
			{Label: "占用 80 端口", Args: []string{"-nP", "-i", ":80"}, Desc: "谁在用 80"},
			{Label: "指定进程文件", Args: []string{"-p", "1"}, Desc: "PID 1 打开的文件"},
		},
	},
	{
		Name: "iftop", Title: "实时流量", Category: "网络", RequiresTTY: true,
		Summary:    "按连接实时显示带宽占用（交互式）。",
		InstallCmd: "yum install -y iftop\\napt install -y iftop",
		DocsURL:    "https://manpages.debian.org/iftop",
		Tips:       []string{"需 root；交互式界面，请在 SSH 终端直接运行", "参数 -n 数字 / -P 显示端口 / -i <网卡>"},
		Examples:   []ToolExample{},
	},
	{
		Name: "ping", Title: "连通性", Category: "网络",
		Summary:    "测试目标主机连通性与延迟。",
		InstallCmd: "通常已内置（iputils / iputils-ping）",
		DocsURL:    "https://man7.org/linux/man-pages/man8/ping.8.html",
		Tips:       []string{"-c 次数，避免无限发包", "-i 间隔秒数"},
		Examples: []ToolExample{
			{Label: "ping 网关 4 次", Args: []string{"-c", "4", "114.114.114.114"}, Desc: "测试外网 DNS 连通"},
			{Label: "ping 本机", Args: []string{"-c", "4", "127.0.0.1"}, Desc: "回环测试"},
		},
	},
	{
		Name: "traceroute", Title: "路由追踪", Category: "网络",
		Summary:    "显示到目标经过的路由节点。",
		InstallCmd: "yum install -y traceroute\\napt install -y traceroute",
		DocsURL:    "https://man7.org/linux/man-pages/man8/traceroute.8.html",
		Tips:       []string{"-n 不做反向解析", "-m 最大跳数"},
		Examples: []ToolExample{
			{Label: "追踪到 114.114.114.114", Args: []string{"-n", "-m", "15", "114.114.114.114"}, Desc: "最多 15 跳，不解析域名"},
		},
	},
	{
		Name: "du", Title: "目录占用", Category: "磁盘",
		Summary:    "统计目录/文件占用空间。",
		InstallCmd: "coreutils，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/du.1.html",
		Tips:       []string{"-s 汇总，-h 人类可读，-d 深度，--max-depth", "du 大目录较慢，注意超时"},
		Examples: []ToolExample{
			{Label: "/ 一级目录占用", Args: []string{"-h", "--max-depth=1", "-x", "/"}, Desc: "不跨文件系统", Timeout: 30},
			{Label: "/var 占用", Args: []string{"-sh", "/var"}, Desc: "汇总 /var 大小", Timeout: 30},
			{Label: "/www 一级占用", Args: []string{"-h", "--max-depth=1", "/www"}, Desc: "网站目录", Timeout: 30},
		},
	},
	{
		Name: "df", Title: "磁盘空间", Category: "磁盘",
		Summary:    "查看各挂载点容量与 inode 使用率。",
		InstallCmd: "coreutils，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/df.1.html",
		Tips:       []string{"-h 人类可读，-i 查看 inode，-T 显示文件系统类型"},
		Examples: []ToolExample{
			{Label: "容量使用", Args: []string{"-hT"}, Desc: "含文件系统类型"},
			{Label: "inode 使用", Args: []string{"-i"}, Desc: "inode 耗尽也会写满磁盘"},
		},
	},
	{
		Name: "iotop", Title: "IO 监控", Category: "磁盘", RequiresTTY: true,
		Summary:    "按进程实时显示磁盘 IO（交互式）。",
		InstallCmd: "yum install -y iotop\\napt install -y iotop",
		DocsURL:    "https://manpages.debian.org/iotop",
		Tips:       []string{"需 root；交互式", "-o 只显示有 IO 的进程，-b 批处理模式可非交互"},
		Examples:   []ToolExample{},
	},
	{
		Name: "uname", Title: "内核信息", Category: "系统信息",
		Summary:    "系统与内核版本信息。",
		InstallCmd: "coreutils，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/uname.1.html",
		Tips:       []string{"-a 全部，-r 内核版本，-m 架构"},
		Examples: []ToolExample{
			{Label: "全部信息", Args: []string{"-a"}, Desc: "内核/主机名/架构"},
			{Label: "内核版本", Args: []string{"-r"}, Desc: "uname -r"},
		},
	},
	{
		Name: "lscpu", Title: "CPU 信息", Category: "系统信息",
		Summary:    "CPU 架构、核心、缓存等信息。",
		InstallCmd: "yum install -y util-linux\\napt install -y util-linux",
		DocsURL:    "https://man7.org/linux/man-pages/man1/lscpu.1.html",
		Tips:       []string{"关注 CPU(s)/Thread/Core/Socket 与 Model name"},
		Examples: []ToolExample{
			{Label: "CPU 概要", Args: []string{}, Desc: "lscpu"},
		},
	},
	{
		Name: "free", Title: "内存使用", Category: "系统信息",
		Summary:    "内存与交换分区使用情况。",
		InstallCmd: "procps-ng，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/free.1.html",
		Tips:       []string{"-h 人类可读，-m MB", "available 才是可用内存（buff/cache 可回收）"},
		Examples: []ToolExample{
			{Label: "内存（可读）", Args: []string{"-h"}, Desc: "free -h"},
			{Label: "内存（MB）", Args: []string{"-m"}, Desc: "free -m"},
		},
	},
	{
		Name: "ip", Title: "网络地址", Category: "系统信息",
		Summary:    "查看网卡地址、路由，替代 ifconfig/route。",
		InstallCmd: "yum install -y iproute\\napt install -y iproute2",
		DocsURL:    "https://man7.org/linux/man-pages/man8/ip.8.html",
		Tips:       []string{"ip a 地址，ip r 路由，ip -s link 流量统计"},
		Examples: []ToolExample{
			{Label: "所有地址", Args: []string{"a"}, Desc: "ip a"},
			{Label: "路由表", Args: []string{"r"}, Desc: "ip r"},
			{Label: "网卡统计", Args: []string{"-s", "link"}, Desc: "收发包与错误计数"},
		},
	},
	{
		Name: "uptime", Title: "负载与运行时长", Category: "系统信息",
		Summary:    "系统运行时长与平均负载。",
		InstallCmd: "procps-ng，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/uptime.1.html",
		Tips:       []string{"负载值对比 CPU 核心数判断是否过载"},
		Examples: []ToolExample{
			{Label: "运行时长与负载", Args: []string{}, Desc: "uptime"},
		},
	},
	{
		Name: "top", Title: "进程快照", Category: "性能分析",
		Summary:    "按资源排序查看进程（可批处理输出一次）。",
		InstallCmd: "procps-ng，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/top.1.html",
		Tips:       []string{"-b 批处理（非交互），-n1 只输出一次，-o 指定排序字段"},
		Examples: []ToolExample{
			{Label: "CPU 占用前 (一次)", Args: []string{"-b", "-n", "1", "-o", "%CPU"}, Desc: "批处理模式", Timeout: 10},
			{Label: "内存占用前 (一次)", Args: []string{"-b", "-n", "1", "-o", "%MEM"}, Desc: "按内存排序", Timeout: 10},
		},
	},
	{
		Name: "vmstat", Title: "系统活动", Category: "性能分析",
		Summary:    "CPU/内存/IO/上下文切换综合统计。",
		InstallCmd: "procps-ng，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man8/vmstat.8.html",
		Tips:       []string{"vmstat 1 5 每秒采样共 5 次", "关注 r/b（队列）、si/so（换页）"},
		Examples: []ToolExample{
			{Label: "每秒采样 5 次", Args: []string{"1", "5"}, Desc: "vmstat 1 5", Timeout: 10},
			{Label: "磁盘统计", Args: []string{"-d", "1", "3"}, Desc: "磁盘 IO", Timeout: 10},
		},
	},
	{
		Name: "mpstat", Title: "CPU 分核", Category: "性能分析",
		Summary:    "每个 CPU 核心的使用率。",
		InstallCmd: "yum install -y sysstat\\napt install -y sysstat",
		DocsURL:    "https://man7.org/linux/man-pages/man1/mpstat.1.html",
		Tips:       []string{"-P ALL 所有核心", "1 3 每秒采样共 3 次"},
		Examples: []ToolExample{
			{Label: "所有核心 1 秒 x3", Args: []string{"-P", "ALL", "1", "3"}, Desc: "mpstat -P ALL 1 3", Timeout: 10},
		},
	},
	{
		Name: "iostat", Title: "磁盘吞吐", Category: "性能分析",
		Summary:    "磁盘读写吞吐与利用率。",
		InstallCmd: "yum install -y sysstat\\napt install -y sysstat",
		DocsURL:    "https://man7.org/linux/man-pages/man1/iostat.1.html",
		Tips:       []string{"-x 扩展统计，%util 接近 100% 说明磁盘饱和", "1 3 每秒采样 3 次"},
		Examples: []ToolExample{
			{Label: "扩展统计 1s x3", Args: []string{"-x", "1", "3"}, Desc: "iostat -x 1 3", Timeout: 10},
		},
	},
	{
		Name: "strace", Title: "系统调用跟踪", Category: "进程与调试",
		Summary:    "跟踪进程的系统调用，定位卡顿/权限问题。",
		InstallCmd: "yum install -y strace\\napt install -y strace",
		DocsURL:    "https://man7.org/linux/man-pages/man1/strace.1.html",
		Tips:       []string{"-p <pid> 附加进程；-f 跟踪子进程；-c 统计汇总", "对生产进程有性能影响，谨慎使用"},
		Examples: []ToolExample{
			{Label: "跟踪 PID 1 (3 秒)", Args: []string{"-p", "1", "-f", "-tt", "-T"}, Desc: "需 root，观察时间戳", Timeout: 3},
			{Label: "统计模式 PID 1", Args: []string{"-c", "-p", "1"}, Desc: "调用次数汇总", Timeout: 3},
		},
	},
	{
		Name: "netstat", Title: "网络连接(旧)", Category: "网络",
		Summary:    "旧版网络工具，建议改用 ss。",
		InstallCmd: "yum install -y net-tools\\napt install -y net-tools",
		DocsURL:    "https://man7.org/linux/man-pages/man8/netstat.8.html",
		Tips:       []string{"-tlnp 监听端口；新系统推荐 ss"},
		Examples: []ToolExample{
			{Label: "监听端口", Args: []string{"-tlnp"}, Desc: "netstat -tlnp"},
		},
	},
}

// errToolNotAllowed 表示请求的工具/参数不在白名单。
var errToolNotAllowed = errors.New("不允许的工具或参数")

var toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
var safeArgRe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./\-]{0,128}$`)

// findTool 在内置清单中查找工具。
func findTool(name string) *Tool {
	for i := range toolCatalog {
		if toolCatalog[i].Name == name {
			return &toolCatalog[i]
		}
	}
	return nil
}

// ToolList 返回工具清单（含本机是否安装）。
func ToolList() []Tool {
	out := make([]Tool, len(toolCatalog))
	copy(out, toolCatalog)
	for i := range out {
		_, err := exec.LookPath(out[i].Name)
		out[i].Installed = err == nil
	}
	return out
}

// RunTool 执行某个工具的某个示例。只允许清单里声明过的 args（精确匹配），
// 不通过 shell 执行，参数再做字符白名单校验，避免注入。
func RunTool(name string, args []string) (string, error) {
	t := findTool(name)
	if t == nil || t.RequiresTTY {
		return "", errToolNotAllowed
	}
	if !matchExample(t, args) {
		return "", errToolNotAllowed
	}
	for _, a := range args {
		if !safeArgRe.MatchString(a) {
			return "", fmt.Errorf("参数含非法字符: %q", a)
		}
	}
	if _, err := exec.LookPath(name); err != nil {
		return "", fmt.Errorf("%s 未安装", name)
	}

	timeout := 15
	if ex := findExample(t, args); ex != nil && ex.Timeout > 0 {
		timeout = ex.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()

	out := buf.String()
	// 输出上限，避免大目录把内存/响应撑爆
	const maxLen = 256 * 1024
	if len(out) > maxLen {
		out = out[:maxLen] + "\n…（输出已截断）"
	}
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("执行超时（%d 秒）", timeout)
	}
	if err != nil {
		// 有输出时仍然返回输出，同时带上错误信息
		if out != "" {
			return out, fmt.Errorf("命令退出异常: %v", err)
		}
		return "", fmt.Errorf("命令执行失败: %v", err)
	}
	return out, nil
}

// matchExample 判断 args 是否与清单中某个示例完全一致。
func matchExample(t *Tool, args []string) bool {
	for _, ex := range t.Examples {
		if equalArgs(ex.Args, args) {
			return true
		}
	}
	return false
}

func findExample(t *Tool, args []string) *ToolExample {
	for i := range t.Examples {
		if equalArgs(t.Examples[i].Args, args) {
			return &t.Examples[i]
		}
	}
	return nil
}

func equalArgs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ToolCategories 返回分类列表（按展示顺序）。
func ToolCategories() []string {
	return append([]string{}, toolCategories...)
}
