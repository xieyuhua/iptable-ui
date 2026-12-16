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
	// ExplainOnly 仅作说明、不提供一键执行（如 awk 需任意脚本，不安全白名单化）
	ExplainOnly bool `json:"explainOnly,omitempty"`
}

// Categories 是分类展示顺序。
var toolCategories = []string{"网络", "网络诊断", "磁盘", "系统信息", "性能分析", "进程与调试", "容器/K8s", "可观测性", "测试与排查"}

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
	// ============ 大厂常用：网络诊断 ============
	{
		Name: "curl", Title: "HTTP 探测", Category: "网络诊断",
		Summary:    "HTTP 请求/连通性/耗时探测，运维最常用的排障工具。",
		InstallCmd: "通常已内置；yum install -y curl / apt install -y curl",
		DocsURL:    "https://curl.se/docs/manpage.html",
		Tips:       []string{"-I 只看响应头，-s 静默，-o /dev/null 丢弃正文", "-w 自定义输出耗时/状态码", "-m 超时秒数，避免卡死"},
		Examples: []ToolExample{
			{Label: "本机 8004 响应头", Args: []string{"-sS", "-I", "-m", "5", "http://127.0.0.1:8004/"}, Desc: "查看服务是否响应", Timeout: 8},
			{Label: "本机 8004 状态码", Args: []string{"-sS", "-o", "/dev/null", "-m", "5", "-w", "code:%{http_code}", "http://127.0.0.1:8004/"}, Desc: "只输出状态码", Timeout: 8},
		},
	},
	{
		Name: "dig", Title: "DNS 查询", Category: "网络诊断",
		Summary:    "DNS 解析排障，替代 nslookup。",
		InstallCmd: "yum install -y bind-utils\\napt install -y dnsutils",
		DocsURL:    "https://bind9.readthedocs.io/en/latest/manpages.html",
		Tips:       []string{"+short 精简输出，@8.8.8.8 指定 DNS", "检查解析是否正确、TTL 是否合理"},
		Examples: []ToolExample{
			{Label: "解析 www.baidu.com", Args: []string{"+short", "www.baidu.com"}, Desc: "看 A 记录", Timeout: 8},
			{Label: "指定 114 DNS", Args: []string{"@114.114.114.114", "+short", "www.qq.com"}, Desc: "换 DNS 对比", Timeout: 8},
		},
	},
	{
		Name: "nc", Title: "端口连通", Category: "网络诊断",
		Summary:    "netcat：探测 TCP/UDP 端口是否可达。",
		InstallCmd: "yum install -y nmap-ncat\\napt install -y netcat-openbsd",
		DocsURL:    "https://man7.org/linux/man-pages/man1/nc.1.html",
		Tips:       []string{"-z 仅扫描不发送数据，-v 详细，-w 超时", "注意部分发行版参数差异"},
		Examples: []ToolExample{
			{Label: "探测本机 22", Args: []string{"-zv", "-w", "3", "127.0.0.1", "22"}, Desc: "SSH 是否可达", Timeout: 8},
			{Label: "探测本机 8004", Args: []string{"-zv", "-w", "3", "127.0.0.1", "8004"}, Desc: "本服务是否监听", Timeout: 8},
		},
	},
	{
		Name: "nslookup", Title: "DNS(旧)", Category: "网络诊断",
		Summary:    "传统 DNS 查询工具，可用 dig 替代。",
		InstallCmd: "yum install -y bind-utils\\napt install -y dnsutils",
		DocsURL:    "https://man7.org/linux/man-pages/man1/nslookup.1.html",
		Tips:       []string{"新环境建议用 dig +short"},
		Examples: []ToolExample{
			{Label: "解析 www.baidu.com", Args: []string{"www.baidu.com"}, Desc: "nslookup", Timeout: 8},
		},
	},

	// ============ 大厂常用：进程与调试 ============
	{
		Name: "pstree", Title: "进程树", Category: "进程与调试",
		Summary:    "以树状展示进程父子关系，排查进程来源。",
		InstallCmd: "yum install -y psmisc\\napt install -y psmisc",
		DocsURL:    "https://man7.org/linux/man-pages/man1/pstree.1.html",
		Tips:       []string{"-p 显示 PID，-a 显示完整命令行"},
		Examples: []ToolExample{
			{Label: "进程树 + PID", Args: []string{"-p"}, Desc: "pstree -p"},
			{Label: "含命令行", Args: []string{"-ap"}, Desc: "排查异常子进程来源"},
		},
	},
	{
		Name: "lsof", Title: "文件/端口占用", Category: "进程与调试",
		Summary:    "查看进程打开的端口/文件，定位占用与泄露。",
		InstallCmd: "yum install -y lsof\\napt install -y lsof",
		DocsURL:    "https://man7.org/linux/man-pages/man8/lsof.8.html",
		Tips:       []string{"-i :PORT 查端口占用，-p PID 查进程文件", "文件句柄泄露可用 lsof | wc -l 观察"},
		Examples: []ToolExample{
			{Label: "监听中的 TCP", Args: []string{"-nP", "-i", "TCP", "-s", "TCP:LISTEN"}, Desc: "谁在监听", Timeout: 15},
			{Label: "占用 22 端口", Args: []string{"-nP", "-i", ":22"}, Desc: "端口占用", Timeout: 15},
		},
	},
	{
		Name: "pmap", Title: "进程内存映射", Category: "进程与调试",
		Summary:    "查看进程内存段分布，排查内存增长来源。",
		InstallCmd: "yum install -y procps-ng\\napt install -y procps",
		DocsURL:    "https://man7.org/linux/man-pages/man1/pmap.1.html",
		Tips:       []string{"-x 显示详细 RSS，-d 设备映射", "配合 pidstat 观察增长"},
		Examples: []ToolExample{
			{Label: "PID 1 内存映射", Args: []string{"-x", "1"}, Desc: "pmap -x 1", Timeout: 10},
		},
	},
	{
		Name: "pidstat", Title: "进程资源", Category: "性能分析",
		Summary:    "按进程统计 CPU/内存/IO，sysstat 套件（大厂常用）。",
		InstallCmd: "yum install -y sysstat\\napt install -y sysstat",
		DocsURL:    "https://man7.org/linux/man-pages/man1/pidstat.1.html",
		Tips:       []string{"-u CPU，-r 内存，-d 磁盘 IO", "1 3 每秒采样 3 次"},
		Examples: []ToolExample{
			{Label: "CPU 前 3 次采样", Args: []string{"-u", "1", "3"}, Desc: "pidstat -u 1 3", Timeout: 10},
			{Label: "内存每次采样", Args: []string{"-r", "1", "3"}, Desc: "pidstat -r 1 3", Timeout: 10},
			{Label: "磁盘 IO", Args: []string{"-d", "1", "3"}, Desc: "pidstat -d 1 3", Timeout: 10},
		},
	},
	{
		Name: "sar", Title: "历史性能", Category: "性能分析",
		Summary:    "sysstat 历史性能数据，排查「昨天为什么慢」。",
		InstallCmd: "yum install -y sysstat\\napt install -y sysstat",
		DocsURL:    "https://man7.org/linux/man-pages/man1/sar.1.html",
		Tips:       []string{"-u CPU，-r 内存，-n DEV 网卡，-q 队列", "需开启 sysstat 采集服务(sadc)"},
		Examples: []ToolExample{
			{Label: "今日 CPU", Args: []string{"-u"}, Desc: "sar -u", Timeout: 10},
			{Label: "今日内存", Args: []string{"-r"}, Desc: "sar -r", Timeout: 10},
			{Label: "网卡流量", Args: []string{"-n", "DEV"}, Desc: "sar -n DEV", Timeout: 10},
		},
	},

	// ============ 大厂常用：容器 / K8s ============
	{
		Name: "docker", Title: "容器", Category: "容器/K8s",
		Summary:    "Docker 容器状态/资源/日志排查（云原生标配）。",
		InstallCmd: "yum install -y docker-ce\\napt install -y docker.io",
		DocsURL:    "https://docs.docker.com/reference/cli/docker/",
		Tips:       []string{"ps 容器列表，stats 实时资源，logs 看日志", "inspect 看配置，需加入 docker 组或 root"},
		Examples: []ToolExample{
			{Label: "运行中容器", Args: []string{"ps"}, Desc: "docker ps", Timeout: 10},
			{Label: "全部容器", Args: []string{"ps", "-a"}, Desc: "含已退出", Timeout: 10},
			{Label: "磁盘占用", Args: []string{"system", "df"}, Desc: "镜像/容器/卷占用", Timeout: 20},
		},
	},
	{
		Name: "crictl", Title: "容器运行时", Category: "容器/K8s",
		Summary:    "K8s 节点上直接操作容器运行时（containerd/CRI-O）。",
		InstallCmd: "随 kubelet 提供，或下载 cri-tools",
		DocsURL:    "https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/",
		Tips:       []string{"ps 容器，logs 日志，pods 查看 Pod 级", "节点排障比 kubectl 更快"},
		Examples: []ToolExample{
			{Label: "容器列表", Args: []string{"ps"}, Desc: "crictl ps", Timeout: 10},
			{Label: "Pod 列表", Args: []string{"pods"}, Desc: "crictl pods", Timeout: 10},
		},
	},
	// ============ 大厂常用：可观测性 ============
	{
		Name: "journalctl", Title: "systemd 日志", Category: "可观测性",
		Summary:    "systemd 服务日志查询，排查服务启停/崩溃。",
		InstallCmd: "systemd，通常已内置",
		DocsURL:    "https://www.freedesktop.org/software/systemd/man/journalctl.html",
		Tips:       []string{"-u 服务名，-n 行数，--since 时间，-p 级别", "-f 跟踪（交互式），--no-pager 便于脚本"},
		Examples: []ToolExample{
			{Label: "本服务最近 50 行", Args: []string{"-u", "firewall-ui", "-n", "50", "--no-pager"}, Desc: "看服务日志", Timeout: 10},
			{Label: "本次启动错误", Args: []string{"-b", "-p", "err", "-n", "50", "--no-pager"}, Desc: "本次开机 err 级别", Timeout: 10},
		},
	},
	{
		Name: "dmesg", Title: "内核日志", Category: "可观测性",
		Summary:    "内核环形缓冲，排查 OOM/硬件/驱动/网络丢包。",
		InstallCmd: "util-linux，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/dmesg.1.html",
		Tips:       []string{"-T 人类可读时间，-l err 只看错误", "-H 分页（交互式）"},
		Examples: []ToolExample{
			{Label: "错误级内核日志", Args: []string{"-T", "-l", "err"}, Desc: "dmesg -T -l err", Timeout: 10},
			{Label: "最近 30 行", Args: []string{"-T", "-l", "err,warn", "-n", "30"}, Desc: "err+warn 尾部", Timeout: 10},
		},
	},
	{
		Name: "awk", Title: "日志统计", Category: "可观测性", ExplainOnly: true,
		Summary:    "文本/日志字段统计，快速做 top 聚合。",
		InstallCmd: "gawk/mawk，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/awk.1.html",
		Tips:       []string{"配合 sort|uniq -c 做频次统计", "本工具仅执行内置示例，不接受任意脚本"},
		Examples:   []ToolExample{},
	},
	{
		Name: "grep", Title: "日志检索", Category: "可观测性",
		Summary:    "日志关键字检索与计数。",
		InstallCmd: "grep，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/grep.1.html",
		Tips:       []string{"-i 忽略大小写，-c 计数，-n 行号，-r 递归", "日志分析页已内置关键词过滤，优先用界面"},
		Examples: []ToolExample{
			{Label: "统计内核 err 行", Args: []string{"-c", "error", "/var/log/messages"}, Desc: "grep -c 计数", Timeout: 8},
		},
	},

	// ============ 测试与排查 ============
	{
		Name: "tcpdump", Title: "抓包分析", Category: "测试与排查",
		Summary:    "网络抓包，排查丢包/重传/协议异常（大厂根因定位利器）。",
		InstallCmd: "yum install -y tcpdump\napt install -y tcpdump",
		DocsURL:    "https://www.tcpdump.org/manpages/tcpdump.1.html",
		Tips:       []string{"-i 网卡，-nn 不解析，-c 抓包数，-w 写文件", "生产环境务必限 -c/-w，避免刷屏与磁盘写满"},
		Examples: []ToolExample{
			{Label: "eth0 前 20 个包", Args: []string{"-i", "eth0", "-nn", "-c", "20"}, Desc: "限 20 包，不解析", Timeout: 15},
			{Label: "仅 TCP 流量", Args: []string{"-i", "eth0", "-nn", "-c", "20", "tcp"}, Desc: "仅抓 TCP", Timeout: 15},
		},
	},
	{
		Name: "nmap", Title: "端口/服务扫描", Category: "测试与排查",
		Summary:    "本机/内网端口与服务探测（用于资产核查与连通性验证）。",
		InstallCmd: "yum install -y nmap\napt install -y nmap",
		DocsURL:    "https://nmap.org/book/man.html",
		Tips:       []string{"-p 指定端口，-sT 仅 TCP connect（无需 root）", "只扫描自有资产，扫描他方可能违法"},
		Examples: []ToolExample{
			{Label: "本机 8004 探测", Args: []string{"-p", "8004", "127.0.0.1"}, Desc: "服务是否开放", Timeout: 20},
		},
	},
	{
		Name: "openssl", Title: "TLS 证书检测", Category: "测试与排查",
		Summary:    "检查 HTTPS 证书有效期/链/协议，排查证书过期与 TLS 握手失败。",
		InstallCmd: "yum install -y openssl\napt install -y openssl",
		DocsURL:    "https://docs.openssl.org/master/man1/openssl/",
		Tips:       []string{"s_client 检查远程证书，x509 解析本地证书", "用 -servername 指定 SNI"},
		Examples: []ToolExample{
			{Label: "本机 8004 证书", Args: []string{"s_client", "-connect", "127.0.0.1:8004", "-servername", "127.0.0.1"}, Desc: "查看 TLS 握手与证书", Timeout: 12},
		},
	},
	{
		Name: "ab", Title: "HTTP 压测", Category: "测试与排查",
		Summary:    "ApacheBench：简单 HTTP 压测，评估 QPS/延迟（小流量自测）。",
		InstallCmd: "yum install -y httpd-tools\napt install -y apache2-utils",
		DocsURL:    "https://httpd.apache.org/docs/2.4/programs/ab.html",
		Tips:       []string{"-n 总请求，-c 并发，-k 长连接", "仅对自有测试环境压测；生产压测需评估影响"},
		Examples: []ToolExample{
			{Label: "本机 8004 100 请求/10 并发", Args: []string{"-n", "100", "-c", "10", "-k", "http://127.0.0.1:8004/"}, Desc: "小流量压测", Timeout: 30},
		},
	},
	{
		Name: "sysbench", Title: "综合基准测试", Category: "测试与排查",
		Summary:    "CPU/内存/IO/线程基准测试，评估机器性能与容量。",
		InstallCmd: "yum install -y sysbench\napt install -y sysbench",
		DocsURL:    "https://github.com/akopytov/sysbench",
		Tips:       []string{"cpu/memory/fileio 子命令 + run", "--cpu-max-prime 控制强度，--time 限制时长"},
		Examples: []ToolExample{
			{Label: "CPU 基准(10s)", Args: []string{"cpu", "--cpu-max-prime=10000", "--time=10", "run"}, Desc: "sysbench CPU", Timeout: 25},
		},
	},
	{
		Name: "fio", Title: "磁盘 IO 基准", Category: "测试与排查",
		Summary:    "灵活磁盘 IO 压测，定位 IOPS/带宽瓶颈（大厂性能验证常用）。",
		InstallCmd: "yum install -y fio\napt install -y fio",
		DocsURL:    "https://fio.readthedocs.io/en/latest/",
		Tips:       []string{"--rw 读写模式，--bs 块大小，--size 文件大小", "勿对生产数据目录直接压测；用独立路径"},
		Examples: []ToolExample{
			{Label: "顺序写 64M 测试", Args: []string{"--name=seqw", "--rw=write", "--bs=1m", "--size=64m", "--filename=/tmp/fio_test", "--runtime=10"}, Desc: "写 /tmp 临时文件", Timeout: 30},
		},
	},
	{
		Name: "smartctl", Title: "磁盘健康", Category: "测试与排查",
		Summary:    "读取磁盘 SMART 健康状态，提前发现坏盘。",
		InstallCmd: "yum install -y smartmontools\napt install -y smartmontools",
		DocsURL:    "https://www.smartmontools.org/",
		Tips:       []string{"-H 健康概览，-a 全部属性", "需要 root；关注 Reallocated_Sector 与 Pending"},
		Examples: []ToolExample{
			{Label: "sda 健康概览", Args: []string{"-H", "/dev/sda"}, Desc: "PASSED/FAILED", Timeout: 15},
		},
	},
	{
		Name: "lsblk", Title: "块设备", Category: "测试与排查",
		Summary:    "查看磁盘/分区/挂载树，排查空间与设备映射。",
		InstallCmd: "util-linux，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man8/lsblk.8.html",
		Tips:       []string{"-f 文件系统信息，-o 自定义列"},
		Examples: []ToolExample{
			{Label: "设备与挂载", Args: []string{"-f"}, Desc: "lsblk -f", Timeout: 10},
		},
	},
	{
		Name: "nproc", Title: "CPU 核数", Category: "测试与排查",
		Summary:    "查询可用 CPU 核数，评估并发参数与负载阈值。",
		InstallCmd: "coreutils，通常已内置",
		DocsURL:    "https://man7.org/linux/man-pages/man1/nproc.1.html",
		Tips:       []string{"可用核数 = nproc，负载值应与核数对比"},
		Examples: []ToolExample{
			{Label: "可用核数", Args: []string{}, Desc: "nproc"},
		},
	},
	{
		Name: "ulimit", Title: "资源限制", Category: "测试与排查",
		Summary:    "查看进程资源限制（文件句柄、进程数），排查 too many open files。",
		InstallCmd: "bash 内置",
		DocsURL:    "https://man7.org/linux/man-pages/man2/getrlimit.2.html",
		Tips:       []string{"-n 文件句柄，-u 进程数，-a 全部", "服务端调优常见：nofile 65535"},
		Examples: []ToolExample{
			{Label: "全部限制", Args: []string{"-a"}, Desc: "ulimit -a", Timeout: 8},
		},
	},
	{
		Name: "systemctl", Title: "服务状态", Category: "测试与排查",
		Summary:    "systemd 服务状态/失败列表，排查服务启停问题。",
		InstallCmd: "systemd，通常已内置",
		DocsURL:    "https://www.freedesktop.org/software/systemd/man/systemctl.html",
		Tips:       []string{"status 单服务，--failed 全部失败单元", "--no-pager 便于脚本"},
		Examples: []ToolExample{
			{Label: "失败的服务", Args: []string{"--failed", "--no-pager"}, Desc: "列出 failed 单元", Timeout: 10},
			{Label: "本服务状态", Args: []string{"status", "firewall-ui", "--no-pager"}, Desc: "firewall-ui 状态", Timeout: 10},
		},
	},
}

// errToolNotAllowed 表示请求的工具/参数不在白名单。
var errToolNotAllowed = errors.New("不允许的工具或参数")

var toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
var safeArgRe = regexp.MustCompile(`^[A-Za-z0-9_@%+={}:,./\-]{0,128}$`)

// findTool 在内置清单中查找工具。
func findTool(name string) *Tool {
	for i := range toolCatalog {
		if toolCatalog[i].Name == name {
			return &toolCatalog[i]
		}
	}
	return nil
}

// findTools 返回清单中所有同名工具（lsof 在「网络」与「进程与调试」分类中各有一条）。
func findTools(name string) []*Tool {
	var out []*Tool
	for i := range toolCatalog {
		if toolCatalog[i].Name == name {
			out = append(out, &toolCatalog[i])
		}
	}
	return out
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
	tools := findTools(name)
	if len(tools) == 0 {
		return "", errToolNotAllowed
	}
	// 同名工具（如 lsof 出现在两个分类下）合并示例，任意一个分类声明的示例都允许执行。
	var ex *ToolExample
	for _, cand := range tools {
		if cand.RequiresTTY || cand.ExplainOnly {
			continue
		}
		if e := findExample(cand, args); e != nil {
			ex = e
			break
		}
	}
	if ex == nil {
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
	if ex.Timeout > 0 {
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
