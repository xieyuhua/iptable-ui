# 防火墙管理界面 (firewall-ui)

把 `new.sh` 里那套 iptables/ipset 规则变成可视化配置：Web 界面编辑 → 生成 `new.sh` → 一键应用 → 自动备份。

- **单一真源**：配置文件 `firewall.json`，`new.sh` 由它渲染生成，界面不再手写脚本。
- **单二进制**：Vue 前端通过 `go:embed` 打进 Go 二进制，服务器上只需一个文件。
- **账号登录**：首次启动随机生成密码并打印，支持改密/退出；密码只存盐 + 哈希。
- **多级备份**：配置 + 生成脚本 + 运行时规则快照（`iptables-save` / `ipset save`），支持列表/下载/恢复/应用/删除。
- **一键应用**：通过 `systemd-run` 启动一次性 transient unit 执行脚本。


> 生成的脚本沿用原始 `new.sh` 的集合/链命名（`blockip`、`blacklist`、`RATE_LIMIT`、`scanneripset`、`pubportset`、`trap-scan`），因此原来的 `ipset list blockip`、`iptables -vnL` 等排查命令继续有效。多组规则会自动追加后缀（`RATE_LIMIT2`、`scanneripset2`、`trap-scan2`）。

## 文档

| 文档 | 面向 | 内容 |
| --- | --- | --- |
| [企业级部署教程](docs/企业级部署教程.md) | 运维/安全团队上线 | 环境要求、架构、安装、反代+TLS、账号权限、备份恢复、升级回滚、监控、故障排查、上线检查清单 |
| [操作使用手册](docs/操作使用手册.md) | 日常使用者 | 各页面逐项说明、字段含义与最佳实践、配置字段速查、日常运维流程 |
| [实战案例集](docs/实战案例集.md) | 实战参考 | 抗 DDoS/CC、防扫描、多业务端口、白名单接入、锁死自救、日志排查、磁盘内存、AI 分析、安全基线、误封解除 |

## 功能与界面

传统左右布局管理后台（左侧导航 + 右侧内容），**自适应移动端**（窄屏折叠为抽屉式菜单）。

| 页面 | 内容 |
| --- | --- |
| 总览 | 封禁数量、入站/出站流量、白名单/开放端口统计、规则日志统计（折线图，默认最近24小时，可选 15 分钟 / 1 小时 / 一周 / 自定义；可按类型筛选，悬停时间点查看类别组成；Top 条数可在设置中配置；关闭规则命中日志时隐藏）、网卡流量、运行概览、最近封禁 |
| 防火墙配置 | 子选项卡：白名单、高频拉黑、端口限速、连接数/ICMP、端口扫描、开放端口 |
| 脚本预览 | 实时查看生成的 `new.sh` |
| 封禁记录 | 当前封禁 IP（来源/**封禁时间**/剩余时长/命中包/流量）+ 内核日志中的封禁事件 |
| 规则日志 | 按类别查看**高频拉黑 / 端口限速 / 连接数限制 / ICMP 限速 / 端口扫描** 的命中日志（来源 IP、端口、协议、接口），支持**关键词搜索 + 服务端分页**；数据实时读取自系统内核日志（`/var/log/messages` 等） |
| IP 集合 | 查看/新建/重命名/删除集合，成员增删改，清空集合；标注本工具管理的集合 |
| 冲突检测 | 检测 firewalld / ufw / nftables / fail2ban / Docker / CSF / Shorewall 等共存风险，给出处理建议 |
| 运维工具 | **45 个常用工具**（9 大类）的**预置示例一键执行**、安装命令、官方文档、使用要点。含大厂常用：curl/dig/mtr/nc（网络诊断），pstree/pmap/pidstat/sar（排障与性能），docker/crictl（容器/K8s），journalctl/dmesg（可观测性），**tcpdump/nmap/openssl/ab/sysbench/fio/smartctl/lsblk/nproc/ulimit/systemctl（测试与排查）** 等 |
| 安全扫描 | 只读检查：SSH 配置、空密码账号、对外监听端口、防火墙、SUID、全局可写文件、失败登录、内核版本，按风险分级 |
| 日志分析 | **实时增量刷新**（每 2 秒，按字节偏移只拉新增）+ **关键词搜索高亮** + 暂停/自动滚动 + 白名单路径；可选 **AI 分析** |
| 运行状态 | 当前 `iptables-save` / `ipset save` 快照 |
| 备份管理 | 手动/自动备份、查看包内文件、下载 zip、恢复、**恢复并应用**、删除 |
| 端口转发 | HAProxy 可视化：转发规则（监听/后端/负载均衡/健康检查）、配置预览、语法检查、应用并重载 |
| DNS 管理 | 可视化编辑 `/etc/resolv.conf`（nameserver/search/domain/options）、写前自动备份、符号链接/托管检测 |

封禁时间的来源：超时型集合（如 `scanneripset`）由"集合默认超时 − 剩余时长"精确推算；永久黑名单（`blacklist`）无法反推，则记录**首次观测时间**并持久化到 `ban-time.json`（与配置同目录），服务重启后保持稳定。

界面基于 **Element Plus**（el-container / el-menu / el-table / el-tabs / el-dialog / el-form），配合深色科技风皮肤（网格背景、霓虹强调、发光卡片），支持浅色与跟随系统；桌面端侧栏可折叠，移动端自动切换为抽屉式菜单。

前端采用**按需引入**（unplugin-vue-components / auto-import），首屏 gzip 后约 260KB；Go 端对 `assets/` 与 `/api/` 响应做 gzip 压缩，指纹资源强缓存一年，`index.html` 不缓存以保证发版即时生效。

配置能力：

- **白名单分组**：按来源/用途建组，每组可写备注，组内支持**批量粘贴加入**与逐条备注。
- **高频拉黑多组**：每组独立端口、时间窗口、命中阈值，渲染为独立链（`RATE_LIMIT`、`RATE_LIMIT2`…）。
- **端口扫描多规则**：可针对不同端口设置不同封禁时长与次数；敏感端口规则自动排在通用规则之前。端口留空表示所有未开放端口。
- **开放端口富文本**：TCP/UDP 两个多行文本框，支持逐行/空格/逗号分隔，可大量粘贴，失焦自动整理去重。
- **端口限速单位**：速率可选「秒 / 分钟 / 小时」。
- **主题切换**：深色 / 浅色 / 跟随系统。
- **备份查看与应用**：点击文件名查看内容；一键把备份写回并立即执行。

保存配置时会先做字段校验（IP/CIDR、端口范围、`limit` 速率格式等），校验不通过不会落盘、也不会产生垃圾备份。每次保存/应用/恢复前都会自动备份当前状态。

## 目录结构

```
.
├── main.go                  # 入口：go:embed 前端、装配依赖、启动 HTTP
├── internal/
│   ├── config/              # 配置模型、校验、new.sh 渲染、原子读写
│   ├── auth/                # 账号(盐+哈希)、会话管理
│   ├── backup/              # 备份集合(目录)管理、zip 打包、恢复
│   ├── sys/                 # iptables/ipset 快照、封禁/流量统计、systemd-run 执行
│   └── api/                 # REST 路由、静态前端、登录鉴权
├── web/                     # Vue3 + Element Plus + Vite 前端
│   └── src/                 # App.vue、api.js、theme.js、组件
├── deploy/install.sh        # Linux 一键安装脚本
├── docs/                    # 企业级部署教程 / 操作手册 / 实战案例
├── build.sh                 # 多平台打包
├── Makefile
└── README.md
```

## 构建

需要 Go ≥ 1.22 与 Node ≥ 18。

### 一键打包多平台（推荐）

```bash
./build.sh                          # 构建全部 9 个平台
VERSION=1.2.3 ./build.sh            # 指定版本号
./build.sh linux/amd64 linux/arm64  # 只构建指定平台
PLATFORMS="linux/amd64 windows/amd64" ./build.sh
```

脚本会：构建前端 → 交叉编译 → 每个平台生成发布包（内含 `firewall-ui`、`new.sh`、`firewall.json`、`install.sh`、`README.md`、包内 `SHA256SUMS`）→ 汇总校验和。

默认平台：`linux/{amd64,arm64,arm,386}`、`freebsd/amd64`、`windows/{amd64,386}`、`darwin/{amd64,arm64}`。

产物在 `dist/`：

```
dist/
├── firewall-ui-1.0.0-linux-amd64.tar.gz
├── firewall-ui-1.0.0-linux-arm64.tar.gz
├── firewall-ui-1.0.0-windows-amd64.zip
├── ...
└── SHA256SUMS          # 所有发布包的校验和
```

> 只有 Linux 包带 `install.sh`（其余平台无 iptables，仅可跑 Web 界面）。

### Make 快捷命令

```bash
make            # 当前平台单二进制 (默认 linux/amd64)
make web        # 仅构建前端到 web/dist
make build      # 前端 + Go
make release    # 等价于 ./build.sh
make clean
```

### 导出脚本

```bash
./firewall-ui -print-script -config /www/firewall/firewall.json > new.sh
```

不启动服务、不写文件，直接输出渲染后的脚本，便于纳入其他部署流程。

## 部署与运行

Linux 发布包内附带 `install.sh`，可一键安装为 systemd 服务：

```bash
tar -xzf firewall-ui-1.2.0-linux-amd64.tar.gz
cd firewall-ui-1.2.0-linux-amd64
sudo ./install.sh                                  # 首次启动随机生成密码
# 或指定账号: sudo USER_NAME=admin PASS='自定义密码' PORT=8004 ./install.sh
```

安装脚本只安装服务，**不会**自动改动防火墙规则；首次应用仍需在界面中确认。

手动运行（程序需要 root）：

```bash
sudo ./firewall-ui \
  -addr :8004 \
  -config /www/firewall/firewall.json \
  -script /www/go/new.sh \
  -backup /www/firewall/backups \
  -account /www/firewall/account.json \
  -mode systemd
```

首次启动若账号文件不存在，会随机生成密码并打印到终端：

```
==============================================================
  首次启动，已随机生成登录密码（请立即保存）
  用户名: admin
  密码:   Pn9hTrEx6JnLRPuy
  账号文件: /www/firewall/account.json
  登录后可在界面中修改账号密码
==============================================================
```

参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-addr` | `:8004` | 监听地址 |
| `-config` | `/www/firewall/firewall.json` | 配置真源路径 |
| `-script` | `/www/go/new.sh` | 生成的脚本路径 |
| `-backup` | `/www/firewall/backups` | 备份目录 |
| `-account` | 与配置同目录的 `account.json` | 账号文件 |
| `-env-user` | `FW_UI_USER` | 初始用户名的环境变量名 |
| `-env-pass` | `FW_UI_PASSWORD` | 初始密码的环境变量名；为空则随机生成 |
| `-mode` | `systemd` | `systemd`=脱离会话执行（优先 systemd-run，不可用时回退 setsid）；`direct`=当前进程 `syscall.Exec` 直接执行；旧值 `timer` 仍兼容 |
| `-unit` | `firewall-apply` | systemd-run 的 transient unit 名 |
| `-print-script` | `false` | 输出渲染后的 `new.sh` 到 stdout 后退出 |
| `-ai-enabled` | `false` | 启用 AI 日志分析（需同时配置 base-url/model 与密钥） |
| `-ai-base-url` | `https://api.openai.com/v1` | OpenAI 兼容服务地址 |
| `-ai-model` | 空 | 模型名，如 `gpt-4o-mini` |
| `-ai-key-env` | `FW_UI_AI_KEY` | AI API Key 所在环境变量名 |

### 安全扫描与日志分析

- **安全扫描**（`/api/security/scan`）：全部只读，不修改系统。检查 SSH 配置、空密码账号、对外监听端口、防火墙、SUID、全局可写文件、失败登录、内核版本，按 `danger/warn/info/ok` 分级。
- **日志分析**：只读取 `/api/logs/sources` 白名单中的绝对路径（界面不可输入任意路径，避免越权），聚合 5xx/异常/超时/OOM/磁盘/权限等关键字，展示末尾行。白名单保存在配置目录 `log-sources.json`。
- **AI 分析**（默认关闭）：启用后会把**日志内容发送到所配置的 AI 服务**。密钥仅存于服务端环境变量 `<FW_UI_AI_KEY>`，不下发前端。若不希望日志外发，保持 `-ai-enabled=false`（默认）即可，其余功能不受影响。

```bash
sudo FW_UI_AI_KEY='sk-...' ./firewall-ui ... \
  -ai-enabled -ai-model gpt-4o-mini -ai-base-url https://api.openai.com/v1
```

### 建议用 systemd service 托管

```ini
# /etc/systemd/system/firewall-ui.service
[Unit]
Description=Firewall UI
After=network.target

[Service]
ExecStart=/usr/local/bin/firewall-ui -addr :8004 -config /www/firewall/firewall.json -script /www/go/new.sh -backup /www/firewall/backups -account /www/firewall/account.json
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

以 service 运行时，`systemd-run` 默认走 systemd 私有总线即可（程序会在非该总线时自动设置 `DBUS_SESSION_BUS_ADDRESS`）。

`systemd` 模式的兼容性处理（已在 CentOS 7 / systemd 219 实机验证）：

| systemd 版本 | 支持情况 | 实际用法 |
| --- | --- | --- |
| 新版（219+ 现代发行版） | `-p/--property`、`--no-block`、`--collect` | 直接 `-p Type=oneshot -p WorkingDirectory=... -p StandardOutput=journal` |
| **CentOS 7（219）** | **完全不支持 `-p`**（报 `Unknown assignment`）；无 `--no-block` | `--service-type=oneshot` + `sh -c 'cd <dir> && exec <script>'` |

处理流程：

1. 探测 `systemd-run --help`，只使用本机支持的参数；
2. 若报"无法识别的选项"或 `Unknown assignment`（属性不支持），自动降级重试（先 `--service-type` 模式，再最小参数模式）；
3. 若系统没有 systemd（容器），回退为 `setsid` 脱离会话执行，输出写入 `/tmp/firewall-apply.log`。

> 注意：旧版 systemd 无法用 `-p StandardOutput/StandardError` 把输出送进 journal，因此改用 `sh -c` 包装；输出仍可见于 `journalctl -u firewall-apply`（systemd 219 的 transient unit 也会记录 sh 的输出）。

## 安全提示（务必阅读）

- **管理端口**：脚本把 `INPUT` 默认策略设为 `DROP`，只有**已建立连接**（ESTABLISHED/RELATED）、**白名单 IP**、**开放端口** 能进。当前 SSH 会话能存活是因为 ESTABLISHED 规则，但**新建连接**必须保证管理端口在「白名单」或「开放端口」里，否则会把自己锁在外面。
- **先备份再应用**：应用前自动抓取 `iptables-save` / `ipset save` 快照，出问题可从备份目录手工执行 `iptables-restore` / `ipset restore` 回到原状。
- **运维工具只执行预置示例**：`/api/tools/run` 不是任意命令执行器。程序名必须在内置清单中、参数必须与清单里某条示例**完全一致**、参数再经字符白名单校验，且以参数数组（不经 shell）调用，带超时与 256KB 输出上限。交互式工具（iftop/iotop）需在 SSH 终端运行。
- **共存检测**：应用前建议先看「冲突检测」。本脚本会执行 `iptables -F/-X`，若 firewalld/ufw/fail2ban/Docker 等也在管理规则，可能互相覆盖。检测报告会列出每项的严重级别与处理建议。
- **账号密码**：首次启动随机生成密码并只打印一次；密码以盐 + SHA256 存储，账号文件权限 `0600`。改密后旧会话立即失效。公网暴露时也建议只在内网/VPN 或反代后访问。
- **应用是高风险操作**：界面会二次确认。不要在无法物理/控制台访问的机器上随意点「应用规则」。

## 配置字段（`firewall.json`）

```jsonc
{
  // 白名单分组：每组可备注，组内批量管理
  "whitelist": [
    {
      "name": "内网",
      "note": "局域网办公与服务器互访",
      "entries": [
        { "ip": "192.167.1.2", "note": "" },
        { "ip": "10.0.0.0/8", "note": "整段" }
      ]
    }
  ],

  // 高频拉黑：多组，不同端口不同阈值
  "rateLimit": [
    { "name": "Web", "note": "HTTPS 放宽", "ports": [80, 443], "seconds": 60, "hitcount": 100 },
    { "name": "业务", "ports": [8004, 54321], "seconds": 60, "hitcount": 30 }
  ],

  "portLimits": [                                 // 端口限速 (limit 模块)
    { "ports": [80], "limit": "40/minute", "burst": 60 }
  ],
  "connLimit": { "synAbove": 10, "synAckAbove": 10 },   // 0 = 禁用
  "icmp": { "echoRate": "1/sec" },                       // 留空 = 不限制

  // 端口扫描：多规则；ports 为空表示所有未开放端口
  "scanner": {
    "pubPorts": [80, 443],
    "rules": [
      { "name": "常规", "ports": [], "denySeconds": 7200, "portScanMax": 10 },
      { "name": "敏感", "ports": [22, 3306, 6379], "denySeconds": 86400, "portScanMax": 1 }
    ]
  },

  "openPorts": {
    "tcp": [80, 443, 8004, 8006, 54126],
    "udp": [8004]
  },
  "ruleLogDisabled": false,   // true = 不渲染 LOG 规则
  "ruleLogTopN": 20           // 总览规则日志统计 Top 条数（1-200）
}
```

**旧版配置自动兼容**：`whitelist` 为纯字符串数组 → 转为「默认分组」；`rateLimit` 为单个对象 → 转为单元素数组；`scanner` 无 `rules` → 用 `denySeconds`/`portScanMax` 生成一条通用规则。无需手工迁移。

`limit` / `echoRate` 的速率写法：`数字/second|sec|minute|min|hour|day`，例如 `10/minute`、`1/sec`。

## 开发

```bash
cd web && npm install && npm run dev   # Element Plus + Vue3 热更新，/api 代理到 127.0.0.1:8004
go run . -addr :8004 -config ./data/firewall.json -script ./data/new.sh -backup ./data/backups
```

## REST API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/login` | 登录（用户名/密码），成功后设置会话 cookie |
| POST | `/api/logout` | 退出登录 |
| GET | `/api/session` | 当前登录状态 |
| POST | `/api/account` | 修改用户名/密码（改密需原密码） |
| GET | `/api/meta` | 版本、模式、是否 root |
| GET | `/api/stats` | 总览统计（封禁数、流量、端口/白名单概览、规则日志统计；`?range=` 支持 `15m`/`1h`/`24h`/`7d`/`custom&from=&to=`，默认最近 24 小时；Top 条数取配置 `ruleLogTopN`） |
| GET | `/api/bans` | 当前封禁列表 + 内核日志封禁事件 |
| GET | `/api/rule-logs` | 规则命中日志（`?kind=&keyword=&page=&pageSize=`，返回 entries/total/page/pageCount/counts） |
| GET | `/api/conflicts` | 其他防火墙共存检测报告 |
| GET | `/api/tools` | 运维工具清单（含安装状态）与分类 |
| POST | `/api/tools/run` | 执行白名单内的工具示例（无 shell，参数精确匹配 + 字符校验 + 超时 + 输出上限） |
| GET | `/api/security/scan` | 只读安全检查报告 |
| GET/PUT | `/api/logs/sources` | 读取/更新日志白名单路径 |
| POST | `/api/logs/analyze` | 分析白名单内某日志（错误聚合 + 末尾内容） |
| POST | `/api/logs/stream` | 增量读取日志（offset + 关键词过滤，供实时刷新） |
| GET | `/api/ai/status` | AI 功能状态（是否启用，不含完整密钥，仅 hasKey/keyHint） |
| PUT | `/api/ai/config` | 后台配置 AI（启用/地址/模型/Key/参数），持久化到 `ai.json`（0600） |
| POST | `/api/ai/analyze` | 将日志交 AI 分析（需启用） |
| POST | `/api/ai/chat` | 多轮对话：自动注入当前 ipset 封禁 + 规则日志统计/最近记录 + 可选日志文件 |
| GET | `/api/notify/status` | 企业微信通知状态（webhook 掩码） |
| PUT | `/api/notify/config` | 配置企业微信机器人（webhook/开关/冷却/限速） |
| POST | `/api/notify/test` | 发送测试消息 |
| GET/PUT | `/api/haproxy/config` | 读取/保存 HAProxy 端口转发规则 |
| GET | `/api/haproxy/preview` | 预览渲染后的 haproxy.cfg |
| POST | `/api/haproxy/check` | 检查配置（字段 + haproxy -c） |
| POST | `/api/haproxy/apply` | 写入 haproxy.cfg 并重载 HAProxy |
| GET/PUT | `/api/dns` | 读取/保存 DNS 配置（/etc/resolv.conf，写前备份） |
| GET/POST | `/api/ipset` | 列出 / 新建 ipset 集合 |
| GET/DELETE | `/api/ipset/{name}` | 查看成员 / 删除集合 |
| POST | `/api/ipset/{name}/rename` | 重命名集合 |
| POST | `/api/ipset/{name}/flush` | 清空集合成员 |
| POST | `/api/ipset/{name}/members` | 添加成员 |
| PUT/DELETE | `/api/ipset/{name}/members/{member}` | 修改 / 删除成员 |
| GET/PUT | `/api/config` | 读取/保存配置（PUT 保存后自动生成脚本） |
| GET | `/api/script` | 返回渲染后的 `new.sh` 文本 |
| GET | `/api/status` | `iptables-save` / `ipset save` 快照 |
| POST | `/api/apply` | 应用脚本（root） |
| GET/POST | `/api/backups` | 列出/创建备份 |
| GET | `/api/backups/{id}/files/{name}` | 查看备份内单个文件内容 |
| GET | `/api/backups/{id}/download` | 下载备份 zip |
| POST | `/api/backups/{id}/restore` | 恢复配置与脚本（不执行） |
| POST | `/api/backups/{id}/apply` | 恢复配置与脚本并立即执行 |
| DELETE | `/api/backups/{id}` | 删除备份 |
