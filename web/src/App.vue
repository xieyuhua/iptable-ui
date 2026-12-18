<script setup>
import { ref, reactive, onMounted, onUnmounted, computed, nextTick } from 'vue'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import { api, downloadBackup } from './api'
import { notify } from './toast'
import { formatBytes, formatTime, formatDuration } from './utils'
import { themeMode, setTheme } from './theme'
import LoginView from './components/LoginView.vue'
import PortInput from './components/PortInput.vue'
import LimitInput from './components/LimitInput.vue'
import WhitelistGroupDialog from './components/WhitelistGroupDialog.vue'
import OpenPortsEditor from './components/OpenPortsEditor.vue'

/* ================= 认证 ================= */
const session = ref({ loggedIn: false, username: '' })
const authReady = ref(false)

async function checkSession() {
  try {
    session.value = await api.session()
  } catch {
    session.value = { loggedIn: false }
  } finally {
    authReady.value = true
  }
}
function onLoggedIn(username) {
  session.value = { loggedIn: true, username }
  loadAll()
}
async function logout() {
  stopLogTimer()
  try {
    await api.logout()
  } catch {}
  session.value = { loggedIn: false }
  meta.value = null
  config.value = null
}

/* ================= 全局状态 ================= */
const page = ref('dashboard')
const sidebarCollapsed = ref(false)
// 移动端：侧栏改为抽屉式
const isMobile = ref(false)
const mobileDrawer = ref(false)

function updateViewport() {
  isMobile.value = window.innerWidth <= 768
  if (!isMobile.value) mobileDrawer.value = false
}
onMounted(() => {
  updateViewport()
  window.addEventListener('resize', updateViewport)
})
onUnmounted(() => window.removeEventListener('resize', updateViewport))
const meta = ref(null)
const stats = ref(null)
const loading = ref(false)
const saving = ref(false)

const config = ref(null)
const dirty = ref(false)
const subTab = ref('whitelist')

const script = ref('')
const status = ref(null)
const backups = ref([])
const banData = ref({ bans: [], events: [], logPath: '' })
const ruleLogData = ref({ entries: [], counts: {}, kinds: {}, logPath: '', total: 0, totalAll: 0, page: 1, pageSize: 50, pageCount: 1, available: false })
const ruleLogKind = ref('')
const ruleLogKeyword = ref('')
const ruleLogPage = ref(1)
const ruleLogPageSize = ref(50)
const ruleLogRange = ref('') // '' | '1h' | '24h' | '7d' | '30d' | 'custom'
const ruleLogFrom = ref(null) // Date for custom range
const ruleLogTo = ref(null)
const ruleLogLoading = ref(false)
let ruleLogSearchTimer = null
const ipsetData = ref({ available: false, sets: [], error: '' })
const ipsetSel = ref(null)
const ipsetMembers = ref([])
const ipsetMembersLoading = ref(false)
const ipsetFilter = ref('')
const conflicts = ref(null)
const conflictsLoading = ref(false)

// 运维工具
const toolsData = ref({ tools: [], categories: [] })
const toolsLoading = ref(false)
const toolsFilter = ref('')
const toolsCat = ref('')
const toolRunning = ref(null) // 正在执行的 "name|key"
const toolResult = reactive({ open: false, title: '', cmd: '', output: '', error: '' })

// 安全扫描
const secReport = ref(null)
const secLoading = ref(false)
const secFilter = ref('all')

// 日志分析
const logSources = ref([])
const logSelPath = ref('')
const logAnalysis = ref(null)
const logError = ref('')
const logLoading = ref(false)
const aiStatus = ref({ enabled: false, ready: false })
// 企业微信通知
// 总览：规则日志统计窗口（默认最近 24 小时，可选 15 分钟 / 1 小时 / 一周 / 自定义）
const dashRange = ref('24h')
const dashRangeOpts = [
  { key: '15m', label: '15 分钟' },
  { key: '1h', label: '1 小时' },
  { key: '24h', label: '24 小时' },
  { key: '7d', label: '一周' },
  { key: 'custom', label: '自定义' },
]
const dashFrom = ref(null)
const dashTo = ref(null)
const dashHover = ref(-1)
// 总览：时间分布的类型筛选
const dashHourKind = ref('all')
const dashHourKinds = [
  { key: 'all', label: '全部' },
  { key: 'rate', label: '高频拉黑' },
  { key: 'portlimit', label: '端口限速' },
  { key: 'conn', label: '连接数' },
  { key: 'icmp', label: 'ICMP' },
  { key: 'scan', label: '端口扫描' },
]
const dashHourData = computed(() => {
  const rl = stats.value?.ruleLog
  if (!rl) return []
  if (dashHourKind.value === 'all') return rl.byHour || []
  return rl.byHourByKind?.[dashHourKind.value] || []
})
const dashBucket = computed(() => stats.value?.ruleLog?.bucket || 'hour')
const dashDistTitle = computed(() => (stats.value?.ruleLog?.rangeLabel || '最近 24 小时') + '分布')
// 折线图坐标（0~100 百分比坐标系，响应式铺满容器）
const dashLine = computed(() => {
  const data = dashHourData.value || []
  const n = data.length
  if (!n) return null
  const bucket = dashBucket.value
  const counts = data.map((x) => Math.max(0, Number(x.count) || 0))
  const rawMax = Math.max(...counts, 1)
  const base = Math.max(2, rawMax)
  const pow = Math.pow(10, Math.floor(Math.log10(base)))
  const r = base / pow
  const max = (r <= 1 ? 1 : r <= 2 ? 2 : r <= 5 ? 5 : 10) * pow
  const spacing = bucket === 'day' ? (n > 8 ? 2 : 1) : n > 16 ? 3 : n > 8 ? 2 : 1
  const dots = counts.map((c, i) => {
    const name = data[i]?.name || ''
    let label = ''
    if (i === 0 || i === n - 1 || (i % spacing === 0 && n - 1 - i >= spacing)) {
      if (bucket === 'day') label = name.slice(5, 10) // MM-DD
      else if (bucket === 'minute') label = name.slice(11, 16) // HH:MM
      else label = name.slice(11, 13) + '时'
    }
    return {
      x: n === 1 ? 0 : +((i / (n - 1)) * 100).toFixed(3),
      y: +(100 - (c / max) * 100).toFixed(3),
      count: c,
      name,
      label,
    }
  })
  const linePoints = dots.map((p) => `${p.x},${p.y}`).join(' ')
  const areaPoints = `${dots[0].x},100 ${linePoints} ${dots[n - 1].x},100`
  const mid = Math.max(0, Math.floor(max / 2))
  const yTicks = [
    { v: max, y: 0 },
    { v: mid, y: +(100 - (mid / max) * 100).toFixed(3) },
    { v: 0, y: 100 },
  ]
  let peak = null
  if (rawMax > 0) {
    const idx = counts.indexOf(Math.max(...counts))
    peak = { x: dots[idx].x, y: dots[idx].y, count: dots[idx].count }
  }
  return { dots, linePoints, areaPoints, yTicks, peak }
})
// 悬停某时间点：展示该时段由哪些类别组成（全部类别明细）
const dashTip = computed(() => {
  const i = dashHover.value
  const rl = stats.value?.ruleLog
  const line = dashLine.value
  if (i < 0 || !rl || !line || !line.dots[i]) return null
  const p = line.dots[i]
  const breakdown = []
  for (const [key, label] of Object.entries(rl.kinds || {})) {
    const arr = rl.byHourByKind?.[key] || []
    const count = arr[i]?.count || 0
    if (count > 0) breakdown.push({ key, label, count })
  }
  breakdown.sort((a, b) => b.count - a.count)
  const total = breakdown.reduce((sum, b) => sum + b.count, 0)
  return {
    x: p.x, y: p.y, name: p.name, count: p.count, total, breakdown,
    flipX: p.x > 62, flipY: p.y < 28,
  }
})
const notifyStatus = ref({ enabled: false, configured: false })
const notifyDialog = reactive({ open: false, busy: false, enabled: false, webhook: '', webhookHint: '', configured: false, notifyScan: true, notifyRate: true, intervalSec: 300, maxPerMinute: 10, mentionAll: false })
// HAProxy 端口转发
const hpData = ref({ config: { enabled: false, rules: [], statsPort: 0, statsUri: '/stats' }, cfgFile: '', available: false })
const hpLoading = ref(false)
const hpSaving = ref(false)
const hpChecking = ref(false)
const hpApplying = ref(false)
const hpPreviewText = ref('')
const hpPreviewOpen = ref(false)
const hpCheckResult = ref(null)
// DNS 配置管理
const dnsData = ref({ path: '', isSymlink: false, symlinkTo: '', managedHint: '', raw: '', config: { nameservers: [], search: [], domain: '', options: [] }, backups: [] })
const dnsLoading = ref(false)
const dnsSaving = ref(false)
const dnsNameserversText = ref('')
const dnsSearchText = ref('')
const dnsOptionsText = ref('')
const dnsDomain = ref('')
const dnsForce = ref(false)

const hpDialog = reactive({
  open: false, editing: -1,
  name: '', note: '', listenAddr: '', listenPort: 80, mode: 'tcp',
  backendsText: '', balance: 'roundrobin', check: false, checkPath: '/', enabled: true,
})
const aiResult = ref('')
const aiQuestion = ref('')
const aiLoading = ref(false)
const aiDialog = reactive({ open: false, busy: false, enabled: false, baseUrl: 'https://api.openai.com/v1', model: '', apiKey: '', maxTokens: 1200, temperature: 0.2, keyHint: '', hasKey: false })
// 悬浮 AI 对话
const aiChat = reactive({
  open: false,
  input: '',
  busy: false,
  messages: [], // { role: 'user'|'assistant', content: string }
  error: '',
  path: '',             // 选定要分析的日志文件（白名单内）
  sources: [],          // 可选日志来源
  previewOpen: false,   // 日志预览
  previewTitle: '',
  previewContent: '',
  previewLoading: false,
})
function openAIChat() {
  aiChat.open = true
  aiChat.error = ''
  loadChatSources()
}
async function loadChatSources() {
  try {
    const res = await api.logSources()
    aiChat.sources = res.sources || []
  } catch { /* ignore */ }
}
// 安全 Markdown 渲染：先转义 HTML，再处理标题/粗体/行内代码/代码块/列表/链接
function escapeHTML(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}
function renderMarkdown(src) {
  if (!src) return ''
  let s = escapeHTML(src)
  // 代码块 ```...```
  const blocks = []
  s = s.replace(/```([a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g, (_, lang, code) => {
    const i = blocks.length
    blocks.push('<pre class="md-code"><code>' + code.replace(/\n$/, '') + '</code></pre>')
    return '\u0000BLOCK' + i + '\u0000'
  })
  // 标题
  s = s.replace(/^###\s+(.+)$/gm, '<div class="md-h3">$1</div>')
  s = s.replace(/^##\s+(.+)$/gm, '<div class="md-h2">$1</div>')
  s = s.replace(/^#\s+(.+)$/gm, '<div class="md-h1">$1</div>')
  // 粗体 / 斜体
  s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>')
  s = s.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>')
  // 行内代码
  s = s.replace(/`([^`\n]+)`/g, '<code class="md-inline">$1</code>')
  // 列表
  s = s.replace(/^\s*[-*]\s+(.+)$/gm, '<div class="md-li">• $1</div>')
  s = s.replace(/^\s*\d+\.\s+(.+)$/gm, '<div class="md-li">$1</div>')
  // 链接（仅 http/https）
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>')
  // 换行（代码块已用占位符保护，不受影响）
  s = s.replace(/\n/g, '<br>')
  // 还原代码块
  s = s.replace(/\u0000BLOCK(\d+)\u0000/g, (_, i) => blocks[Number(i)])
  return s
}
function closeAIChat() { aiChat.open = false }

// 打字机：逐字显示 AI 回复（content 为最终文本）
let aiTypeTimer = null
function stopTypewriter() {
  if (aiTypeTimer) { clearInterval(aiTypeTimer); aiTypeTimer = null }
}
function startTypewriter(msgObj) {
  stopTypewriter()
  const full = msgObj.content || ''
  const total = full.length
  // 长文本加快速度，避免等待过久
  const step = total > 4000 ? 40 : total > 1200 ? 12 : 3
  let shown = 0
  msgObj.typing = true
  msgObj.shown = 0
  msgObj.display = ''
  aiTypeTimer = setInterval(() => {
    shown = Math.min(total, shown + step)
    msgObj.shown = shown
    if (shown >= total) {
      msgObj.display = full
      msgObj.typing = false
      stopTypewriter()
      scrollChatToBottom()
    } else {
      msgObj.display = full.slice(0, shown)
      scrollChatToBottom()
    }
  }, 30)
}
function scrollChatToBottom() {
  nextTick(() => {
    const el = document.querySelector('.ai-chat-body')
    if (el) el.scrollTop = el.scrollHeight
  })
}

async function sendAIChat() {
  const msg = aiChat.input.trim()
  if (!msg || aiChat.busy) return
  if (!aiStatus.value.ready) {
    notify('AI 未启用，请先在配置中填写 AI 服务信息', 'warning')
    return
  }
  aiChat.error = ''
  aiChat.messages.push({ role: 'user', content: msg, display: msg })
  aiChat.input = ''
  aiChat.busy = true
  scrollChatToBottom()
  try {
    const history = aiChat.messages
      .slice(0, -1)
      .filter((m) => m.content)
      .map((m) => ({ role: m.role, content: m.content }))
    const res = await api.aiChat({ message: msg, history, path: aiChat.path || '' })
    if (res.error) {
      aiChat.error = res.error
      if (res.ready === false) notify(res.error, 'error')
    } else {
      const m = reactive({
        role: 'assistant',
        content: res.result || '（无返回）',
        reasoning: res.reasoning || '',
        display: '',
        shown: 0,
        typing: true,
      })
      aiChat.messages.push(m)
      scrollChatToBottom()
      startTypewriter(m)
    }
  } catch (e) {
    aiChat.error = e.message
  } finally {
    aiChat.busy = false
  }
}
function clearAIChat() {
  stopTypewriter()
  aiChat.messages = []
  aiChat.error = ''
}
function askQuickAI(q) {
  aiChat.input = q
  sendAIChat()
}
function setChatPath(p) {
  aiChat.path = p
}
async function previewChatLog() {
  if (!aiChat.path) { notify('请先选择日志文件', 'warning'); return }
  aiChat.previewOpen = true
  aiChat.previewTitle = aiChat.path
  aiChat.previewContent = ''
  aiChat.previewLoading = true
  try {
    const res = await api.analyzeLog(aiChat.path, 200)
    if (res.error) {
      aiChat.previewContent = '读取失败：' + res.error
    } else {
      const head = `（共 ${res.lines || 0} 行，大小 ${formatBytes(res.size || 0)}，显示末尾 ${(res.tail || []).length} 行）\n\n`
      aiChat.previewContent = head + (res.tail || []).join('\n')
    }
  } catch (e) {
    aiChat.previewContent = '读取失败：' + e.message
  } finally {
    aiChat.previewLoading = false
  }
}
const AI_QUICK = ['为什么最近封禁变多？', '当前封禁 IP 有哪些异常？', '帮我分析最近的扫描攻击', '端口扫描规则需要调整吗？']
const srcDialog = reactive({ open: false, list: [] })

// ipset 增删改
const ipsetDialog = reactive({
  open: false,
  mode: 'create', // create | rename
  name: '',
  type: 'hash:ip',
  timeout: 0,
})
const memberDialog = reactive({
  open: false,
  mode: 'create', // create | edit
  oldValue: '',
  value: '',
  timeout: 0,
})
const IPSET_TYPES = [
  { value: 'hash:ip', label: 'hash:ip（IP）' },
  { value: 'hash:net', label: 'hash:net（网段）' },
  { value: 'hash:ip,port', label: 'hash:ip,port（IP+端口）' },
  { value: 'bitmap:port', label: 'bitmap:port（端口）' },
  { value: 'list:set', label: 'list:set（集合列表）' },
]

const fileViewer = reactive({ open: false, title: '', content: '', loading: false })
const account = reactive({ open: false, username: '', oldPassword: '', newPassword: '', busy: false })

const NAV = [
  { key: 'dashboard', label: '总览', icon: 'DataBoard' },
  { key: 'config', label: '防火墙配置', icon: 'Setting' },
  { key: 'script', label: '脚本预览', icon: 'Document' },
  { key: 'bans', label: '封禁记录', icon: 'CircleCloseFilled' },
  { key: 'rulelogs', label: '规则日志', icon: 'Tickets' },
  { key: 'ipset', label: 'IP 集合', icon: 'Collection' },
  { key: 'conflicts', label: '冲突检测', icon: 'WarningFilled' },
  { key: 'tools', label: '运维工具', icon: 'Tools' },
  { key: 'security', label: '安全扫描', icon: 'Lock' },
  { key: 'logs', label: '日志分析', icon: 'Document' },
  { key: 'status', label: '运行状态', icon: 'Odometer' },
  { key: 'backup', label: '备份管理', icon: 'Box' },
  { key: 'notify', label: '通知设置', icon: 'Bell' },
  { key: 'haproxy', label: '端口转发', icon: 'Connection' },
  { key: 'dns', label: 'DNS 管理', icon: 'Connection' },
]

const SUB_TABS = [
  { key: 'whitelist', label: '白名单' },
  { key: 'ratelimit', label: '高频拉黑' },
  { key: 'portlimit', label: '端口限速' },
  { key: 'conn', label: '连接数 / ICMP' },
  { key: 'scanner', label: '端口扫描' },
  { key: 'open', label: '开放端口' },
  { key: 'settings', label: '设置' },
]

const currentNav = computed(() => NAV.find((n) => n.key === page.value) || NAV[0])

async function loadAll() {
  loading.value = true
  try {
    meta.value = await api.meta()
    stats.value = await api.stats(statsQuery() || {})
    config.value = await api.getConfig()
    syncWlActive()
    dirty.value = false
    try { banData.value = await api.bans(12) } catch {}
    try { conflicts.value = await api.conflicts() } catch {}
    try { aiStatus.value = await api.aiStatus() } catch {}
    try { notifyStatus.value = await api.notifyStatus() } catch {}
  } catch (e) {
    if (e.status === 401) session.value = { loggedIn: false }
    else notify(e.message, 'error')
  } finally {
    loading.value = false
  }
}

function markDirty() {
  dirty.value = true
}

const collapsed = computed(() => !isMobile.value && sidebarCollapsed.value)

function onMenuSelect(key) {
  page.value = key
  mobileDrawer.value = false
  if (key !== 'logs') stopLogTimer()
  if (key === 'dashboard') loadStats()
  else if (key === 'script') loadScript()
  else if (key === 'status') loadStatus()
  else if (key === 'backup') loadBackups()
  else if (key === 'bans') loadBans()
  else if (key === 'rulelogs') loadRuleLogs()
  else if (key === 'ipset') loadIPSets()
  else if (key === 'conflicts') loadConflicts()
  else if (key === 'tools') loadTools()
  else if (key === 'security') loadSecurity()
  else if (key === 'logs') loadLogs()
  else if (key === 'notify') loadNotifyPage()
  else if (key === 'haproxy') loadHAProxy()
  else if (key === 'dns') loadDNS()
}

function cycleTheme() {
  const order = ['dark', 'light', 'system']
  setTheme(order[(order.indexOf(themeMode.value) + 1) % order.length])
}
const themeIcon = computed(
  () => ({ dark: 'Moon', light: 'Sunny', system: 'Monitor' })[themeMode.value] || 'Monitor'
)
const themeLabel = computed(
  () => ({ dark: '深色', light: '浅色', system: '跟随系统' })[themeMode.value] || '主题'
)

/* ================= 配置保存 ================= */
async function save() {
  saving.value = true
  try {
    const res = await api.saveConfig(config.value)
    config.value = res.config
    script.value = res.script
    dirty.value = false
    notify('配置已保存，new.sh 已重新生成', 'success')
  } catch (e) {
    if (e.details && e.details.length) {
      ElMessageBox.alert(e.details.map((d) => `• ${d}`).join('\n'), '配置校验失败', {
        type: 'error',
        customStyle: { whiteSpace: 'pre-wrap', fontFamily: 'ui-monospace, monospace' },
      })
    } else {
      notify(e.message, 'error')
    }
  } finally {
    saving.value = false
  }
}

/* ================= 数据加载 ================= */
function statsQuery() {
  if (dashRange.value === 'custom') {
    if (!dashFrom.value || !dashTo.value) return null
    return {
      range: 'custom',
      from: Math.floor(new Date(dashFrom.value).getTime() / 1000),
      to: Math.floor(new Date(dashTo.value).getTime() / 1000),
    }
  }
  return { range: dashRange.value === '24h' ? '' : dashRange.value }
}
async function loadStats() {
  try {
    const q = statsQuery()
    if (!q) return
    stats.value = await api.stats(q)
  } catch (e) { notify(e.message, 'error') }
}
function selectDashRange(r) {
  dashRange.value = r
  dashHover.value = -1
  if (r !== 'custom') { dashFrom.value = null; dashTo.value = null }
  else {
    if (!dashFrom.value) dashFrom.value = new Date(Date.now() - 6 * 3600 * 1000)
    if (!dashTo.value) dashTo.value = new Date()
  }
  loadStats()
}
function onDashCustomChange() {
  if (dashRange.value !== 'custom' || !dashFrom.value || !dashTo.value) return
  dashHover.value = -1
  loadStats()
}
async function loadScript() {
  try { script.value = await api.script() } catch (e) { notify(e.message, 'error') }
}
async function loadStatus() {
  try { status.value = await api.status() } catch (e) { notify(e.message, 'error') }
}
async function loadBans() {
  try { banData.value = await api.bans(500) } catch (e) { notify(e.message, 'error') }
}
async function loadRuleLogs() {
  ruleLogLoading.value = true
  try {
    const rl = { kind: ruleLogKind.value, keyword: ruleLogKeyword.value.trim(), page: ruleLogPage.value, pageSize: ruleLogPageSize.value }
    if (ruleLogRange.value === 'custom') {
      if (ruleLogFrom.value) rl.from = Math.floor(new Date(ruleLogFrom.value).getTime() / 1000)
      if (ruleLogTo.value) rl.to = Math.floor(new Date(ruleLogTo.value).getTime() / 1000)
    } else if (ruleLogRange.value) {
      rl.range = ruleLogRange.value
    }
    ruleLogData.value = await api.ruleLogs(rl)
    if (ruleLogData.value.page) ruleLogPage.value = ruleLogData.value.page
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    ruleLogLoading.value = false
  }
}
function selectRuleLogKind(k) {
  ruleLogKind.value = k
  ruleLogPage.value = 1
  loadRuleLogs()
}
function selectRuleLogRange(r) {
  ruleLogRange.value = r
  if (r !== 'custom') {
    ruleLogFrom.value = null
    ruleLogTo.value = null
  }
  ruleLogPage.value = 1
  loadRuleLogs()
}
function onRuleLogCustomRange() {
  ruleLogPage.value = 1
  loadRuleLogs()
}

function onRuleLogSearch() {
  if (ruleLogSearchTimer) clearTimeout(ruleLogSearchTimer)
  ruleLogSearchTimer = setTimeout(() => {
    ruleLogPage.value = 1
    loadRuleLogs()
  }, 350)
}
function clearRuleLogKeyword() {
  ruleLogKeyword.value = ''
  ruleLogPage.value = 1
  loadRuleLogs()
}
function onRuleLogPageChange(p) {
  ruleLogPage.value = p
  loadRuleLogs()
}
function onRuleLogPageSizeChange(sz) {
  ruleLogPageSize.value = sz
  ruleLogPage.value = 1
  loadRuleLogs()
}
const RULE_KIND_TAGS = {
  rate: { label: '高频拉黑', type: 'danger' },
  portlimit: { label: '端口限速', type: 'warning' },
  conn: { label: '连接数限制', type: 'danger' },
  icmp: { label: 'ICMP 限速', type: 'info' },
  scan: { label: '端口扫描', type: 'primary' },
}
function barWidth(count, list) {
  if (!list?.length) return 0
  const max = Math.max(...list.map((x) => x.count), 1)
  return Math.max(4, Math.round((count / max) * 100))
}

function ruleKindTag(k) { return RULE_KIND_TAGS[k] || { label: k, type: 'info' } }
async function loadBackups() {
  try {
    const res = await api.listBackups()
    backups.value = res.backups || []
  } catch (e) { notify(e.message, 'error') }
}
async function loadIPSets() {
  try {
    ipsetData.value = await api.ipsets()
    if (ipsetData.value.available && ipsetData.value.sets?.length) {
      const keep = ipsetData.value.sets.find((s) => s.name === ipsetSel.value)
      selectIPSet(keep || ipsetData.value.sets[0])
    } else {
      ipsetSel.value = null
      ipsetMembers.value = []
    }
  } catch (e) {
    ipsetData.value = { available: false, sets: [], error: e.message }
  }
}
async function selectIPSet(set) {
  ipsetSel.value = set.name
  ipsetMembersLoading.value = true
  ipsetFilter.value = ''
  try {
    const res = await api.ipsetMembers(set.name)
    ipsetMembers.value = res.entries || []
    if (res.error) notify(res.error, 'error')
  } catch (e) {
    notify(e.message, 'error')
    ipsetMembers.value = []
  } finally {
    ipsetMembersLoading.value = false
  }
}
// ---- ipset CRUD ----
function openCreateSet() {
  Object.assign(ipsetDialog, { open: true, mode: 'create', name: '', type: 'hash:ip', timeout: 0 })
}
function openRenameSet(s) {
  Object.assign(ipsetDialog, { open: true, mode: 'rename', name: s.name, type: s.type, timeout: 0 })
}
async function submitSetDialog() {
  const d = ipsetDialog
  if (!d.name.trim()) {
    notify('请填写集合名', 'warning')
    return
  }
  try {
    if (d.mode === 'create') {
      await api.createIpSet({ name: d.name.trim(), type: d.type, timeout: d.timeout || 0 })
      notify('集合已创建', 'success')
    } else {
      await api.renameIpSet(currentSetName(), d.name.trim())
      notify('集合已重命名', 'success')
    }
    d.open = false
    await loadIPSets()
  } catch (e) {
    notify(e.message, 'error')
  }
}
function currentSetName() {
  return ipsetSel.value
}
async function deleteSet(s) {
  try {
    await ElMessageBox.confirm(
      `确认删除集合「${s.name}」？其下 ${s.entries} 个成员将一并删除，且引用它的 iptables 规则会失效。`,
      '删除集合',
      { type: 'error', confirmButtonText: '删除', cancelButtonText: '取消' }
    )
  } catch { return }
  try {
    await api.deleteIpSet(s.name)
    notify('集合已删除', 'success')
    if (ipsetSel.value === s.name) { ipsetSel.value = null; ipsetMembers.value = [] }
    await loadIPSets()
  } catch (e) {
    notify(e.message, 'error')
  }
}
async function flushSet() {
  const name = ipsetSel.value
  if (!name) return
  try {
    await ElMessageBox.confirm(`确认清空集合「${name}」的所有成员（保留集合）？`, '清空集合', {
      type: 'warning', confirmButtonText: '清空', cancelButtonText: '取消',
    })
  } catch { return }
  try {
    await api.flushIpSet(name)
    notify('已清空', 'success')
    await selectIPSet({ name })
    await refreshSetCounts()
  } catch (e) {
    notify(e.message, 'error')
  }
}
async function refreshSetCounts() {
  try {
    const res = await api.ipsets()
    ipsetData.value = res
  } catch {}
}

function openAddMember() {
  Object.assign(memberDialog, { open: true, mode: 'create', oldValue: '', value: '', timeout: 0 })
}
function openEditMember(row) {
  Object.assign(memberDialog, {
    open: true, mode: 'edit', oldValue: row.value, value: row.value,
    timeout: row.timeout > 0 ? row.timeout : 0,
  })
}
async function submitMemberDialog() {
  const d = memberDialog
  if (!d.value.trim()) {
    notify('请填写成员值', 'warning')
    return
  }
  const set = ipsetSel.value
  try {
    if (d.mode === 'create') {
      await api.addIpSetMember(set, d.value.trim(), d.timeout || 0)
      notify('已添加成员', 'success')
    } else {
      await api.updateIpSetMember(set, d.oldValue, d.value.trim(), d.timeout || 0)
      notify('已修改成员', 'success')
    }
    d.open = false
    await selectIPSet({ name: set })
    await refreshSetCounts()
  } catch (e) {
    notify(e.message, 'error')
  }
}
async function deleteMember(row) {
  const set = ipsetSel.value
  try {
    await ElMessageBox.confirm(`确认从「${set}」删除成员 ${row.value}？`, '删除成员', {
      type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消',
    })
  } catch { return }
  try {
    await api.delIpSetMember(set, row.value)
    notify('已删除成员', 'success')
    await selectIPSet({ name: set })
    await refreshSetCounts()
  } catch (e) {
    notify(e.message, 'error')
  }
}

// ---- 运维工具 ----
async function loadTools() {
  toolsLoading.value = true
  try {
    toolsData.value = await api.tools()
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    toolsLoading.value = false
  }
}

const filteredTools = computed(() => {
  const q = toolsFilter.value.trim().toLowerCase()
  let list = toolsData.value.tools || []
  if (toolsCat.value) list = list.filter((t) => t.category === toolsCat.value)
  if (q) {
    list = list.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        (t.title || '').toLowerCase().includes(q) ||
        (t.summary || '').toLowerCase().includes(q)
    )
  }
  return list
})

const toolsByCategory = computed(() => {
  const groups = {}
  for (const t of filteredTools.value) {
    ;(groups[t.category] = groups[t.category] || []).push(t)
  }
  // 按 classifications 顺序
  const out = []
  for (const c of toolsData.value.categories || Object.keys(groups)) {
    if (groups[c]) out.push({ category: c, tools: groups[c] })
  }
  return out
})

function exampleKey(t, ex) {
  return `${t.name}|${ex.args.join(' ')}`
}

async function runExample(t, ex) {
  if (toolRunning.value) return
  if (!t.installed) {
    notify(`${t.name} 未安装，请先按「安装」说明安装`, 'warning')
    return
  }
  const key = exampleKey(t, ex)
  toolRunning.value = key
  toolResult.open = true
  toolResult.title = `${t.name} ${ex.args.join(' ')}`.trim()
  toolResult.cmd = `${t.name} ${ex.args.join(' ')}`.trim()
  toolResult.output = '执行中…'
  toolResult.error = ''
  try {
    const res = await api.runTool(t.name, ex.args)
    toolResult.output = res.output || '（无输出）'
    toolResult.error = res.error || ''
  } catch (e) {
    toolResult.output = ''
    toolResult.error = e.message
  } finally {
    toolRunning.value = null
  }
}

async function copyCmd(text) {
  try {
    await navigator.clipboard.writeText(text)
    notify('已复制', 'success')
  } catch {
    notify('复制失败，请手动选择', 'warning')
  }
}

// ---- 安全扫描 ----
async function loadSecurity() {
  secLoading.value = true
  try {
    secReport.value = await api.securityScan()
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    secLoading.value = false
  }
}
const secSummary = computed(() => {
  const r = secReport.value
  if (!r) return null
  if (r.dangerCount > 0) return { level: 'error', text: `${r.dangerCount} 项高风险，${r.warnCount} 项警告` }
  if (r.warnCount > 0) return { level: 'warning', text: `${r.warnCount} 项需要关注` }
  return { level: 'success', text: '未发现明显风险' }
})
const filteredFindings = computed(() => {
  const list = secReport.value?.findings || []
  if (secFilter.value === 'all') return list
  return list.filter((f) => f.severity === secFilter.value)
})
const sevTag = (s) => ({ danger: 'danger', warn: 'warning', info: 'info', ok: 'success' })[s] || 'info'
const sevText = (s) => ({ danger: '风险', warn: '警告', info: '信息', ok: '正常' })[s] || s

// ---- 日志分析（实时 tail + 关键词搜索） ----
const logLines = ref([]) // { text, n }
const logOffset = ref(0)
const logFileSize = ref(0)
const logKeyword = ref('')
const logLive = ref(true) // 是否实时
const logPaused = ref(false) // 是否暂停（滚动锁定）
const logMatchedTotal = ref(0)
const logReadTotal = ref(0)
const logAutoScroll = ref(true)
const logContainer = ref(null)
let logTimer = null
const LOG_MAX_LINES = 3000

async function loadLogs() {
  try {
    const res = await api.logSources()
    logSources.value = res.sources || []
    if (logSources.value.length && !logSelPath.value) {
      const first = logSources.value.find((s) => s.exists) || logSources.value[0]
      logSelPath.value = first.path
    }
    try { aiStatus.value = await api.aiStatus() } catch {}
    if (logSelPath.value) await resetAndFetch(logSelPath.value)
    startLogTimer()
  } catch (e) {
    notify(e.message, 'error')
  }
}

function stopLogTimer() {
  if (logTimer) { clearInterval(logTimer); logTimer = null }
}
function startLogTimer() {
  stopLogTimer()
  logTimer = setInterval(() => {
    if (logLive.value && logSelPath.value && !logPaused.value) fetchMore()
  }, 2000)
}

// 切换日志/搜索词后，从头（或尾部）重新拉取
async function resetAndFetch(path) {
  logLines.value = []
  logOffset.value = 0
  logMatchedTotal.value = 0
  logReadTotal.value = 0
  logError.value = ''
  await fetchMore(true)
}

async function fetchMore(initial = false) {
  if (!logSelPath.value) return
  try {
    const res = await api.streamLog({
      path: logSelPath.value,
      offset: logOffset.value,
      keyword: logKeyword.value.trim(),
      limit: initial ? 500 : 500,
    })
    if (res.error) {
      logError.value = res.error
      return
    }
    logError.value = ''
    logFileSize.value = res.fileSize
    if (res.rotated) {
      // 文件轮转：清空重来
      logLines.value = []
      logMatchedTotal.value = 0
    }
    logOffset.value = res.offset
    logReadTotal.value += res.read || 0
    logMatchedTotal.value += res.matched || 0
    if (res.lines?.length) {
      const appended = res.lines.map((text, i) => ({ text, n: logLines.value.length + i + 1 }))
      logLines.value = logLines.value.concat(appended)
      if (logLines.value.length > LOG_MAX_LINES) {
        logLines.value = logLines.value.slice(logLines.value.length - LOG_MAX_LINES)
      }
      if (logAutoScroll.value) scrollLogToBottom()
    }
    // 若本次因 maxBytes 未读完，立即继续拉（最多连续几次防阻塞）
    if (res.truncated && initial) {
      await new Promise((r) => setTimeout(r, 50))
      await fetchMore(true)
    }
  } catch (e) {
    logError.value = e.message
  }
}

function scrollLogToBottom() {
  nextTick(() => {
    const el = logContainer.value
    if (el) el.scrollTop = el.scrollHeight
  })
}

function selectLogSource(src) {
  logSelPath.value = src.path
  logPaused.value = false
  resetAndFetch(src.path)
}

function onLogScroll() {
  const el = logContainer.value
  if (!el) return
  // 距底部 > 40px 视为用户离底查看，暂停自动滚动
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40
  logAutoScroll.value = atBottom
}

function togglePause() {
  logPaused.value = !logPaused.value
  if (!logPaused.value) {
    logAutoScroll.value = true
    scrollLogToBottom()
  }
}

function onToggleLive() {
  if (logLive.value) {
    logPaused.value = false
    startLogTimer()
  } else {
    stopLogTimer()
  }
}

// 关键词变化：重置后重新从尾部拉取并过滤
let searchDebounce = null
function onKeywordChange() {
  if (searchDebounce) clearTimeout(searchDebounce)
  searchDebounce = setTimeout(() => {
    logAutoScroll.value = true
    resetAndFetch(logSelPath.value)
  }, 400)
}

function clearKeyword() {
  logKeyword.value = ''
  onKeywordChange()
}

// 关键词高亮
function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}
function highlight(text) {
  const kw = logKeyword.value.trim()
  const safe = escapeHtml(text)
  if (!kw) return safe
  const re = new RegExp('(' + kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'gi')
  return safe.replace(re, '<mark class="log-hl">$1</mark>')
}

onUnmounted(() => stopLogTimer())
async function saveNotifyConfig() {
  notifyDialog.busy = true
  try {
    const res = await api.setNotifyConfig({
      enabled: notifyDialog.enabled,
      webhook: notifyDialog.webhook.trim(),
      notifyScan: notifyDialog.notifyScan,
      notifyRate: notifyDialog.notifyRate,
      intervalSec: Number(notifyDialog.intervalSec) || 300,
      maxPerMinute: Number(notifyDialog.maxPerMinute) || 10,
      mentionAll: notifyDialog.mentionAll,
    })
    notifyStatus.value = res.status || notifyStatus.value
    notify('通知配置已保存', 'success')
    notifyDialog.open = false
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    notifyDialog.busy = false
  }
}
async function loadNotifyPage() {
  try {
    notifyStatus.value = await api.notifyStatus()
    const st = notifyStatus.value || {}
    notifyDialog.enabled = !!st.enabled
    notifyDialog.webhook = ''
    notifyDialog.webhookHint = st.webhookHint || ''
    notifyDialog.configured = !!st.configured
    notifyDialog.notifyScan = st.notifyScan !== false
    notifyDialog.notifyRate = st.notifyRate !== false
    notifyDialog.intervalSec = st.intervalSec || 300
    notifyDialog.maxPerMinute = st.maxPerMinute || 10
    notifyDialog.mentionAll = !!st.mentionAll
  } catch (e) { notify(e.message, 'error') }
}
async function testNotify() {
  notifyDialog.busy = true
  try {
    const res = await api.testNotify()
    if (res.error) notify(res.error, 'error')
    else notify(res.message || '测试消息已发送', 'success')
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    notifyDialog.busy = false
  }
}

function openAIConfig() {
  aiDialog.enabled = !!aiStatus.value.enabled
  aiDialog.baseUrl = aiStatus.value.baseUrl || 'https://api.openai.com/v1'
  aiDialog.model = aiStatus.value.model || ''
  aiDialog.apiKey = ''
  aiDialog.maxTokens = aiStatus.value.maxTokens || 1200
  aiDialog.temperature = aiStatus.value.temperature ?? 0.2
  aiDialog.keyHint = aiStatus.value.keyHint || ''
  aiDialog.hasKey = !!aiStatus.value.hasKey
  aiDialog.open = true
}
async function saveAIConfig() {
  aiDialog.busy = true
  try {
    const res = await api.setAIConfig({
      enabled: aiDialog.enabled,
      baseUrl: aiDialog.baseUrl.trim(),
      model: aiDialog.model.trim(),
      apiKey: aiDialog.apiKey.trim(),
      maxTokens: Number(aiDialog.maxTokens) || 0,
      temperature: Number(aiDialog.temperature) || 0,
    })
    notify(res.message || 'AI 配置已保存', 'success')
    aiDialog.open = false
    try { aiStatus.value = await api.aiStatus() } catch {}
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    aiDialog.busy = false
  }
}

async function runAIAnalysis() {
  if (!aiStatus.value.ready) {
    notify('AI 分析未启用，请联系管理员配置', 'warning')
    return
  }
  if (!logSelPath.value) return
  aiLoading.value = true
  aiResult.value = ''
  try {
    const res = await api.aiAnalyze({ path: logSelPath.value, question: aiQuestion.value })
    if (res.error) notify(res.error, 'error')
    else aiResult.value = res.result || '（无返回）'
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    aiLoading.value = false
  }
}
function openSourceEditor() {
  srcDialog.list = logSources.value.map((s) => ({ name: s.name, path: s.path }))
  srcDialog.open = true
}
function addSourceRow() {
  srcDialog.list.push({ name: '', path: '' })
}
function removeSourceRow(i) {
  srcDialog.list.splice(i, 1)
}
async function saveSources() {
  try {
    const res = await api.setLogSources(srcDialog.list)
    logSources.value = res.sources || []
    srcDialog.open = false
    notify('日志来源已保存', 'success')
  } catch (e) {
    notify(e.message, 'error')
  }
}

async function loadConflicts() {
  conflictsLoading.value = true
  try { conflicts.value = await api.conflicts() } catch (e) { notify(e.message, 'error') }
  finally { conflictsLoading.value = false }
}

/* ================= DNS 配置管理 ================= */
async function loadDNS() {
  dnsLoading.value = true
  try {
    dnsData.value = await api.dnsStatus()
    const c = dnsData.value.config || {}
    dnsNameserversText.value = (c.nameservers || []).join('\n')
    dnsSearchText.value = (c.search || []).join(' ')
    dnsOptionsText.value = (c.options || []).join(' ')
    dnsDomain.value = c.domain || ''
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    dnsLoading.value = false
  }
}
function parseLines(str) {
  return String(str || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
}
async function saveDNS() {
  dnsSaving.value = true
  try {
    const payload = {
      nameservers: parseLines(dnsNameserversText.value),
      search: parseLines(dnsSearchText.value),
      domain: dnsDomain.value.trim(),
      options: parseLines(dnsOptionsText.value),
      force: dnsForce.value,
    }
    const res = await api.saveDNS(payload)
    dnsData.value = res.status
    notify('DNS 配置已保存', 'success')
    return true
  } catch (e) {
    if (e.details && e.details.length) {
      ElMessageBox.alert(e.details.map((d) => '• ' + d).join('\n'), 'DNS 配置校验失败', { type: 'error' })
    } else {
      notify(e.message, 'error')
    }
    return false
  } finally {
    dnsSaving.value = false
  }
}
function resetDNSForm() {
  loadDNS()
}

/* ================= HAProxy 端口转发 ================= */
async function loadHAProxy() {
  hpLoading.value = true
  try {
    hpData.value = await api.haproxyConfig()
    hpCheckResult.value = null
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    hpLoading.value = false
  }
}
async function saveHAProxy() {
  hpSaving.value = true
  try {
    const res = await api.saveHAProxyConfig(hpData.value.config)
    hpData.value.config = res.config
    notify('端口转发配置已保存', 'success')
    return true
  } catch (e) {
    if (e.details && e.details.length) {
      ElMessageBox.alert(e.details.map((d) => '• ' + d).join('\n'), 'HAProxy 配置校验失败', { type: 'error' })
    } else {
      notify(e.message, 'error')
    }
    // 校验失败（如用户框误填/未成对）：重新拉取最后一次成功保存的配置，避免本地脏数据且无法保存
    try { hpData.value = await api.haproxyConfig() } catch {}
    return false
  } finally {
    hpSaving.value = false
  }
}
async function previewHAProxy() {
  try {
    const res = await api.haproxyPreview()
    hpPreviewText.value = res.config || ''
    hpPreviewOpen.value = true
  } catch (e) { notify(e.message, 'error') }
}
async function checkHAProxy() {
  hpChecking.value = true
  hpCheckResult.value = null
  try {
    hpCheckResult.value = await api.haproxyCheck()
    if (hpCheckResult.value.ok) notify('检查通过：' + (hpCheckResult.value.message || ''), 'success')
    else notify('检查失败：' + (hpCheckResult.value.error || ''), 'error')
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    hpChecking.value = false
  }
}
async function applyHAProxy() {
  try {
    await ElMessageBox.confirm(
      '将把当前规则写入 ' + (hpData.value.cfgFile || '/etc/haproxy/haproxy.cfg') + ' 并重载 HAProxy。请确认配置已保存且检查通过。',
      '应用端口转发配置', { type: 'warning', confirmButtonText: '应用并重载', cancelButtonText: '取消' })
  } catch { return }
  hpApplying.value = true
  try {
    const res = await api.haproxyApply()
    notify(res.message || '已应用', 'success')
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    hpApplying.value = false
  }
}
function newHashRule() {
  Object.assign(hpDialog, {
    open: true, editing: -1, name: '', note: '', listenAddr: '', listenPort: 80, mode: 'tcp',
    backendsText: '', balance: 'roundrobin', check: false, checkPath: '/', enabled: true,
  })
}
function editHashRule(i) {
  const r = hpData.value.config.rules[i]
  Object.assign(hpDialog, {
    open: true, editing: i,
    name: r.name || '', note: r.note || '', listenAddr: r.listenAddr || '',
    listenPort: r.listenPort || 80, mode: r.mode || 'tcp',
    backendsText: (r.backends || []).join('\n'),
    balance: r.balance || 'roundrobin', check: !!r.check,
    checkPath: r.checkPath || '/', enabled: r.enabled !== false,
  })
}
function saveHashRule() {
  const port = parseInt(hpDialog.listenPort, 10)
  if (!hpDialog.name.trim()) { notify('请填写规则名', 'warning'); return }
  if (!Number.isInteger(port) || port < 1 || port > 65535) { notify('监听端口非法', 'warning'); return }
  const backends = hpDialog.backendsText.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
  if (!backends.length) { notify('至少填写一个后端（host:port）', 'warning'); return }
  const rule = {
    name: hpDialog.name.trim(), note: hpDialog.note.trim(),
    listenAddr: hpDialog.listenAddr.trim(), listenPort: port,
    mode: hpDialog.mode, backends, balance: hpDialog.balance,
    check: hpDialog.check, checkPath: hpDialog.mode === 'http' ? (hpDialog.checkPath || '/') : '',
    enabled: hpDialog.enabled,
  }
  if (hpDialog.editing >= 0) hpData.value.config.rules.splice(hpDialog.editing, 1, rule)
  else hpData.value.config.rules.push(rule)
  hpDialog.open = false
  saveHAProxy()
}
async function deleteHashRule(i) {
  const r = hpData.value.config.rules[i]
  try {
    await ElMessageBox.confirm('确认删除规则「' + (r.name || '未命名') + '」？', '删除规则', { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
  } catch { return }
  hpData.value.config.rules.splice(i, 1)
  saveHAProxy()
}
async function toggleHashRule(i) {
  const r = hpData.value.config.rules[i]
  r.enabled = !r.enabled
  saveHAProxy()
}

/* ================= 应用规则 ================= */
async function confirmApply() {
  try {
    await ElMessageBox.confirm(
      '将执行 new.sh 重新加载 INPUT/OUTPUT DROP 策略。请确保当前管理端口已加入白名单或开放端口，否则可能断开连接。应用前会自动备份。',
      '应用防火墙规则',
      { type: 'warning', confirmButtonText: '确认应用', cancelButtonText: '取消' }
    )
  } catch { return }
  try {
    const res = await api.apply(meta.value?.mode)
    notify(res.message || '已提交执行', 'success')
    loadStats()
  } catch (e) {
    notify(e.message, 'error')
  }
}

/* ================= 备份 ================= */
async function makeBackup() {
  try {
    await api.createBackup('手动备份', true)
    notify('备份已创建（含运行时规则快照）', 'success')
    loadBackups()
  } catch (e) { notify(e.message, 'error') }
}
async function viewFile(b, name) {
  fileViewer.open = true
  fileViewer.title = `${b.id} / ${name}`
  fileViewer.content = ''
  fileViewer.loading = true
  try {
    const res = await api.viewBackupFile(b.id, name)
    fileViewer.content = res.content
  } catch (e) {
    fileViewer.content = `读取失败: ${e.message}`
  } finally {
    fileViewer.loading = false
  }
}
async function restoreBackup(b) {
  try {
    await ElMessageBox.confirm(
      `将用备份 ${b.id} 覆盖当前配置与脚本（不会执行）。恢复前会自动备份当前状态。`,
      '恢复备份',
      { type: 'warning', confirmButtonText: '恢复', cancelButtonText: '取消' }
    )
  } catch { return }
  try {
    await api.restoreBackup(b.id)
    config.value = await api.getConfig()
    dirty.value = false
    notify('已恢复', 'success')
    loadBackups()
  } catch (e) { notify(e.message, 'error') }
}
async function applyBackup(b) {
  try {
    await ElMessageBox.confirm(
      `将先把备份 ${b.id} 写回，然后立即执行 new.sh 重新加载规则。这会断开不符合新规则的连接，请确认管理端口已放行。`,
      '恢复并应用备份',
      { type: 'warning', confirmButtonText: '恢复并应用', cancelButtonText: '取消' }
    )
  } catch { return }
  try {
    const res = await api.applyBackup(b.id)
    notify(res.message || '已恢复并应用', 'success')
    config.value = await api.getConfig()
    dirty.value = false
    loadBackups()
    loadStats()
  } catch (e) { notify(e.message, 'error') }
}
async function deleteBackup(b) {
  try {
    await ElMessageBox.confirm(`确认删除备份 ${b.id}？此操作不可撤销。`, '删除备份', {
      type: 'error', confirmButtonText: '删除', cancelButtonText: '取消',
    })
  } catch { return }
  try {
    await api.deleteBackup(b.id)
    notify('已删除', 'success')
    loadBackups()
  } catch (e) { notify(e.message, 'error') }
}
async function download(b) {
  try {
    await downloadBackup(b.id, `firewall-backup-${b.id}.zip`)
  } catch (e) { notify(e.message, 'error') }
}
function viewableFiles(b) {
  return (b.files || []).filter((f) => /\.(json|sh|txt)$/.test(f))
}

/* ================= 白名单分组（选项卡 + 弹窗编辑） ================= */
const wlActive = ref('') // 当前选中的白名单分组名（tab name）
const wlDialog = reactive({ open: false, mode: 'create', index: -1, group: { name: '', note: '', entries: [] } })

const whitelistTotal = computed(() =>
  (config.value?.whitelist || []).reduce((n, g) => n + (g.entries?.length || 0), 0)
)

function syncWlActive() {
  const groups = config.value?.whitelist || []
  if (!groups.length) { wlActive.value = ''; return }
  if (!groups.some((g) => g.name === wlActive.value)) wlActive.value = groups[0].name
}

function openCreateGroup() {
  wlDialog.mode = 'create'
  wlDialog.index = -1
  wlDialog.group = { name: '', note: '', entries: [] }
  wlDialog.open = true
}
function openEditGroup(g, i) {
  wlDialog.mode = 'edit'
  wlDialog.index = i
  // 深拷贝，取消时不影响原数据
  wlDialog.group = JSON.parse(JSON.stringify(g))
  wlDialog.open = true
}
function saveGroup() {
  const g = wlDialog.group
  const name = (g.name || '').trim()
  if (!name) { notify('请填写分组名称', 'warning'); return }
  g.name = name
  const dup = (config.value.whitelist || []).some((x, i) => x.name === name && i !== wlDialog.index)
  if (dup) { notify(`分组名称「${name}」已存在，请换一个名称`, 'warning'); return }
  if (wlDialog.mode === 'create') {
    config.value.whitelist.push(g)
    wlActive.value = g.name
  } else {
    const old = config.value.whitelist[wlDialog.index]
    const oldName = old.name
    config.value.whitelist.splice(wlDialog.index, 1, g)
    if (wlActive.value === oldName) wlActive.value = g.name
  }
  wlDialog.open = false
  markDirty()
}
async function removeGroup(i) {
  const g = config.value.whitelist[i]
  try {
    await ElMessageBox.confirm(
      `确认删除分组「${g.name || '未命名'}」及其 ${g.entries?.length || 0} 个 IP？`,
      '删除分组',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' }
    )
  } catch { return }
  config.value.whitelist.splice(i, 1)
  syncWlActive()
  markDirty()
}

/* ================= 配置项操作 ================= */

function addRateGroup() {
  config.value.rateLimit.push({
    name: `规则 ${config.value.rateLimit.length + 1}`,
    note: '', ports: [], seconds: 60, hitcount: 100,
  })
  markDirty()
}
function removeRateGroup(i) {
  config.value.rateLimit.splice(i, 1)
  markDirty()
}
function addPortLimit() {
  config.value.portLimits.push({ ports: [], limit: '10/minute', burst: 20 })
  markDirty()
}
function removePortLimit(i) {
  config.value.portLimits.splice(i, 1)
  markDirty()
}
function addScannerRule() {
  config.value.scanner.rules.push({
    name: `规则 ${config.value.scanner.rules.length + 1}`,
    note: '', ports: [], denySeconds: 7200, portScanMax: 10,
  })
  markDirty()
}
function removeScannerRule(i) {
  config.value.scanner.rules.splice(i, 1)
  markDirty()
}

/* ================= 账号 ================= */
function openAccount() {
  account.open = true
  account.username = session.value.username
  account.oldPassword = ''
  account.newPassword = ''
}
async function submitAccount() {
  account.busy = true
  try {
    const res = await api.updateAccount({
      username: account.username.trim(),
      oldPassword: account.oldPassword,
      newPassword: account.newPassword,
    })
    notify(res.message || '账号已更新', 'success')
    account.open = false
    session.value = { loggedIn: false }
    config.value = null
  } catch (e) {
    notify(e.message, 'error')
  } finally {
    account.busy = false
  }
}

/* ================= 计算属性 ================= */
const filteredMembers = computed(() => {
  const q = ipsetFilter.value.trim().toLowerCase()
  if (!q) return ipsetMembers.value
  return ipsetMembers.value.filter((m) => m.value.toLowerCase().includes(q))
})

const conflictSummary = computed(() => {
  const c = conflicts.value
  if (!c) return { level: 'info', text: '未检测' }
  if (c.dangerCount > 0) return { level: 'error', text: `发现 ${c.dangerCount} 项严重冲突` }
  if (c.warnCount > 0) return { level: 'warning', text: `发现 ${c.warnCount} 项潜在冲突` }
  return { level: 'success', text: '未发现明显冲突' }
})

const statusText = computed(() => {
  if (!status.value) return ''
  return status.value.available ? '规则快照已获取' : `不可用: ${status.value.error}`
})

onMounted(async () => {
  await checkSession()
  if (session.value.loggedIn) loadAll()
})
</script>

<template>
  <el-config-provider :locale="zhCn">
  <!-- 未登录 -->
  <LoginView v-if="authReady && !session.loggedIn" @logged-in="onLoggedIn" />

  <!-- 已登录 -->
  <el-container v-else-if="session.loggedIn" class="layout" :class="{ mobile: isMobile }">
    <!-- 移动端遮罩 -->
    <div v-if="isMobile && mobileDrawer" class="drawer-mask" @click="mobileDrawer = false"></div>

    <!-- 侧栏（移动端为抽屉） -->
    <el-aside
      :width="isMobile ? '224px' : sidebarCollapsed ? '64px' : '224px'"
      class="sidebar"
      :class="{ 'mobile-drawer': isMobile, 'drawer-open': mobileDrawer }"
    >
      <div class="brand" :class="{ mini: collapsed }">
        <span class="logo">◈</span>
        <div v-show="!collapsed" class="brand-text">
          <div class="brand-name">防火墙管理</div>
          <div class="brand-ver">v{{ meta?.version || '—' }}</div>
        </div>
      </div>

      <el-menu
        :default-active="page"
        :collapse="collapsed"
        :collapse-transition="false"
        class="nav-menu"
        @select="onMenuSelect"
      >
        <el-menu-item v-for="n in NAV" :key="n.key" :index="n.key">
          <el-icon><component :is="n.icon" /></el-icon>
          <template #title>{{ n.label }}</template>
        </el-menu-item>
      </el-menu>

      <div class="sidebar-foot">
        <div v-if="!collapsed" class="user-line">
          <el-avatar :size="26" class="avatar">{{ (session.username || '?')[0].toUpperCase() }}</el-avatar>
          <span class="user-name">{{ session.username }}</span>
        </div>
        <div class="foot-actions">
          <el-tooltip content="账号设置" placement="top">
            <el-button text circle @click="openAccount"><el-icon><User /></el-icon></el-button>
          </el-tooltip>
          <el-tooltip content="退出登录" placement="top">
            <el-button text circle @click="logout"><el-icon><SwitchButton /></el-icon></el-button>
          </el-tooltip>
          <el-tooltip v-if="!isMobile" :content="collapsed ? '展开菜单' : '收起菜单'" placement="top">
            <el-button text circle @click="sidebarCollapsed = !sidebarCollapsed">
              <el-icon><Expand v-if="collapsed" /><Fold v-else /></el-icon>
            </el-button>
          </el-tooltip>
        </div>
      </div>
    </el-aside>

    <el-container class="main-container">
      <!-- 顶栏 -->
      <el-header class="topbar" height="60px">
        <div class="title-wrap">
          <el-button v-if="isMobile" text circle class="hamburger" @click="mobileDrawer = true">
            <el-icon :size="20"><Expand /></el-icon>
          </el-button>
          <h1 class="page-title">{{ currentNav.label }}</h1>
          <el-tag v-if="dirty" type="warning" effect="dark" size="small" round>未保存</el-tag>
        </div>
        <div class="topbar-actions">
          <el-tag v-if="meta" :type="meta.isRoot ? 'success' : 'info'" effect="plain" size="small">
            {{ meta.isRoot ? 'root' : '非 root' }}
          </el-tag>
          <el-tooltip :content="'主题: ' + themeLabel" placement="bottom">
            <el-button text circle @click="cycleTheme">
              <el-icon :size="18"><component :is="themeIcon" /></el-icon>
            </el-button>
          </el-tooltip>
          <el-button type="primary" :disabled="!meta?.isRoot" @click="confirmApply">
            <el-icon><VideoPlay /></el-icon>&nbsp;应用规则
          </el-button>
        </div>
      </el-header>

      <!-- 内容 -->
      <el-main class="page-main" v-loading="loading">
        <!-- 总览 -->
        <div v-if="page === 'dashboard'" class="page">
          <el-row :gutter="16" class="stat-row">
            <el-col :xs="12" :sm="6">
              <el-card shadow="never" class="stat-card">
                <div class="stat-label">当前封禁 IP</div>
                <div class="stat-value">{{ stats?.banCount ?? '—' }}</div>
                <div class="stat-sub">
                  高频 {{ stats?.banByReason?.['高频访问'] || 0 }} · 扫描 {{ stats?.banByReason?.['端口扫描'] || 0 }}
                </div>
              </el-card>
            </el-col>
            <el-col :xs="12" :sm="6">
              <el-card shadow="never" class="stat-card">
                <div class="stat-label">累计入站流量</div>
                <div class="stat-value small">{{ stats ? formatBytes(stats.rxBytes) : '—' }}</div>
                <div class="stat-sub">出站 {{ stats ? formatBytes(stats.txBytes) : '—' }}</div>
              </el-card>
            </el-col>
            <el-col :xs="12" :sm="6">
              <el-card shadow="never" class="stat-card">
                <div class="stat-label">白名单</div>
                <div class="stat-value">{{ stats?.whitelistIPs ?? '—' }}</div>
                <div class="stat-sub">{{ stats?.whitelistGroups || 0 }} 个分组</div>
              </el-card>
            </el-col>
            <el-col :xs="12" :sm="6">
              <el-card shadow="never" class="stat-card">
                <div class="stat-label">开放端口</div>
                <div class="stat-value">{{ stats?.openTCP ?? '—' }}</div>
                <div class="stat-sub">UDP {{ stats?.openUDP || 0 }} 个</div>
              </el-card>
            </el-col>
          </el-row>

          <!-- 规则日志统计（关闭规则命中日志时不展示） -->
          <el-card shadow="never" v-if="stats?.ruleLog && !config?.ruleLogDisabled">
            <template #header>
              <div class="card-header">
                <span>规则日志统计</span>
                <div class="head-actions">
                  <el-radio-group :model-value="dashRange" size="small" @update:model-value="selectDashRange">
                    <el-radio-button v-for="o in dashRangeOpts" :key="o.key" :label="o.key">{{ o.label }}</el-radio-button>
                  </el-radio-group>
                  <el-button text size="small" @click="onMenuSelect('rulelogs')">查看日志</el-button>
                </div>
              </div>
              <div v-if="dashRange === 'custom'" class="rlsum-custom-range">
                <el-date-picker
                  v-model="dashFrom"
                  type="datetime"
                  size="small"
                  placeholder="开始时间"
                  class="rulelog-dt"
                  @change="onDashCustomChange"
                />
                <span class="muted small">至</span>
                <el-date-picker
                  v-model="dashTo"
                  type="datetime"
                  size="small"
                  placeholder="结束时间"
                  class="rulelog-dt"
                  @change="onDashCustomChange"
                />
                <span class="muted small" v-if="dashFrom && dashTo && new Date(dashTo) <= new Date(dashFrom)">结束时间需晚于开始时间</span>
              </div>
            </template>
            <template v-if="stats.ruleLog.available">
              <div class="rlsum-total">
                共 <b class="mono">{{ stats.ruleLog.total }}</b> 条命中
                <span v-if="!stats.ruleLog.total" class="muted">（暂无命中，或内核日志无 FWUI 记录）</span>
              </div>
              <el-row :gutter="12" class="rlsum-kinds">
                <el-col v-for="(label, key) in (stats.ruleLog.kinds || {})" :key="key" :xs="12" :sm="8" :md="4">
                  <div class="rlsum-kind">
                    <span class="rlsum-kind-dot" :class="'k-' + key"></span>
                    <span class="rlsum-kind-label">{{ label }}</span>
                    <span class="rlsum-kind-num mono">{{ stats.ruleLog.counts?.[key] || 0 }}</span>
                  </div>
                </el-col>
              </el-row>
              <el-row :gutter="16" class="rlsum-lists">
                <el-col :xs="24" :md="12">
                  <div class="rlsum-sub">来源 IP Top</div>
                  <div v-if="stats.ruleLog.topSources?.length" class="rlsum-bars">
                    <div v-for="it in stats.ruleLog.topSources" :key="it.name" class="rlsum-bar-row">
                      <span class="mono rlsum-bar-name">{{ it.name }}</span>
                      <div class="rlsum-bar-track"><div class="rlsum-bar" :style="{ width: barWidth(it.count, stats.ruleLog.topSources) + '%' }"></div></div>
                      <span class="mono rlsum-bar-num">{{ it.count }}</span>
                    </div>
                  </div>
                  <span v-else class="muted small">暂无数据</span>
                </el-col>
                <el-col :xs="24" :md="12">
                  <div class="rlsum-sub">目的端口 Top</div>
                  <div v-if="stats.ruleLog.topPorts?.length" class="rlsum-bars">
                    <div v-for="it in stats.ruleLog.topPorts" :key="it.name" class="rlsum-bar-row">
                      <span class="mono rlsum-bar-name">{{ it.name }}</span>
                      <div class="rlsum-bar-track"><div class="rlsum-bar port" :style="{ width: barWidth(it.count, stats.ruleLog.topPorts) + '%' }"></div></div>
                      <span class="mono rlsum-bar-num">{{ it.count }}</span>
                    </div>
                  </div>
                  <span v-else class="muted small">暂无数据</span>
                </el-col>
              </el-row>
              <div v-if="stats.ruleLog.byHour?.length" class="rlsum-hour">
                <div class="rlsum-hour-head">
                  <span class="rlsum-sub" style="margin-bottom:0">{{ dashDistTitle }}</span>
                  <div class="rlsum-hour-filter">
                    <el-button
                      v-for="k in dashHourKinds"
                      :key="k.key"
                      size="small"
                      :type="dashHourKind === k.key ? 'primary' : 'default'"
                      @click="dashHourKind = k.key"
                    >{{ k.label }}</el-button>
                  </div>
                </div>
                <div v-if="dashLine" class="rlsum-line-wrap" :class="'k-' + dashHourKind">
                  <div class="rlsum-line-yaxis">
                    <span v-for="t in dashLine.yTicks" :key="t.v" :style="{ top: t.y + '%' }">{{ t.v }}</span>
                  </div>
                  <div class="rlsum-line-plot" @mouseleave="dashHover = -1">
                    <svg class="rlsum-line" viewBox="0 0 100 100" preserveAspectRatio="none" role="img" :aria-label="dashDistTitle + '规则日志折线图'">
                      <line v-for="t in dashLine.yTicks" :key="'g' + t.v" x1="0" x2="100" :y1="t.y" :y2="t.y" class="rlsum-grid" />
                      <polygon :points="dashLine.areaPoints" class="rlsum-area" />
                      <polyline :points="dashLine.linePoints" class="rlsum-poly" vector-effect="non-scaling-stroke" />
                    </svg>
                    <span
                      v-for="(p, i) in dashLine.dots"
                      :key="'dot' + i"
                      class="rlsum-dot"
                      :class="{ zero: !p.count, active: dashHover === i }"
                      :style="{ left: p.x + '%', top: p.y + '%' }"
                      @mouseenter="dashHover = i"
                      @click="dashHover = i"
                    ></span>
                    <!-- 每个点的悬停热区（覆盖整个列高，便于命中） -->
                    <span
                      v-for="(p, i) in dashLine.dots"
                      :key="'hit' + i"
                      class="rlsum-hit"
                      :style="{ left: p.x + '%' }"
                      @mouseenter="dashHover = i"
                    ></span>
                    <div
                      v-if="dashTip"
                      class="rlsum-tip"
                      :class="{ flipx: dashTip.flipX, flipy: dashTip.flipY }"
                      :style="{ left: dashTip.x + '%', top: dashTip.y + '%' }"
                    >
                      <div class="rlsum-tip-head">
                        <span class="mono">{{ dashTip.name }}</span>
                        <span class="rlsum-tip-total">{{ dashTip.count }} 条</span>
                      </div>
                      <div v-if="dashTip.breakdown.length" class="rlsum-tip-rows">
                        <div v-for="b in dashTip.breakdown" :key="b.key" class="rlsum-tip-row">
                          <span class="rlsum-kind-dot" :class="'k-' + b.key"></span>
                          <span class="rlsum-tip-label">{{ b.label }}</span>
                          <span class="mono rlsum-tip-count">{{ b.count }}</span>
                        </div>
                      </div>
                      <div v-else class="rlsum-tip-empty">该时段无命中</div>
                    </div>
                    <span
                      v-if="dashLine.peak && dashHover < 0"
                      class="rlsum-peak"
                      :style="{ left: dashLine.peak.x + '%', top: dashLine.peak.y + '%' }"
                    >{{ dashLine.peak.count }}</span>
                    <div class="rlsum-line-xaxis">
                      <span
                        v-for="(p, i) in dashLine.dots"
                        :key="'x' + i"
                        :style="{ left: p.x + '%' }"
                      >{{ p.label }}</span>
                    </div>
                  </div>
                </div>
              </div>
            </template>
            <el-alert v-else type="info" :closable="false" show-icon
              title="未找到内核日志（/var/log/messages 等），无法统计规则日志。" />
          </el-card>

          <el-row :gutter="16">
            <el-col :xs="24" :lg="12">
              <el-card shadow="never">
                <template #header>
                  <div class="card-header">
                    <span>网卡流量</span>
                    <el-button text size="small" @click="loadStats"><el-icon><Refresh /></el-icon></el-button>
                  </div>
                </template>
                <el-alert
                  v-if="stats && !stats.trafficAvailable"
                  :title="'不可用: ' + stats.trafficError"
                  type="info"
                  :closable="false"
                  show-icon
                />
                <el-table v-else :data="stats?.traffic || []" size="small" empty-text="无数据">
                  <el-table-column prop="iface" label="接口" width="120">
                    <template #default="{ row }"><span class="mono">{{ row.iface }}</span></template>
                  </el-table-column>
                  <el-table-column label="接收">
                    <template #default="{ row }"><span class="mono">{{ formatBytes(row.rxBytes) }}</span></template>
                  </el-table-column>
                  <el-table-column label="发送">
                    <template #default="{ row }"><span class="mono">{{ formatBytes(row.txBytes) }}</span></template>
                  </el-table-column>
                </el-table>
              </el-card>
            </el-col>
            <el-col :xs="24" :lg="12">
              <el-card shadow="never">
                <template #header><div class="card-header"><span>运行概览</span></div></template>
                <el-descriptions :column="1" border size="small">
                  <el-descriptions-item label="运行时长">{{ formatDuration(stats?.uptimeSec) }}</el-descriptions-item>
                  <el-descriptions-item label="应用模式"><span class="mono">{{ stats?.mode }}</span></el-descriptions-item>
                  <el-descriptions-item label="高频规则组">{{ stats?.rateGroups }}</el-descriptions-item>
                  <el-descriptions-item label="扫描规则">{{ stats?.scannerRules }}</el-descriptions-item>
                  <el-descriptions-item label="脚本路径"><span class="mono small">{{ stats?.script }}</span></el-descriptions-item>
                </el-descriptions>
              </el-card>
            </el-col>
          </el-row>

          <el-card shadow="never">
            <template #header>
              <div class="card-header">
                <span>最近封禁</span>
                <el-button text size="small" @click="onMenuSelect('bans')">查看全部</el-button>
              </div>
            </template>
            <div class="ban-chips">
              <el-tag
                v-for="b in (banData.bans || []).slice(0, 12)"
                :key="b.set + b.ip"
                type="danger"
                effect="plain"
                class="ban-chip"
              >
                {{ b.ip }} <span class="chip-reason">{{ b.reason }}</span>
              </el-tag>
              <span v-if="!banData.bans?.length" class="muted">暂无封禁</span>
            </div>
          </el-card>

          <el-card v-if="conflicts" shadow="never">
            <template #header>
              <div class="card-header">
                <span>防火墙共存检测</span>
                <el-button text size="small" @click="onMenuSelect('conflicts')">详情</el-button>
              </div>
            </template>
            <el-alert :title="conflictSummary.text" :type="conflictSummary.level" :closable="false" show-icon />
          </el-card>
        </div>

        <!-- 配置 -->
        <div v-else-if="page === 'config' && config" class="page">
          <el-tabs v-model="subTab" class="config-tabs">
            <!-- 白名单 -->
            <el-tab-pane name="whitelist">
              <template #label>
                白名单
                <span v-if="whitelistTotal" class="tab-count">{{ whitelistTotal }}</span>
              </template>
              <div class="toolbar">
                <span class="hint">白名单 IP 不受端口限制，直接 ACCEPT。每个分组为一个选项卡。</span>
                <el-button type="primary" @click="openCreateGroup">
                  <el-icon><Plus /></el-icon>&nbsp;新增分组
                </el-button>
              </div>

              <el-empty
                v-if="!config.whitelist.length"
                description="暂无分组，点击「新增分组」开始"
              />

              <el-tabs v-else v-model="wlActive" class="wl-tabs" type="border-card">
                <el-tab-pane
                  v-for="(g, i) in config.whitelist"
                  :key="g.name + i"
                  :name="g.name"
                >
                  <template #label>
                    <span class="wl-tab-label">
                      {{ g.name || '未命名' }}
                      <el-badge :value="g.entries.length" :max="999" type="primary" class="wl-badge" />
                    </span>
                  </template>

                  <div class="wl-head">
                    <div class="wl-head-info">
                      <div class="wl-head-name">
                        {{ g.name || '未命名分组' }}
                        <el-tag size="small" effect="plain" round>{{ g.entries.length }} 个 IP</el-tag>
                      </div>
                      <div class="wl-head-note">{{ g.note || '（无分组备注）' }}</div>
                    </div>
                    <div class="wl-head-actions">
                      <el-button size="small" @click="openEditGroup(g, i)">
                        <el-icon><Edit /></el-icon>&nbsp;编辑
                      </el-button>
                      <el-button size="small" type="danger" plain @click="removeGroup(i)">
                        <el-icon><Delete /></el-icon>&nbsp;删除
                      </el-button>
                    </div>
                  </div>

                  <el-table :data="g.entries" size="small" empty-text="该分组暂无 IP">
                    <el-table-column label="IP / CIDR" width="240">
                      <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
                    </el-table-column>
                    <el-table-column label="备注">
                      <template #default="{ row }">
                        <span class="muted">{{ row.note || '—' }}</span>
                      </template>
                    </el-table-column>
                  </el-table>
                </el-tab-pane>
              </el-tabs>

              <WhitelistGroupDialog
                v-model:visible="wlDialog.open"
                :mode="wlDialog.mode"
                :group="wlDialog.group"
                @save="saveGroup"
              />
            </el-tab-pane>

            <!-- 高频拉黑 -->
            <el-tab-pane label="高频拉黑" name="ratelimit">
              <div class="toolbar">
                <span class="hint">每组独立端口与阈值，超限加入黑名单。</span>
                <el-button type="primary" @click="addRateGroup">
                  <el-icon><Plus /></el-icon>&nbsp;新增规则组
                </el-button>
              </div>
              <el-card v-for="(g, i) in config.rateLimit" :key="i" shadow="never" class="rule-card">
                <template #header>
                  <div class="rule-head">
                    <div class="rule-title">
                      <el-input v-model="g.name" placeholder="规则名" class="name-input" @input="markDirty" />
                      <el-input v-model="g.note" placeholder="备注" @input="markDirty" />
                    </div>
                    <el-button type="danger" plain size="small" @click="removeRateGroup(i)">删除</el-button>
                  </div>
                </template>
                <el-row :gutter="14">
                  <el-col :xs="24" :sm="12" :md="8">
                    <label class="field-label">受限端口</label>
                    <PortInput v-model="g.ports" @update:model-value="markDirty" />
                  </el-col>
                  <el-col :xs="12" :sm="6" :md="4">
                    <label class="field-label">时间窗口（秒）</label>
                    <el-input-number v-model="g.seconds" :min="1" controls-position="right" style="width: 100%" @change="markDirty" />
                  </el-col>
                  <el-col :xs="12" :sm="6" :md="4">
                    <label class="field-label">命中阈值</label>
                    <el-input-number v-model="g.hitcount" :min="1" controls-position="right" style="width: 100%" @change="markDirty" />
                  </el-col>
                </el-row>
              </el-card>
              <el-empty v-if="!config.rateLimit.length" description="暂无规则组" />
            </el-tab-pane>

            <!-- 端口限速 -->
            <el-tab-pane label="端口限速" name="portlimit">
              <el-card shadow="never">
                <template #header>
                  <div class="card-header">
                    <span>端口限速 (limit)</span>
                    <el-button size="small" @click="addPortLimit">
                      <el-icon><Plus /></el-icon>&nbsp;新增规则
                    </el-button>
                  </div>
                </template>
                <el-table :data="config.portLimits" empty-text="暂无规则">
                  <el-table-column label="端口">
                    <template #default="{ row }">
                      <PortInput v-model="row.ports" @update:model-value="markDirty" />
                    </template>
                  </el-table-column>
                  <el-table-column label="速率" width="240">
                    <template #default="{ row }">
                      <LimitInput v-model="row.limit" @update:model-value="markDirty" />
                    </template>
                  </el-table-column>
                  <el-table-column label="突发" width="150">
                    <template #default="{ row }">
                      <el-input-number v-model="row.burst" :min="0" controls-position="right" style="width: 100%" @change="markDirty" />
                    </template>
                  </el-table-column>
                  <el-table-column width="90" align="right">
                    <template #default="{ $index }">
                      <el-button type="danger" plain size="small" @click="removePortLimit($index)">删除</el-button>
                    </template>
                  </el-table-column>
                </el-table>
              </el-card>
            </el-tab-pane>

            <!-- 连接数 / ICMP -->
            <el-tab-pane label="连接数 / ICMP" name="conn">
              <el-card shadow="never">
                <template #header><div class="card-header"><span>连接数限制 / ICMP</span></div></template>
                <el-row :gutter="14">
                  <el-col :xs="24" :sm="8">
                    <label class="field-label">单 IP 新建连接上限（0=禁用）</label>
                    <el-input-number v-model="config.connLimit.synAbove" :min="0" controls-position="right" style="width: 100%" @change="markDirty" />
                  </el-col>
                  <el-col :xs="24" :sm="8">
                    <label class="field-label">SYN+ACK 连接上限（0=禁用）</label>
                    <el-input-number v-model="config.connLimit.synAckAbove" :min="0" controls-position="right" style="width: 100%" @change="markDirty" />
                  </el-col>
                  <el-col :xs="24" :sm="8">
                    <label class="field-label">ICMP echo 速率（留空=不限）</label>
                    <el-input v-model="config.icmp.echoRate" placeholder="1/sec" @input="markDirty" />
                  </el-col>
                </el-row>
              </el-card>
            </el-tab-pane>

            <!-- 端口扫描 -->
            <el-tab-pane label="端口扫描" name="scanner">
              <div class="toolbar">
                <span class="hint">可针对不同端口设置不同封禁条件；端口留空表示所有未开放端口。</span>
                <el-button type="primary" @click="addScannerRule">
                  <el-icon><Plus /></el-icon>&nbsp;新增扫描规则
                </el-button>
              </div>
              <el-card shadow="never" class="rule-card">
                <template #header><div class="card-header"><span>视为开放的端口 (pubportset)</span></div></template>
                <PortInput v-model="config.scanner.pubPorts" @update:model-value="markDirty" />
              </el-card>
              <el-card v-for="(r, i) in config.scanner.rules" :key="i" shadow="never" class="rule-card">
                <template #header>
                  <div class="rule-head">
                    <div class="rule-title">
                      <el-input v-model="r.name" placeholder="规则名" class="name-input" @input="markDirty" />
                      <el-input v-model="r.note" placeholder="备注" @input="markDirty" />
                    </div>
                    <el-button type="danger" plain size="small" @click="removeScannerRule(i)">删除</el-button>
                  </div>
                </template>
                <el-row :gutter="14">
                  <el-col :xs="24" :sm="12" :md="10">
                    <label class="field-label">侦测端口（空=所有未开放端口）</label>
                    <PortInput v-model="r.ports" @update:model-value="markDirty" />
                  </el-col>
                  <el-col :xs="12" :sm="6" :md="4">
                    <label class="field-label">封禁时长（秒）</label>
                    <el-input-number v-model="r.denySeconds" :min="1" controls-position="right" style="width: 100%" @change="markDirty" />
                  </el-col>
                  <el-col :xs="12" :sm="6" :md="4">
                    <label class="field-label">最大扫描次数</label>
                    <el-input-number v-model="r.portScanMax" :min="1" controls-position="right" style="width: 100%" @change="markDirty" />
                  </el-col>
                </el-row>
              </el-card>
              <el-empty v-if="!config.scanner.rules.length" description="暂无扫描规则" />
            </el-tab-pane>

            <!-- 开放端口 -->
            <el-tab-pane label="开放端口" name="open">
              <el-card shadow="never">
                <template #header>
                  <div class="card-header">
                    <span>开放端口</span>
                    <span class="hint">支持逐行、空格或逗号分隔，可大量粘贴</span>
                  </div>
                </template>
                <OpenPortsEditor
                  :tcp="config.openPorts.tcp"
                  :udp="config.openPorts.udp"
                  @update="(v) => { config.openPorts.tcp = v.tcp; config.openPorts.udp = v.udp }"
                  @change="markDirty"
                />
              </el-card>
            </el-tab-pane>
          
            <!-- 设置：日志开关 -->
            <el-tab-pane label="设置" name="settings">
              <el-card shadow="never" class="rule-card">
                <template #header><div class="card-header"><span>规则日志</span></div></template>
                <div class="rulog-toggle">
                  <el-switch
                    :model-value="!config.ruleLogDisabled"
                    active-text="启用规则命中日志"
                    inactive-text="关闭（不渲染 LOG 规则）"
                    @update:model-value="(v) => { config.ruleLogDisabled = !v; markDirty() }"
                  />
                  <p class="hint" style="margin:10px 0 0 0; width:100%">
                    关闭后 new.sh 不再生成各策略的 LOG 规则，规则日志页将无新数据（已有日志仍在）。修改需「保存并生成 new.sh」并「应用规则」后生效。
                  </p>
                </div>
              </el-card>
              <el-card shadow="never" class="rule-card">
                <template #header><div class="card-header"><span>总览规则日志统计</span></div></template>
                <el-row :gutter="14">
                  <el-col :xs="24" :sm="12">
                    <label class="field-label">Top 列表条数（来源 IP / 目的端口各显示前 N 条）</label>
                    <el-input-number v-model="config.ruleLogTopN" :min="1" :max="200" controls-position="right" style="width:100%" @change="markDirty" />
                  </el-col>
                </el-row>
                <p class="hint" style="margin:10px 0 0 0">
                  默认 20，范围 1-200；保存后总览页「规则日志统计」的来源 IP Top / 目的端口 Top 立即按此数量展示。
                </p>
              </el-card>
            </el-tab-pane>
</el-tabs>

          <div class="save-bar">
            <el-button type="primary" size="large" :loading="saving" :disabled="!dirty" @click="save">
              <el-icon><Check /></el-icon>&nbsp;保存并生成 new.sh
            </el-button>
          </div>
        </div>

        <!-- 脚本预览 -->
        <div v-else-if="page === 'script'" class="page">
          <el-card shadow="never">
            <template #header>
              <div class="card-header">
                <span>new.sh 预览</span>
                <el-button text size="small" @click="loadScript"><el-icon><Refresh /></el-icon></el-button>
              </div>
            </template>
            <pre class="code-block">{{ script || '加载中…' }}</pre>
          </el-card>
        </div>

        <!-- 封禁记录 -->
        <div v-else-if="page === 'bans'" class="page">
          <el-card shadow="never">
            <template #header>
              <div class="card-header">
                <span>当前封禁（{{ banData.bans?.length || 0 }}）</span>
                <el-button text size="small" @click="loadBans"><el-icon><Refresh /></el-icon></el-button>
              </div>
            </template>
            <el-table :data="banData.bans || []" empty-text="当前无封禁 IP">
              <el-table-column label="IP" width="180">
                <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
              </el-table-column>
              <el-table-column label="来源" width="120">
                <template #default="{ row }"><el-tag size="small" type="danger" effect="plain">{{ row.reason }}</el-tag></template>
              </el-table-column>
              <el-table-column label="封禁时间" width="180">
                <template #default="{ row }">
                  <span class="mono">{{ row.banTime ? formatTime(row.banTime) : '—' }}</span>
                </template>
              </el-table-column>
              <el-table-column label="剩余时长" width="130">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.timeout ? 'warning' : 'info'" effect="plain">
                    {{ row.timeout ? formatDuration(row.timeout) : '永久' }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="命中包" width="120">
                <template #default="{ row }"><span class="mono">{{ row.packets }}</span></template>
              </el-table-column>
              <el-table-column label="流量">
                <template #default="{ row }"><span class="mono">{{ formatBytes(row.bytes) }}</span></template>
              </el-table-column>
            </el-table>
          </el-card>

          <el-card shadow="never">
            <template #header>
              <div class="card-header">
                <span>封禁日志</span>
                <span class="mono small muted">{{ banData.logPath || '未找到内核日志' }}</span>
              </div>
            </template>
            <el-table :data="banData.events || []" empty-text="暂无封禁日志（需要内核对该规则打日志）">
              <el-table-column label="时间" width="140">
                <template #default="{ row }"><span class="mono">{{ row.time }}</span></template>
              </el-table-column>
              <el-table-column label="IP" width="160">
                <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
              </el-table-column>
              <el-table-column label="日志" min-width="360">
                <template #default="{ row }"><div class="rulelog-msg mono small">{{ row.message }}</div></template>
              </el-table-column>
            </el-table>
          </el-card>
        </div>

        <!-- 规则日志 -->
        <div v-else-if="page === 'rulelogs'" class="page">
          <el-card shadow="never" v-loading="ruleLogLoading">
            <template #header>
              <div class="card-header">
                <span>
                  规则命中日志
                  <span class="mono small muted" style="margin-left:8px">{{ ruleLogData.logPath || '未找到内核日志' }}</span>
                </span>
                <el-button size="small" @click="loadRuleLogs"><el-icon><Refresh /></el-icon>&nbsp;刷新</el-button>
              </div>
            </template>

            <el-alert
              v-if="config?.ruleLogDisabled"
              type="warning"
              :closable="false"
              show-icon
              class="rulelog-tip"
              title="规则日志当前已关闭（防火墙配置 → 设置）。开启并「保存并应用规则」后才会产生新的 LOG 记录。"
            />
            <el-alert
              type="info"
              :closable="false"
              show-icon
              class="rulelog-tip"
              title="数据实时读取自系统内核日志（/var/log/messages 等，由 rsyslog 落盘），本程序不单独存库。前缀 FWUI:类别 由 new.sh 的 LOG 规则产生，需先应用规则。"
            />

            <div class="rulelog-toolbar">
              <div class="rulelog-range">
                <el-button-group size="small">
                  <el-button :type="ruleLogRange === '' ? 'primary' : 'default'" @click="selectRuleLogRange('')">全部</el-button>
                  <el-button :type="ruleLogRange === '1h' ? 'primary' : 'default'" @click="selectRuleLogRange('1h')">近1时</el-button>
                  <el-button :type="ruleLogRange === '24h' ? 'primary' : 'default'" @click="selectRuleLogRange('24h')">近24时</el-button>
                  <el-button :type="ruleLogRange === '7d' ? 'primary' : 'default'" @click="selectRuleLogRange('7d')">近7天</el-button>
                  <el-button :type="ruleLogRange === '30d' ? 'primary' : 'default'" @click="selectRuleLogRange('30d')">近30天</el-button>
                  <el-button :type="ruleLogRange === 'custom' ? 'primary' : 'default'" @click="selectRuleLogRange('custom')">自定义</el-button>
                </el-button-group>
                <template v-if="ruleLogRange === 'custom'">
                  <el-date-picker
                    v-model="ruleLogFrom"
                    type="datetime"
                    size="small"
                    placeholder="开始时间"
                    class="rulelog-dt"
                    @change="onRuleLogCustomRange"
                  />
                  <span class="muted small">至</span>
                  <el-date-picker
                    v-model="ruleLogTo"
                    type="datetime"
                    size="small"
                    placeholder="结束时间"
                    class="rulelog-dt"
                    @change="onRuleLogCustomRange"
                  />
                </template>
              </div>
              <div class="rulelog-search">
                <el-input
                  v-model="ruleLogKeyword"
                  placeholder="搜索 IP / 端口 / 协议 / 原始日志关键词…"
                  size="small"
                  clearable
                  @input="onRuleLogSearch"
                  @clear="clearRuleLogKeyword"
                >
                  <template #prefix><el-icon><Search /></el-icon></template>
                </el-input>
              </div>
              <span class="rulelog-total">
                共 <b>{{ ruleLogData.total ?? 0 }}</b> 条
                <span v-if="ruleLogKeyword.trim()">（全部类别 {{ ruleLogData.totalAll ?? 0 }} 条）</span>
              </span>
            </div>

            <div class="kind-tabs">
              <el-button
                size="small"
                :type="ruleLogKind === '' ? 'primary' : 'default'"
                @click="selectRuleLogKind('')"
              >
                全部 <span class="kind-count">{{ Object.values(ruleLogData.counts || {}).reduce((a, b) => a + b, 0) }}</span>
              </el-button>
              <el-button
                v-for="(label, key) in (ruleLogData.kinds || {})"
                :key="key"
                size="small"
                :type="ruleLogKind === key ? 'primary' : 'default'"
                @click="selectRuleLogKind(key)"
              >
                {{ label }} <span class="kind-count">{{ ruleLogData.counts?.[key] || 0 }}</span>
              </el-button>
            </div>

            <el-table :data="ruleLogData.entries || []" size="small" empty-text="暂无规则日志（应用规则后，策略命中会在此显示）">
              <el-table-column label="时间" width="150">
                <template #default="{ row }"><span class="mono">{{ row.time }}</span></template>
              </el-table-column>
              <el-table-column label="类别" width="130">
                <template #default="{ row }">
                  <el-tag size="small" :type="ruleKindTag(row.kind).type" effect="plain">
                    {{ ruleKindTag(row.kind).label }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="来源 IP" width="160">
                <template #default="{ row }"><span class="mono">{{ row.source || '—' }}</span></template>
              </el-table-column>
              <el-table-column label="目的端口" width="100">
                <template #default="{ row }"><span class="mono">{{ row.port || '—' }}</span></template>
              </el-table-column>
              <el-table-column label="协议" width="90">
                <template #default="{ row }"><span class="mono">{{ row.proto || '—' }}</span></template>
              </el-table-column>
              <el-table-column label="入接口" width="110">
                <template #default="{ row }"><span class="mono">{{ row.iface || '—' }}</span></template>
              </el-table-column>
              <el-table-column label="原始日志" min-width="360">
                <template #default="{ row }">
                  <div class="rulelog-msg mono small">{{ row.message }}</div>
                </template>
              </el-table-column>
            </el-table>
            <div class="rulelog-pager">
              <el-pagination
                :current-page="ruleLogPage"
                :page-size="ruleLogPageSize"
                :page-sizes="[20, 50, 100, 200]"
                :total="ruleLogData.total || 0"
                layout="total, sizes, prev, pager, next, jumper"
                background
                small
                @current-change="onRuleLogPageChange"
                @size-change="onRuleLogPageSizeChange"
              />
            </div>
          </el-card>
        </div>

        <!-- IP 集合 -->
        <div v-else-if="page === 'ipset'" class="page">
          <el-card v-if="ipsetData.available === false" shadow="never">
            <template #header><div class="card-header"><span>IP 集合</span></div></template>
            <el-alert :title="'ipset 不可用：' + (ipsetData.error || '未知原因')" type="info" :closable="false" show-icon />
          </el-card>

          <el-row v-else :gutter="16">
            <el-col :xs="24" :md="7">
              <el-card shadow="never">
                <template #header>
                  <div class="card-header">
                    <span>集合（{{ ipsetData.sets?.length || 0 }}）</span>
                    <div class="head-actions">
                      <el-button size="small" type="primary" @click="openCreateSet">
                        <el-icon><Plus /></el-icon>&nbsp;新建
                      </el-button>
                      <el-button text size="small" @click="loadIPSets"><el-icon><Refresh /></el-icon></el-button>
                    </div>
                  </div>
                </template>
                <div class="set-list">
                  <div
                    v-for="s in ipsetData.sets || []"
                    :key="s.name"
                    class="set-item"
                    :class="{ active: ipsetSel === s.name }"
                    @click="selectIPSet(s)"
                  >
                    <div class="set-top">
                      <span class="mono set-name">{{ s.name }}</span>
                      <el-tag size="small" round type="primary" effect="plain">{{ s.entries }}</el-tag>
                    </div>
                    <div class="set-sub">
                      <el-tag size="small" effect="plain">{{ s.type }}</el-tag>
                      <el-tag v-if="s.managed" size="small" type="success" effect="plain">本工具</el-tag>
                    </div>
                    <div v-if="s.purpose" class="set-purpose">{{ s.purpose }}</div>
                    <div class="set-ops" @click.stop>
                      <el-button text size="small" @click="openRenameSet(s)">重命名</el-button>
                      <el-button text size="small" type="danger" @click="deleteSet(s)">删除</el-button>
                    </div>
                  </div>
                  <el-empty v-if="!ipsetData.sets?.length" description="暂无集合" :image-size="60" />
                </div>
              </el-card>
            </el-col>

            <el-col :xs="24" :md="17">
              <el-card shadow="never">
                <template #header>
                  <div class="card-header">
                    <span>
                      成员
                      <span v-if="ipsetSel" class="mono accent-text">{{ ipsetSel }}</span>
                    </span>
                    <div v-if="ipsetSel" class="head-actions">
                      <el-input v-model="ipsetFilter" placeholder="过滤…" size="small" class="filter-input" clearable />
                      <el-button size="small" type="primary" @click="openAddMember">
                        <el-icon><Plus /></el-icon>&nbsp;添加
                      </el-button>
                      <el-button size="small" type="warning" plain @click="flushSet">清空</el-button>
                    </div>
                  </div>
                </template>
                <div v-if="!ipsetSel" class="muted pad">选择左侧集合查看成员</div>
                <div v-else v-loading="ipsetMembersLoading">
                  <div class="member-meta">
                    共 {{ ipsetMembers.length }} 条<span v-if="ipsetFilter">，匹配 {{ filteredMembers.length }}</span>
                  </div>
                  <el-table :data="filteredMembers" size="small" empty-text="集合为空" max-height="520">
                    <el-table-column label="值">
                      <template #default="{ row }"><span class="mono">{{ row.value }}</span></template>
                    </el-table-column>
                    <el-table-column label="剩余时长" width="130">
                      <template #default="{ row }">
                        <el-tag size="small" :type="row.timeout < 0 ? 'info' : 'warning'" effect="plain">
                          {{ row.timeout < 0 ? '永久' : formatDuration(row.timeout) }}
                        </el-tag>
                      </template>
                    </el-table-column>
                    <el-table-column label="命中包" width="100">
                      <template #default="{ row }"><span class="mono">{{ row.packets || '—' }}</span></template>
                    </el-table-column>
                    <el-table-column label="流量" width="110">
                      <template #default="{ row }"><span class="mono">{{ row.bytes ? formatBytes(row.bytes) : '—' }}</span></template>
                    </el-table-column>
                    <el-table-column label="操作" width="130" align="right">
                      <template #default="{ row }">
                        <el-button size="small" @click="openEditMember(row)">编辑</el-button>
                        <el-button size="small" type="danger" plain @click="deleteMember(row)">删除</el-button>
                      </template>
                    </el-table-column>
                  </el-table>
                </div>
              </el-card>
            </el-col>
          </el-row>
        </div>

        <!-- 运维工具 -->
        <div v-else-if="page === 'tools'" class="page">
          <el-card shadow="never" v-loading="toolsLoading">
            <template #header>
              <div class="card-header">
                <span>运维常用工具（{{ toolsData.tools?.length || 0 }}）</span>
                <div class="tools-filter">
                  <el-input v-model="toolsFilter" placeholder="搜索工具/用途…" size="small" clearable class="filter-input" />
                  <el-button size="small" @click="loadTools"><el-icon><Refresh /></el-icon></el-button>
                </div>
              </div>
            </template>

            <el-radio-group v-model="toolsCat" size="small" class="cat-tabs">
              <el-radio-button label="">全部</el-radio-button>
              <el-radio-button v-for="c in toolsData.categories || []" :key="c" :label="c">{{ c }}</el-radio-button>
            </el-radio-group>

            <el-alert
              type="info"
              :closable="false"
              show-icon
              class="tools-note"
              title="只支持下方预置的示例命令（一键执行），不对任意命令开放；交互式工具（iftop/iotop）请在 SSH 终端直接运行。"
            />

            <div v-for="g in toolsByCategory" :key="g.category" class="tool-group">
              <h3 class="tool-cat-title">{{ g.category }}</h3>
              <el-row :gutter="14">
                <el-col v-for="t in g.tools" :key="t.name" :xs="24" :md="12" :xl="8">
                  <el-card shadow="never" class="tool-card">
                    <div class="tool-head">
                      <span class="mono tool-name">{{ t.name }}</span>
                      <el-tag size="small" effect="plain">{{ t.title }}</el-tag>
                      <el-tag v-if="!t.installed" size="small" type="danger" effect="plain">未安装</el-tag>
                      <el-tag v-else size="small" type="success" effect="plain">已安装</el-tag>
                    </div>
                    <p class="tool-summary">{{ t.summary }}</p>

                    <ul class="tool-tips">
                      <li v-for="(tip, i) in t.tips" :key="i">{{ tip }}</li>
                    </ul>

                    <div class="tool-examples" v-if="t.examples?.length">
                      <el-button
                        v-for="ex in t.examples"
                        :key="exampleKey(t, ex)"
                        size="small"
                        :loading="toolRunning === exampleKey(t, ex)"
                        :disabled="!!toolRunning"
                        @click="runExample(t, ex)"
                      >
                        <el-icon><VideoPlay /></el-icon>&nbsp;{{ ex.label }}
                      </el-button>
                    </div>
                    <p v-if="t.requiresTty" class="tool-tty">交互式工具，请在 SSH 终端直接运行。</p>
                    <p v-else-if="t.explainOnly" class="tool-tty">仅作说明：该工具需任意脚本/参数，不提供一键执行。</p>

                    <el-collapse class="tool-more">
                      <el-collapse-item title="安装 / 文档">
                        <div class="install-block">
                          <div class="install-label">安装命令</div>
                          <div class="install-cmd">
                            <pre class="inline-code">{{ t.installCmd }}</pre>
                            <el-button text size="small" @click="copyCmd(t.installCmd)">
                              <el-icon><CopyDocument /></el-icon>
                            </el-button>
                          </div>
                          <el-link v-if="t.docsUrl" type="primary" :href="t.docsUrl" target="_blank" rel="noopener">
                            官方文档 ↗
                          </el-link>
                        </div>
                      </el-collapse-item>
                    </el-collapse>
                  </el-card>
                </el-col>
              </el-row>
            </div>

            <el-empty v-if="!toolsByCategory.length" description="没有匹配的工具" />
          </el-card>
        </div>

        <!-- 安全扫描 -->
        <div v-else-if="page === 'security'" class="page">
          <el-card shadow="never" v-loading="secLoading">
            <template #header>
              <div class="card-header">
                <span>系统安全检查（只读）</span>
                <div class="head-actions">
                  <el-radio-group v-model="secFilter" size="small">
                    <el-radio-button label="all">全部</el-radio-button>
                    <el-radio-button label="danger">风险</el-radio-button>
                    <el-radio-button label="warn">警告</el-radio-button>
                    <el-radio-button label="ok">正常</el-radio-button>
                  </el-radio-group>
                  <el-button size="small" @click="loadSecurity"><el-icon><Refresh /></el-icon>&nbsp;重新扫描</el-button>
                </div>
              </div>
            </template>

            <el-alert
              v-if="secSummary"
              :title="secSummary.text"
              :type="secSummary.level"
              :closable="false"
              show-icon
              class="sec-summary"
              description="检查项：SSH 配置、空密码账号、监听端口、防火墙、SUID、全局可写文件、失败登录、内核版本。全部只读，不修改系统。"
            />

            <div class="sec-list">
              <el-card
                v-for="f in filteredFindings"
                :key="f.id"
                shadow="never"
                class="sec-item"
                :class="'sev-' + f.severity"
              >
                <div class="sec-head">
                  <el-tag :type="sevTag(f.severity)" size="small" effect="dark">{{ sevText(f.severity) }}</el-tag>
                  <span class="sec-title">{{ f.title }}</span>
                </div>
                <p class="sec-detail">{{ f.detail }}</p>
                <ul v-if="f.advice?.length" class="sec-advice">
                  <li v-for="(a, i) in f.advice" :key="i">{{ a }}</li>
                </ul>
                <el-collapse v-if="f.evidence?.length">
                  <el-collapse-item :title="'证据（' + f.evidence.length + '）'">
                    <pre class="code-block small">{{ f.evidence.join('\n') }}</pre>
                  </el-collapse-item>
                </el-collapse>
              </el-card>
              <el-empty v-if="!filteredFindings.length" description="无匹配项" />
            </div>
          </el-card>
        </div>

        <!-- 日志分析（实时 + 搜索） -->
        <div v-else-if="page === 'logs'" class="page logs-page">
          <el-row :gutter="16">
            <!-- 左：来源 -->
            <el-col :xs="24" :md="6">
              <el-card shadow="never" class="src-card">
                <template #header>
                  <div class="card-header">
                    <span>日志来源</span>
                    <el-button text size="small" @click="openSourceEditor" title="编辑白名单">
                      <el-icon><Setting /></el-icon>
                    </el-button>
                  </div>
                </template>
                <div class="log-src-list">
                  <div
                    v-for="s in logSources"
                    :key="s.path"
                    class="log-src"
                    :class="{ active: logSelPath === s.path }"
                    @click="selectLogSource(s)"
                  >
                    <div class="log-src-top">
                      <span class="log-src-name">{{ s.name }}</span>
                      <el-tag size="small" :type="s.exists ? 'success' : 'info'" effect="plain">
                        {{ s.exists ? formatBytes(s.size) : '不存在' }}
                      </el-tag>
                    </div>
                    <div class="mono small muted log-src-path">{{ s.path }}</div>
                  </div>
                  <el-empty v-if="!logSources.length" description="无日志来源" :image-size="60" />
                </div>
              </el-card>
            </el-col>

            <!-- 右：工具栏 + 实时日志 + AI -->
            <el-col :xs="24" :md="18">
              <el-card shadow="never" class="log-main">
                <template #header>
                  <div class="log-toolbar">
                    <div class="log-toolbar-left">
                      <span class="mono accent-text">{{ logSelPath || '未选择' }}</span>
                      <el-tag size="small" :type="logLive ? 'success' : 'info'" effect="dark">
                        {{ logLive ? '实时' : '已停止' }}
                      </el-tag>
                      <el-tag v-if="logPaused" size="small" type="warning">已暂停滚动</el-tag>
                    </div>
                    <div class="log-toolbar-right">
                      <el-input
                        v-model="logKeyword"
                        placeholder="关键词过滤…"
                        size="small"
                        class="kw-input"
                        clearable
                        @input="onKeywordChange"
                        @clear="clearKeyword"
                      >
                        <template #prefix><el-icon><Search /></el-icon></template>
                      </el-input>
                      <el-switch v-model="logLive" size="small" active-text="实时" @change="onToggleLive" />
                      <el-button size="small" @click="fetchMore(false)" :disabled="!logSelPath">
                        <el-icon><Refresh /></el-icon>
                      </el-button>
                      <el-button size="small" :type="logPaused ? 'warning' : 'default'" @click="togglePause">
                        {{ logPaused ? '继续' : '暂停' }}
                      </el-button>
                    </div>
                  </div>
                </template>

                <!-- 统计条 -->
                <div class="log-statsbar">
                  <span>文件 <b class="mono">{{ formatBytes(logFileSize) }}</b></span>
                  <span>读取行 <b class="mono">{{ logReadTotal }}</b></span>
                  <span :class="{ 'text-danger': logMatchedTotal > 0 }">
                    {{ logKeyword ? '命中' : '行数' }} <b class="mono">{{ logKeyword ? logMatchedTotal : logLines.length }}</b>
                  </span>
                  <span>显示 <b class="mono">{{ logLines.length }}</b> / 上限 {{ LOG_MAX_LINES }}</span>
                  <span v-if="logKeyword" class="kw-hint">关键词：<b>{{ logKeyword }}</b>
                    <el-button text size="small" @click="clearKeyword">清除</el-button>
                  </span>
                  <span class="spacer"></span>
                  <span class="hint">每 2 秒增量刷新</span>
                </div>

                <el-alert
                  v-if="logError"
                  :title="'无法读取：' + logError"
                  type="info"
                  :closable="false"
                  show-icon
                  description="该文件可能不存在或无权限，可在「日志来源」中修改为实际路径。"
                  class="log-err"
                />

                <div
                  v-else
                  ref="logContainer"
                  class="log-view"
                  @scroll="onLogScroll"
                >
                  <div v-for="l in logLines" :key="l.n" class="log-line">
                    <span class="log-no">{{ l.n }}</span>
                    <span class="log-text" v-html="highlight(l.text)"></span>
                  </div>
                  <div v-if="!logLines.length" class="log-empty">暂无内容</div>
                </div>
              </el-card>

              <!-- AI 面板 -->
              <el-card shadow="never" class="ai-card">
                <template #header>
                  <div class="card-header">
                    <span>AI 日志分析</span>
                    <div class="ai-head-actions">
                      <el-tag size="small" :type="aiStatus.ready ? 'success' : 'info'" effect="plain">
                        {{ aiStatus.ready ? '已就绪 · ' + aiStatus.model : '未启用' }}
                      </el-tag>
                      <el-button size="small" @click="openAIConfig">
                        <el-icon><Setting /></el-icon>&nbsp;配置
                      </el-button>
                    </div>
                  </div>
                </template>
                <p v-if="!aiStatus.ready" class="hint">
                  点击右上角「配置」可在此后台填写 AI 服务地址、模型与 API Key（持久化保存）。
                  启用后日志内容会发送到所配置的 AI 服务。
                </p>
                <template v-else>
                  <el-input v-model="aiQuestion" type="textarea" :rows="2" placeholder="可选：描述排查诉求，例如「为什么 500 增多」" />
                  <div class="ai-actions">
                    <el-button type="primary" :loading="aiLoading" @click="runAIAnalysis">
                      <el-icon><MagicStick /></el-icon>&nbsp;分析当前日志
                    </el-button>
                  </div>
                  <div v-if="aiResult" class="ai-result">
                    <pre class="code-block">{{ aiResult }}</pre>
                    <el-button text size="small" @click="copyCmd(aiResult)">复制结果</el-button>
                  </div>
                </template>
              </el-card>
            </el-col>
          </el-row>
        </div>

        <!-- 冲突检测 -->
        <div v-else-if="page === 'conflicts'" class="page">
          <el-card shadow="never" v-loading="conflictsLoading">
            <template #header>
              <div class="card-header">
                <span>其他防火墙共存检测</span>
                <el-button text size="small" @click="loadConflicts">
                  <el-icon><Refresh /></el-icon>&nbsp;重新检测
                </el-button>
              </div>
            </template>
            <template v-if="conflicts">
              <el-alert
                :title="conflictSummary.text"
                :type="conflictSummary.level"
                show-icon
                :closable="false"
                class="conflict-alert"
                description="本脚本会执行 iptables -F / -X，若其他防火墙也在管理规则则可能互相覆盖。"
              />
              <el-row :gutter="12">
                <el-col v-for="c in conflicts.checks" :key="c.id" :xs="24" :md="12" :lg="8">
                  <el-card shadow="never" class="conflict-item" :class="c.severity">
                    <div class="conflict-head">
                      <span class="sev-dot" :class="c.severity"></span>
                      <span class="conflict-name">{{ c.name }}</span>
                      <el-tag size="small" :type="c.detected ? 'danger' : 'success'" effect="plain">
                        {{ c.detected ? '检测到' : '正常' }}
                      </el-tag>
                    </div>
                    <p class="conflict-detail">{{ c.detail }}</p>
                    <ul v-if="c.hints?.length" class="conflict-hints">
                      <li v-for="(h, i) in c.hints" :key="i">{{ h }}</li>
                    </ul>
                  </el-card>
                </el-col>
              </el-row>
            </template>
          </el-card>
        </div>

        <!-- 运行状态 -->
        <div v-else-if="page === 'status'" class="page">
          <el-card shadow="never">
            <template #header>
              <div class="card-header">
                <span>运行状态</span>
                <el-button text size="small" @click="loadStatus"><el-icon><Refresh /></el-icon></el-button>
              </div>
            </template>
            <el-alert :title="statusText" type="info" :closable="false" show-icon class="status-alert" />
            <div v-if="status?.available" class="snap">
              <div v-for="(content, name) in status.files" :key="name">
                <h3 class="snap-title">{{ name }}</h3>
                <pre class="code-block">{{ content }}</pre>
              </div>
            </div>
          </el-card>
        </div>

        <!-- 备份管理 -->
        <div v-else-if="page === 'backup'" class="page">
          <el-card shadow="never">
            <template #header>
              <div class="card-header">
                <span>备份管理</span>
                <div class="head-actions">
                  <el-button size="small" @click="loadBackups"><el-icon><Refresh /></el-icon>&nbsp;刷新</el-button>
                  <el-button size="small" type="primary" @click="makeBackup">
                    <el-icon><FolderAdd /></el-icon>&nbsp;立即备份
                  </el-button>
                </div>
              </div>
            </template>
            <el-table :data="backups" empty-text="暂无备份">
              <el-table-column label="时间" width="180">
                <template #default="{ row }"><span class="mono nowrap">{{ formatTime(row.createdAt) }}</span></template>
              </el-table-column>
              <el-table-column label="说明">
                <template #default="{ row }">
                  <div>{{ row.reason }}</div>
                  <div class="mono small muted">{{ row.id }}</div>
                </template>
              </el-table-column>
              <el-table-column label="文件" width="220">
                <template #default="{ row }">
                  <div class="files-cell">
                    <el-link
                      v-for="f in viewableFiles(row)"
                      :key="f"
                      type="primary"
                      class="file-chip"
                      @click="viewFile(row, f)"
                    >{{ f }}</el-link>
                  </div>
                </template>
              </el-table-column>
              <el-table-column label="快照" width="80" align="center">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.hasRules ? 'success' : 'info'" effect="plain">
                    {{ row.hasRules ? '含' : '无' }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="大小" width="100">
                <template #default="{ row }"><span class="mono">{{ formatBytes(row.sizeBytes) }}</span></template>
              </el-table-column>
              <el-table-column label="操作" width="260" align="right">
                <template #default="{ row }">
                  <el-button size="small" @click="download(row)">下载</el-button>
                  <el-button size="small" @click="restoreBackup(row)">恢复</el-button>
                  <el-button size="small" type="primary" @click="applyBackup(row)">应用</el-button>
                  <el-button size="small" type="danger" plain @click="deleteBackup(row)">删除</el-button>
                </template>
              </el-table-column>
            </el-table>
          </el-card>
        </div>
        <!-- 通知设置 -->
        <div v-else-if="page === 'notify'" class="page">
          <el-card shadow="never" v-loading="loading">
            <template #header>
              <div class="card-header">
                <span>企业微信机器人推送</span>
                <el-tag size="small" :type="notifyStatus.enabled && notifyStatus.configured ? 'success' : 'info'" effect="plain">
                  {{ notifyStatus.enabled && notifyStatus.configured ? '已开启' : '未开启' }}
                </el-tag>
              </div>
            </template>

            <el-alert type="info" :closable="false" show-icon class="rulelog-tip"
              title="在企业微信群添加群机器人，复制 Webhook 地址填入下方。高频拉黑 / 端口扫描产生新封禁时会自动推送到群里。" />

            <el-form label-position="top" class="notify-form">
              <el-form-item label="启用通知">
                <el-switch v-model="notifyDialog.enabled" />
              </el-form-item>
              <el-form-item :label="notifyDialog.configured ? 'Webhook 地址（留空 = 保留现有 ' + notifyDialog.webhookHint + '）' : 'Webhook 地址'">
                <el-input v-model="notifyDialog.webhook" placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." />
              </el-form-item>
              <el-form-item label="推送事件">
                <el-checkbox v-model="notifyDialog.notifyRate">高频拉黑（blacklist）</el-checkbox>
                <el-checkbox v-model="notifyDialog.notifyScan">端口扫描（scanneripset*）</el-checkbox>
              </el-form-item>
              <el-row :gutter="12">
                <el-col :xs="24" :sm="12">
                  <el-form-item label="重复推送冷却（秒）">
                    <el-input-number v-model="notifyDialog.intervalSec" :min="10" :max="86400" controls-position="right" style="width:100%" />
                  </el-form-item>
                </el-col>
                <el-col :xs="24" :sm="12">
                  <el-form-item label="每分钟最多推送条数">
                    <el-input-number v-model="notifyDialog.maxPerMinute" :min="1" :max="60" controls-position="right" style="width:100%" />
                  </el-form-item>
                </el-col>
              </el-row>
              <el-form-item label="@所有人">
                <el-switch v-model="notifyDialog.mentionAll" />
              </el-form-item>
            </el-form>
            <p class="hint">配置保存在配置目录 <code>notify.json</code>（权限 600）；Webhook key 只存服务端，界面只显示掩码。</p>
            <div class="notify-actions">
              <el-button :loading="notifyDialog.busy" @click="testNotify">发送测试</el-button>
              <el-button type="primary" :loading="notifyDialog.busy" @click="saveNotifyConfig">保存配置</el-button>
            </div>

            <el-descriptions v-if="notifyStatus.configured" :column="2" border size="small" style="margin-top:18px">
              <el-descriptions-item label="Webhook">{{ notifyStatus.webhookHint || '—' }}</el-descriptions-item>
              <el-descriptions-item label="已推送条数">{{ notifyStatus.sentCount ?? 0 }}</el-descriptions-item>
              <el-descriptions-item label="最近成功">{{ notifyStatus.lastOkAt && notifyStatus.lastOkAt !== '0001-01-01T00:00:00Z' ? formatTime(notifyStatus.lastOkAt) : '—' }}</el-descriptions-item>
              <el-descriptions-item label="最近错误">{{ notifyStatus.lastError || '无' }}</el-descriptions-item>
            </el-descriptions>
          </el-card>
        </div>

        <!-- HAProxy 端口转发 -->
        <div v-else-if="page === 'haproxy'" class="page">
          <el-card shadow="never" v-loading="hpLoading">
            <template #header>
              <div class="card-header">
                <span>HAProxy 端口转发</span>
                <div class="hlp-head-actions">
                  <el-tag size="small" :type="hpData.available ? 'success' : 'info'" effect="plain">
                    {{ hpData.available ? 'haproxy 已安装' : '未检测到 haproxy' }}
                  </el-tag>
                  <el-switch v-model="hpData.config.enabled" active-text="启用" @change="saveHAProxy" />
                </div>
              </div>
            </template>

            <el-alert type="info" :closable="false" show-icon class="rulelog-tip"
              :title="'配置文件：' + (hpData.cfgFile || '/etc/haproxy/haproxy.cfg') + ' —— 规则保存到配置目录 haproxy.json；点「应用并重载」将写入 cfg 并 reload HAProxy。'" />

            <div class="hlp-toolbar">
              <el-button type="primary" @click="newHashRule"><el-icon><Plus /></el-icon>&nbsp;新增转发规则</el-button>
              <div class="hlp-toolbar-right">
                <el-button @click="previewHAProxy"><el-icon><Document /></el-icon>&nbsp;预览 haproxy.cfg</el-button>
                <el-button :loading="hpChecking" @click="checkHAProxy"><el-icon><Check /></el-icon>&nbsp;检查</el-button>
                <el-button type="primary" :loading="hpApplying" :disabled="!hpData.available" @click="applyHAProxy"><el-icon><VideoPlay /></el-icon>&nbsp;应用并重载</el-button>
              </div>
            </div>

            <el-alert v-if="hpCheckResult && !hpCheckResult.ok" type="error" :closable="false" show-icon
              :title="hpCheckResult.error || '检查失败'" :description="hpCheckResult.output || ''" class="rulelog-tip" />

            <el-table :data="hpData.config.rules || []" size="small" empty-text="暂无转发规则，点击「新增转发规则」开始">
              <el-table-column label="名称" width="140">
                <template #default="{ row }"><span class="mono">{{ row.name }}</span></template>
              </el-table-column>
              <el-table-column label="监听" width="160">
                <template #default="{ row }">
                  <span class="mono">{{ (row.listenAddr || '*') + ':' + row.listenPort }}</span>
                </template>
              </el-table-column>
              <el-table-column label="模式" width="80">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.mode === 'http' ? 'primary' : 'info'" effect="plain">{{ (row.mode || 'tcp').toUpperCase() }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="后端" min-width="220">
                <template #default="{ row }">
                  <div v-for="(b, i) in row.backends || []" :key="i" class="mono small hlp-backend">{{ b }}</div>
                </template>
              </el-table-column>
              <el-table-column label="备注" min-width="120">
                <template #default="{ row }"><span class="muted small">{{ row.note || '—' }}</span></template>
              </el-table-column>
              <el-table-column label="启用" width="80" align="center">
                <template #default="{ row, $index }">
                  <el-switch :model-value="row.enabled !== false" size="small" @update:model-value="toggleHashRule($index)" />
                </template>
              </el-table-column>
              <el-table-column label="操作" width="140" align="right">
                <template #default="{ $index }">
                  <el-button size="small" @click="editHashRule($index)">编辑</el-button>
                  <el-button size="small" type="danger" plain @click="deleteHashRule($index)">删除</el-button>
                </template>
              </el-table-column>
            </el-table>

            <el-row :gutter="12" class="hlp-stats" v-if="hpData.config">
              <el-col :xs="24" :sm="8">
                <label class="field-label">统计页端口（0=不启用）</label>
                <el-input-number v-model="hpData.config.statsPort" :min="0" :max="65535" controls-position="right" style="width:100%" @change="saveHAProxy" />
              </el-col>
              <el-col :xs="24" :sm="8">
                <label class="field-label">统计页路径</label>
                <el-input v-model="hpData.config.statsUri" placeholder="/stats" @change="saveHAProxy" />
              </el-col>
              <el-col :xs="24" :sm="8">
                <label class="field-label">统计页用户（可选，需与密码同时填写）</label>
                <el-input v-model="hpData.config.statsUser" placeholder="admin" @change="saveHAProxy" />
              </el-col>
              <el-col :xs="24" :sm="8">
                <label class="field-label">统计页密码（可选）</label>
                <el-input v-model="hpData.config.statsPass" type="password" show-password placeholder="留空表示不启用认证" @change="saveHAProxy" />
              </el-col>
            </el-row>
          </el-card>
        </div>

        <!-- DNS 配置管理 -->
        <div v-else-if="page === 'dns'" class="page">
          <el-card shadow="never" v-loading="dnsLoading">
            <template #header>
              <div class="card-header">
                <span>DNS 配置管理（{{ dnsData.path || '/etc/resolv.conf' }}）</span>
                <div class="hlp-head-actions">
                  <el-tag v-if="dnsData.isSymlink" size="small" type="warning" effect="plain">符号链接</el-tag>
                  <el-button size="small" @click="loadDNS"><el-icon><Refresh /></el-icon>&nbsp;刷新</el-button>
                </div>
              </div>
            </template>

            <el-alert v-if="dnsData.managedHint" type="warning" :closable="false" show-icon class="rulelog-tip"
              :title="dnsData.managedHint" />
            <el-alert v-if="dnsData.isSymlink && !dnsData.managedHint" type="warning" :closable="false" show-icon class="rulelog-tip"
              :title="'当前文件是符号链接 → ' + (dnsData.symlinkTo || '未知') + '，直接写入可能影响系统托管结构，请谨慎使用强制写入'" />

            <el-form label-position="top" class="dns-form">
              <el-form-item label="DNS 服务器（每行一个 IP，可填多个）" required>
                <el-input v-model="dnsNameserversText" type="textarea" :rows="4" class="mono"
                  placeholder="8.8.8.8&#10;114.114.114.114" />
              </el-form-item>
              <el-row :gutter="12">
                <el-col :xs="24" :sm="12">
                  <el-form-item label="搜索域 search（空格分隔，可空）">
                    <el-input v-model="dnsSearchText" placeholder="example.com internal.lan" />
                  </el-form-item>
                </el-col>
                <el-col :xs="24" :sm="12">
                  <el-form-item label="主域 domain（可空）">
                    <el-input v-model="dnsDomain" placeholder="example.com" />
                  </el-form-item>
                </el-col>
              </el-row>
              <el-form-item label="options（空格分隔，可空）">
                <el-input v-model="dnsOptionsText" placeholder="ndots:2 timeout:2" />
              </el-form-item>
              <el-form-item v-if="dnsData.isSymlink">
                <el-checkbox v-model="dnsForce">强制写入（覆盖符号链接）</el-checkbox>
              </el-form-item>
            </el-form>

            <div class="dns-actions">
              <el-button :loading="dnsSaving" @click="resetDNSForm">重置</el-button>
              <el-button type="primary" :loading="dnsSaving" @click="saveDNS">保存 DNS 配置</el-button>
            </div>

            <el-divider content-position="left"><span class="divider-text">当前 raw 内容</span></el-divider>
            <pre class="code-block dns-raw">{{ dnsData.raw || '（空）' }}</pre>

            <el-divider content-position="left">
              <span class="divider-text">最近备份（{{ (dnsData.backups || []).length }}）</span>
            </el-divider>
            <el-table :data="dnsData.backups || []" size="small" empty-text="暂无备份">
              <el-table-column label="备份文件" width="260">
                <template #default="{ row }"><span class="mono">{{ row.id }}</span></template>
              </el-table-column>
              <el-table-column label="时间" width="180">
                <template #default="{ row }"><span class="mono">{{ row.time }}</span></template>
              </el-table-column>
              <el-table-column label="内容预览">
                <template #default="{ row }"><span class="mono small muted">{{ (row.content || '').replace(/\n/g, ' ').slice(0, 80) }}</span></template>
              </el-table-column>
            </el-table>
          </el-card>
        </div>

      </el-main>
    </el-container>
  </el-container>

  <!-- 文件查看 -->
  <el-dialog v-model="fileViewer.open" :title="fileViewer.title" width="min(960px, 94vw)" top="6vh">
    <pre class="code-block viewer">{{ fileViewer.loading ? '加载中…' : fileViewer.content }}</pre>
  </el-dialog>

  <!-- 日志来源白名单编辑 -->
  <el-dialog v-model="srcDialog.open" title="日志来源白名单" width="min(680px, 94vw)">
    <el-alert
      type="info"
      :closable="false"
      show-icon
      title="只允许读取此处列出的绝对路径；界面不接受任意路径，避免越权读取系统文件。"
      class="src-alert"
    />
    <div v-for="(s, i) in srcDialog.list" :key="i" class="src-row">
      <el-input v-model="s.name" placeholder="名称" class="src-name" />
      <el-input v-model="s.path" placeholder="/var/log/xxx.log" class="mono" />
      <el-button type="danger" plain size="small" @click="removeSourceRow(i)">删除</el-button>
    </div>
    <el-button size="small" @click="addSourceRow"><el-icon><Plus /></el-icon>&nbsp;添加</el-button>
    <template #footer>
      <el-button @click="srcDialog.open = false">取消</el-button>
      <el-button type="primary" @click="saveSources">保存</el-button>
    </template>
  </el-dialog>

  <!-- 工具执行结果 -->
  <el-dialog v-model="toolResult.open" :title="toolResult.title" width="min(860px, 94vw)" top="8vh">
    <div class="tool-cmd-bar">
      <span class="mono">$ {{ toolResult.cmd }}</span>
      <el-button text size="small" @click="copyCmd(toolResult.cmd)">
        <el-icon><CopyDocument /></el-icon>&nbsp;复制
      </el-button>
    </div>
    <el-alert v-if="toolResult.error" :title="toolResult.error" type="warning" :closable="false" show-icon class="tool-out-err" />
    <pre class="code-block viewer">{{ toolResult.output }}</pre>
    <template #footer>
      <el-button @click="toolResult.open = false">关闭</el-button>
      <el-button @click="copyCmd(toolResult.output)">复制输出</el-button>
    </template>
  </el-dialog>

  <!-- 账号设置 -->
  <el-dialog v-model="account.open" title="账号设置" width="min(440px, 92vw)">
    <el-form label-position="top">
      <el-form-item label="用户名">
        <el-input v-model="account.username" />
      </el-form-item>
      <el-form-item label="原密码（修改密码时必填）">
        <el-input v-model="account.oldPassword" type="password" show-password />
      </el-form-item>
      <el-form-item label="新密码（留空则只改用户名）">
        <el-input v-model="account.newPassword" type="password" show-password />
      </el-form-item>
    </el-form>
    <el-alert title="修改后需要重新登录。" type="warning" :closable="false" show-icon />
    <template #footer>
      <el-button @click="account.open = false">取消</el-button>
      <el-button type="primary" :loading="account.busy" @click="submitAccount">保存</el-button>
    </template>
  </el-dialog>

  <!-- ipset：新建/重命名集合 -->
  <el-dialog
    v-model="ipsetDialog.open"
    :title="ipsetDialog.mode === 'create' ? '新建 IP 集合' : '重命名 IP 集合'"
    width="min(440px, 92vw)"
  >
    <el-form label-position="top">
      <el-form-item label="集合名称" required>
        <el-input v-model="ipsetDialog.name" placeholder="仅字母/数字/._:-，最长 31" maxlength="31" />
      </el-form-item>
      <el-form-item v-if="ipsetDialog.mode === 'create'" label="集合类型">
        <el-select v-model="ipsetDialog.type" style="width: 100%">
          <el-option v-for="t in IPSET_TYPES" :key="t.value" :value="t.value" :label="t.label" />
        </el-select>
      </el-form-item>
      <el-form-item v-if="ipsetDialog.mode === 'create'" label="默认超时（秒，0=永久）">
        <el-input-number v-model="ipsetDialog.timeout" :min="0" controls-position="right" style="width: 100%" />
      </el-form-item>
    </el-form>
    <el-alert
      v-if="ipsetDialog.mode === 'rename'"
      title="重命名后，引用该集合的 iptables 规则会失效，需重新应用规则。"
      type="warning"
      :closable="false"
      show-icon
    />
    <template #footer>
      <el-button @click="ipsetDialog.open = false">取消</el-button>
      <el-button type="primary" @click="submitSetDialog">确定</el-button>
    </template>
  </el-dialog>

  <!-- ipset：新增/编辑成员 -->
  <el-dialog
    v-model="memberDialog.open"
    :title="memberDialog.mode === 'create' ? '添加成员' : '编辑成员'"
    width="min(440px, 92vw)"
  >
    <el-form label-position="top">
      <el-form-item label="成员值" required>
        <el-input v-model="memberDialog.value" placeholder="例如 1.2.3.4 / 10.0.0.0/8 / 1.2.3.4,80" />
      </el-form-item>
      <el-form-item label="超时（秒，0=使用集合默认）">
        <el-input-number v-model="memberDialog.timeout" :min="0" controls-position="right" style="width: 100%" />
      </el-form-item>
    </el-form>
    <el-alert
      v-if="memberDialog.mode === 'edit'"
      title="修改成员值会先删除旧值再添加新值，计数会重置。"
      type="info"
      :closable="false"
      show-icon
    />
    <template #footer>
      <el-button @click="memberDialog.open = false">取消</el-button>
      <el-button type="primary" @click="submitMemberDialog">确定</el-button>
    </template>
  </el-dialog>
  <!-- AI 配置 -->
  <el-dialog v-model="aiDialog.open" title="AI 日志分析配置" width="min(560px, 94vw)">
    <el-alert type="warning" :closable="false" show-icon class="src-alert"
      title="启用后，分析时会把所选日志内容发送到所配置的 AI 服务。含敏感信息请谨慎使用。" />
    <el-form label-position="top">
      <el-form-item label="启用 AI 分析">
        <el-switch v-model="aiDialog.enabled" />
      </el-form-item>
      <el-form-item label="服务地址 (OpenAI 兼容 baseURL)">
        <el-input v-model="aiDialog.baseUrl" placeholder="https://api.openai.com/v1" />
      </el-form-item>
      <el-form-item label="模型名">
        <el-input v-model="aiDialog.model" placeholder="如 gpt-4o-mini" />
      </el-form-item>
      <el-form-item :label="aiDialog.hasKey ? 'API Key（留空 = 保留现有 ' + aiDialog.keyHint + '）' : 'API Key'">
        <el-input v-model="aiDialog.apiKey" type="password" show-password
          :placeholder="aiDialog.hasKey ? '留空表示不修改' : 'sk-...'" />
      </el-form-item>
      <el-row :gutter="12">
        <el-col :span="12">
          <el-form-item label="Max Tokens">
            <el-input-number v-model="aiDialog.maxTokens" :min="0" :max="32000" controls-position="right" style="width:100%" />
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="Temperature">
            <el-input-number v-model="aiDialog.temperature" :min="0" :max="2" :step="0.1" controls-position="right" style="width:100%" />
          </el-form-item>
        </el-col>
      </el-row>
    </el-form>
    <p class="hint">配置保存在配置目录 <code>ai.json</code>（权限 600）；API Key 只存服务端。</p>
    <template #footer>
      <el-button @click="aiDialog.open = false">取消</el-button>
      <el-button type="primary" :loading="aiDialog.busy" @click="saveAIConfig">保存</el-button>
    </template>
  </el-dialog>
  
  <!-- 悬浮 AI 对话按钮 -->
  <div v-if="session.loggedIn && authReady" class="ai-fab" :class="{ open: aiChat.open }" @click="aiChat.open ? closeAIChat() : openAIChat()" title="AI 助手（基于当前 ipset 与日志分析）">
    <el-icon :size="22"><MagicStick /></el-icon>
  </div>

  <!-- AI 对话弹窗 -->
  <el-dialog
    v-model="aiChat.open"
    width="min(640px, 94vw)"
    top="8vh"
    :show-close="true"
    class="ai-chat-dialog"
  >
    <template #header>
      <div class="ai-chat-head">
        <span class="ai-chat-title"><el-icon><MagicStick /></el-icon>&nbsp;AI 运维助手</span>
        <span class="ai-chat-sub">基于当前 ipset 封禁 + 规则日志 + 日志文件分析</span>
      </div>
    </template>

    <div v-if="!aiStatus.ready" class="ai-chat-disabled">
      <el-alert type="warning" :closable="false" show-icon
        title="AI 分析未启用。请先配置 AI 服务（地址/模型/Key）。"
        description="启用后，提问时会把当前 ipset 封禁、规则日志统计与最近日志发送到所配置的 AI 服务。" />
      <el-button type="primary" style="margin-top:12px" @click="openAIConfig">
        <el-icon><Setting /></el-icon>&nbsp;配置 AI
      </el-button>
    </div>

    <template v-else>
      <!-- 日志文件选择：可读取/预览并交给 AI 分析 -->
      <div class="ai-chat-filebar">
        <el-icon><Document /></el-icon>
        <el-select
          v-model="aiChat.path"
          size="small"
          placeholder="选择要分析的日志文件（可留空）"
          clearable
          class="ai-file-select"
          @change="setChatPath"
        >
          <el-option
            v-for="s in aiChat.sources"
            :key="s.path"
            :value="s.path"
            :label="(s.exists ? '● ' : '○ ') + s.name + ' — ' + s.path"
          />
        </el-select>
        <el-button size="small" :disabled="!aiChat.path" @click="previewChatLog">
          <el-icon><View /></el-icon>&nbsp;读取查看
        </el-button>
      </div>

      <div class="ai-chat-body">
        <div v-if="!aiChat.messages.length" class="ai-chat-empty">
          <p>可以问我任何关于当前防火墙状态的问题：</p>
          <div class="ai-quick">
            <el-button v-for="q in AI_QUICK" :key="q" size="small" @click="askQuickAI(q)">{{ q }}</el-button>
          </div>
        </div>
        <div v-for="(m, i) in aiChat.messages" :key="i" class="ai-msg" :class="m.role">
          <div class="ai-msg-role">{{ m.role === 'user' ? '我' : 'AI' }}</div>
          <div class="ai-msg-body">
            <!-- 思考过程（若模型返回 reasoning_content） -->
            <el-collapse v-if="m.role === 'assistant' && m.reasoning" class="ai-reasoning">
              <el-collapse-item :title="'思考过程'">
                <div class="ai-reasoning-text">{{ m.reasoning }}</div>
              </el-collapse-item>
            </el-collapse>
            <div class="ai-msg-content" v-if="m.role === 'user'">{{ m.content }}</div>
            <div
              v-else
              class="ai-msg-content md"
              v-html="renderMarkdown(m.typing ? (m.display || '') : (m.content || ''))"
            ></div>
            <span v-if="m.role === 'assistant' && m.typing" class="ai-cursor">▍</span>
          </div>
        </div>
        <div v-if="aiChat.busy" class="ai-msg assistant">
          <div class="ai-msg-role">AI</div>
          <div class="ai-msg-body">
            <div class="ai-msg-content typing">
              <span class="ai-dots"><i></i><i></i><i></i></span> 正在分析当前 ipset 与日志…
            </div>
          </div>
        </div>
        <el-alert v-if="aiChat.error" :title="aiChat.error" type="error" :closable="false" show-icon style="margin-top:8px" />
      </div>
      <div class="ai-chat-input">
        <el-input
          v-model="aiChat.input"
          type="textarea"
          :rows="2"
          resize="none"
          placeholder="输入问题，回车发送（Shift+Enter 换行）"
          @keydown.enter.exact.prevent="sendAIChat"
        />
        <el-button type="primary" :loading="aiChat.busy" :disabled="!aiChat.input.trim()" @click="sendAIChat">发送</el-button>
      </div>
    </template>

    <template #footer>
      <div class="ai-chat-foot">
        <el-button size="small" text @click="clearAIChat" :disabled="!aiChat.messages.length">清空对话</el-button>
        <span class="spacer"></span>
        <el-button size="small" text @click="openAIConfig"><el-icon><Setting /></el-icon>&nbsp;AI 配置</el-button>
        <el-button size="small" @click="closeAIChat">关闭</el-button>
      </div>
    </template>
  </el-dialog>
  <!-- 日志文件预览 -->
  <el-dialog v-model="aiChat.previewOpen" :title="'日志预览：' + aiChat.previewTitle" width="min(860px, 94vw)" top="10vh">
    <pre class="code-block viewer">{{ aiChat.previewLoading ? '读取中…' : aiChat.previewContent }}</pre>
    <template #footer>
      <el-button @click="aiChat.previewOpen = false">关闭</el-button>
      <el-button type="primary" :disabled="!aiChat.path" @click="aiChat.previewOpen = false; askQuickAI('请分析刚读取的日志文件，指出错误原因与排查建议')">交 AI 分析</el-button>
    </template>
  </el-dialog>

  <!-- HAProxy 规则编辑弹窗 -->
  <el-dialog v-model="hpDialog.open" :title="hpDialog.editing >= 0 ? '编辑转发规则' : '新增转发规则'" width="min(620px, 94vw)">
    <el-form label-position="top">
      <el-row :gutter="12">
        <el-col :xs="24" :sm="12">
          <el-form-item label="规则名（字母/数字/-/_，唯一）" required>
            <el-input v-model="hpDialog.name" placeholder="如 web 或 ssh" />
          </el-form-item>
        </el-col>
        <el-col :xs="24" :sm="12">
          <el-form-item label="备注">
            <el-input v-model="hpDialog.note" placeholder="可选" />
          </el-form-item>
        </el-col>
      </el-row>
      <el-row :gutter="12">
        <el-col :xs="24" :sm="8">
          <el-form-item label="监听地址（空=所有）">
            <el-input v-model="hpDialog.listenAddr" placeholder="0.0.0.0" />
          </el-form-item>
        </el-col>
        <el-col :xs="12" :sm="8">
          <el-form-item label="监听端口" required>
            <el-input-number v-model="hpDialog.listenPort" :min="1" :max="65535" controls-position="right" style="width:100%" />
          </el-form-item>
        </el-col>
        <el-col :xs="12" :sm="8">
          <el-form-item label="模式">
            <el-select v-model="hpDialog.mode" style="width:100%">
              <el-option value="tcp" label="TCP" />
              <el-option value="http" label="HTTP" />
            </el-select>
          </el-form-item>
        </el-col>
      </el-row>
      <el-form-item label="后端地址（每行一个 host:port，多个=负载均衡）" required>
        <el-input v-model="hpDialog.backendsText" type="textarea" :rows="3" class="mono" placeholder="10.0.0.1:80&#10;10.0.0.2:80" />
      </el-form-item>
      <el-row :gutter="12">
        <el-col :xs="24" :sm="12">
          <el-form-item label="负载均衡算法">
            <el-select v-model="hpDialog.balance" style="width:100%">
              <el-option value="roundrobin" label="roundrobin（轮询）" />
              <el-option value="leastconn" label="leastconn（最少连接）" />
              <el-option value="source" label="source（源 IP 哈希）" />
              <el-option value="random" label="random（随机）" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :xs="24" :sm="12">
          <el-form-item label="后端健康检查">
            <el-switch v-model="hpDialog.check" />
          </el-form-item>
        </el-col>
      </el-row>
      <el-form-item v-if="hpDialog.mode === 'http' && hpDialog.check" label="HTTP 健康检查路径">
        <el-input v-model="hpDialog.checkPath" placeholder="/" />
      </el-form-item>
      <el-form-item label="启用该规则">
        <el-switch v-model="hpDialog.enabled" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="hpDialog.open = false">取消</el-button>
      <el-button type="primary" @click="saveHashRule">保存规则</el-button>
    </template>
  </el-dialog>

  <!-- HAProxy 配置预览 -->
  <el-dialog v-model="hpPreviewOpen" title="haproxy.cfg 预览" width="min(860px, 94vw)" top="8vh">
    <pre class="code-block viewer">{{ hpPreviewText }}</pre>
    <template #footer>
      <el-button @click="hpPreviewOpen = false">关闭</el-button>
      <el-button @click="copyCmd(hpPreviewText)">复制</el-button>
    </template>
  </el-dialog>

</el-config-provider>
</template>

<style scoped>
/* ================= 布局 ================= */
.layout { min-height: 100vh; }

.sidebar {
  display: flex;
  flex-direction: column;
  background: var(--panel);
  border-right: 1px solid var(--border);
  backdrop-filter: blur(12px);
  position: sticky;
  top: 0;
  height: 100vh;
  transition: width .2s;
  overflow: hidden;
}
.brand {
  display: flex;
  gap: 10px;
  align-items: center;
  padding: 18px;
  border-bottom: 1px solid var(--border);
  flex: none;
}
.brand.mini { justify-content: center; padding: 18px 0; }
.brand .logo {
  font-size: 24px;
  color: var(--accent);
  text-shadow: 0 0 16px var(--accent-glow);
  animation: logoPulse 3s ease-in-out infinite;
}
@keyframes logoPulse {
  0%, 100% { text-shadow: 0 0 12px var(--accent-glow); }
  50% { text-shadow: 0 0 22px var(--accent-glow), 0 0 34px var(--accent-soft); }
}
.brand-name {
  font-size: 15px; font-weight: 700; letter-spacing: .04em;
  background: linear-gradient(90deg, var(--text-bright), var(--accent));
  -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
  white-space: nowrap;
}
.brand-ver { font-size: 11px; color: var(--muted); font-family: ui-monospace, Consolas, monospace; }

.nav-menu { flex: 1; padding: 10px; border-right: none; overflow-y: auto; overflow-x: hidden; }
.nav-menu :deep(.el-menu-item) {
  border-radius: 8px;
  margin-bottom: 2px;
  height: 44px;
}
.nav-menu :deep(.el-menu-item.is-active) {
  background: var(--accent-soft);
  font-weight: 600;
  box-shadow: inset 0 0 0 1px var(--border-glow);
}
.nav-menu :deep(.el-menu-item.is-active)::before {
  content: '';
  position: absolute;
  left: 0; top: 50%; transform: translateY(-50%);
  width: 3px; height: 60%;
  border-radius: 2px;
  background: var(--accent);
  box-shadow: 0 0 12px var(--accent);
}
.nav-menu.el-menu--collapse :deep(.el-menu-item.is-active)::before { display: none; }

.sidebar-foot {
  flex: none;
  border-top: 1px solid var(--border);
  padding: 10px 12px;
}
.user-line { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
.avatar { background: var(--accent-soft) !important; color: var(--accent) !important; font-weight: 600; }
.user-name { font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.foot-actions { display: flex; justify-content: space-around; }

.main-container { min-width: 0; }

.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 20px;
  border-bottom: 1px solid var(--border);
  background: var(--panel);
  backdrop-filter: blur(12px);
  position: sticky;
  top: 0;
  z-index: 10;
}
.title-wrap { display: flex; align-items: center; gap: 10px; }
.page-title {
  font-size: 16px; font-weight: 700; margin: 0; letter-spacing: .02em;
  color: var(--text-bright);
}
.topbar-actions { display: flex; align-items: center; gap: 10px; }

.page-main { padding: 20px; }
.page { display: flex; flex-direction: column; gap: 16px; }

/* ================= 通用 ================= */
.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.card-header > span:first-child {
  font-size: 13.5px;
  font-weight: 600;
  letter-spacing: .03em;
  text-transform: uppercase;
}
.head-actions { display: flex; gap: 8px; }
.hint { color: var(--muted); font-size: 12px; }
.muted { color: var(--muted); }
.small { font-size: 11.5px; }
.mono { font-family: ui-monospace, Consolas, monospace; }
.nowrap { white-space: nowrap; }
.accent-text { color: var(--accent); margin-left: 6px; font-size: 12.5px; }
.field-label {
  display: block;
  color: var(--muted);
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: .04em;
  margin-bottom: 6px;
}
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 14px;
}
.rule-card { margin-bottom: 14px; }
.rule-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.rule-title { display: flex; gap: 8px; flex: 1; min-width: 240px; }
.name-input { width: 180px; flex: none; }

.code-block {
  background: var(--panel-3);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px;
  margin: 0;
  max-height: 70vh;
  overflow: auto;
  font-family: ui-monospace, Consolas, monospace;
  font-size: 12.5px;
  line-height: 1.6;
  color: var(--text);
  white-space: pre;
}
.code-block.viewer { max-height: 74vh; }

/* ================= 总览 ================= */
.stat-row { margin-bottom: 16px; }
.stat-card { position: relative; overflow: hidden; }
.stat-card::after {
  content: '';
  position: absolute;
  inset: 0;
  pointer-events: none;
  background: radial-gradient(120px 80px at 100% 0%, var(--accent-soft), transparent 70%);
}
.stat-label {
  font-size: 11px;
  color: var(--muted);
  margin-bottom: 8px;
  text-transform: uppercase;
  letter-spacing: .06em;
}
.stat-value {
  font-size: 26px;
  font-weight: 700;
  font-family: ui-monospace, Consolas, monospace;
  color: var(--text-bright);
  text-shadow: 0 0 22px var(--accent-soft);
}
.stat-value.small { font-size: 20px; }
.stat-sub { font-size: 12px; color: var(--muted); margin-top: 6px; }
.ban-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.ban-chip { font-family: ui-monospace, Consolas, monospace; }
.chip-reason { opacity: .65; font-size: 11px; margin-left: 4px; }

/* ================= 白名单分组选项卡 ================= */
.wl-tabs { margin-top: 12px; }
.wl-tabs :deep(.el-tabs__item) { height: 42px; }
.wl-tab-label { display: inline-flex; align-items: center; gap: 8px; }
.wl-badge :deep(.el-badge__content) {
  position: static;
  transform: none;
  background: var(--accent-soft);
  color: var(--accent);
  border: 1px solid var(--border-glow);
}
.wl-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 4px 2px 14px;
}
.wl-head-name {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 600;
  color: var(--text-bright);
}
.wl-head-note { font-size: 12px; color: var(--muted); margin-top: 4px; }
.wl-head-actions { display: flex; gap: 8px; }

/* ================= 配置 ================= */
.config-tabs :deep(.el-tabs__header) { margin-bottom: 18px; }
.config-tabs :deep(.el-tabs__item) { font-size: 14px; }
.tab-count {
  display: inline-block;
  margin-left: 6px;
  min-width: 18px;
  padding: 0 6px;
  font-size: 11px;
  font-family: ui-monospace, Consolas, monospace;
  line-height: 16px;
  text-align: center;
  color: var(--accent);
  background: var(--accent-soft);
  border-radius: 9px;
}
.save-bar {
  position: sticky;
  bottom: -20px;
  margin: 0 -20px -20px;
  padding: 12px 20px;
  background: color-mix(in srgb, var(--bg) 92%, transparent);
  border-top: 1px solid var(--border);
  backdrop-filter: blur(6px);
  display: flex;
  justify-content: flex-end;
}

/* ================= IP 集合 ================= */
.set-list { display: flex; flex-direction: column; gap: 6px; max-height: 560px; overflow-y: auto; }
.set-item {
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: var(--panel-2);
  cursor: pointer;
  transition: border-color .15s, background .15s;
}
.set-item:hover { border-color: var(--border-glow); background: var(--panel); }
.set-item.active {
  border-color: var(--accent);
  background: var(--accent-soft);
  box-shadow: inset 0 0 0 1px var(--accent-soft), 0 0 16px -8px var(--accent-glow);
}
.set-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.set-name { font-size: 13px; color: var(--text-bright); }
.set-sub { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 6px; }
.set-purpose { font-size: 11.5px; color: var(--muted); margin-top: 4px; }
.set-ops {
  display: flex;
  justify-content: flex-end;
  gap: 2px;
  margin-top: 6px;
  border-top: 1px dashed var(--border);
  padding-top: 4px;
}
.filter-input { width: 150px; }
.pad { padding: 24px 0; text-align: center; }
.member-meta { font-size: 12px; color: var(--muted); margin-bottom: 10px; }

/* ================= 运维工具 ================= */
.tools-filter { display: flex; gap: 8px; align-items: center; }
.cat-tabs { margin-bottom: 12px; }
.tools-note { margin-bottom: 16px; }
.tool-group { margin-bottom: 18px; }
.tool-cat-title {
  font-size: 13px; color: var(--accent); margin: 0 0 10px;
  text-transform: uppercase; letter-spacing: .05em;
}
.tool-card { margin-bottom: 14px; height: 100%; }
.tool-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
.tool-name { font-size: 14px; font-weight: 700; color: var(--text-bright); }
.tool-summary { font-size: 12.5px; color: var(--muted); margin: 0 0 8px; line-height: 1.6; }
.tool-tips { margin: 0 0 10px; padding-left: 18px; font-size: 12px; color: var(--text); line-height: 1.6; }
.tool-examples { display: flex; flex-wrap: wrap; gap: 6px; }
.tool-tty { font-size: 11.5px; color: var(--warn); margin: 8px 0 0; }
.tool-more { margin-top: 12px; }
.install-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin-bottom: 4px; }
.install-cmd { display: flex; align-items: flex-start; gap: 6px; margin-bottom: 8px; }
.inline-code {
  flex: 1; background: var(--panel-3); border: 1px solid var(--border);
  border-radius: 6px; padding: 8px 10px; font-size: 12px; white-space: pre-wrap;
}
.tool-cmd-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  background: var(--panel-3); border: 1px solid var(--border); border-radius: 7px;
  padding: 8px 12px; margin-bottom: 10px; font-size: 12.5px;
}
.tool-out-err { margin-bottom: 10px; }

/* ================= 安全扫描 ================= */
.sec-summary { margin-bottom: 16px; }
.sec-list { display: flex; flex-direction: column; gap: 12px; }
.sec-item { position: relative; overflow: hidden; }
.sec-item::before { content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; background: var(--border); }
.sec-item.sev-danger::before { background: var(--danger); box-shadow: 0 0 12px var(--danger); }
.sec-item.sev-warn::before { background: var(--warn); box-shadow: 0 0 12px var(--warn); }
.sec-item.sev-info::before { background: var(--accent); }
.sec-item.sev-ok::before { background: var(--ok); }
.sec-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.sec-title { font-weight: 600; color: var(--text-bright); }
.sec-detail { font-size: 13px; color: var(--text); margin: 0 0 8px; line-height: 1.6; word-break: break-word; }
.sec-advice { margin: 0 0 8px; padding-left: 18px; font-size: 12.5px; color: var(--muted); line-height: 1.6; }
.code-block.small { font-size: 12px; max-height: 260px; }

/* ================= 日志分析 ================= */
.log-src-list { display: flex; flex-direction: column; gap: 6px; max-height: 560px; overflow-y: auto; }
.log-src {
  padding: 9px 10px; border-radius: 8px; border: 1px solid transparent;
  background: var(--panel-2); cursor: pointer; transition: border-color .15s, background .15s;
}
.log-src:hover { border-color: var(--border-glow); background: var(--panel); }
.log-src.active { border-color: var(--accent); background: var(--accent-soft); }
.log-src-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.log-src-name { font-size: 13px; color: var(--text-bright); font-weight: 500; }
.log-src-path { margin-top: 3px; word-break: break-all; }
.log-stats { margin-bottom: 4px; }
.log-stat { background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px; text-align: center; }
.log-stat-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.log-stat-val { font-family: ui-monospace, Consolas, monospace; font-size: 18px; font-weight: 700; color: var(--text-bright); margin-top: 4px; }
.log-stat-val.danger { color: var(--danger); }
.sample-line { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.log-tail { max-height: 360px; }

/* 实时日志布局 */
.logs-page .src-card { height: 100%; }
.log-main { display: flex; flex-direction: column; }
.log-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.log-toolbar-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
.log-toolbar-left .accent-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 380px; }
.log-toolbar-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kw-input { width: 200px; }
.log-statsbar {
  display: flex; align-items: center; gap: 16px; flex-wrap: wrap;
  font-size: 12px; color: var(--muted); padding: 8px 2px 10px;
  border-bottom: 1px solid var(--border-soft); margin-bottom: 10px;
}
.log-statsbar b { color: var(--text-bright); }
.log-statsbar .spacer { flex: 1; }
.text-danger, .log-statsbar .text-danger b { color: var(--danger); }
.kw-hint { display: inline-flex; align-items: center; gap: 4px; }
.log-err { margin-bottom: 8px; }
.log-view {
  height: 46vh; min-height: 280px; overflow-y: auto;
  background: var(--panel-3); border: 1px solid var(--border); border-radius: 8px;
  font-family: ui-monospace, Consolas, monospace; font-size: 12px; line-height: 1.6;
  padding: 6px 0;
}
.log-line { display: flex; gap: 10px; padding: 0 10px; white-space: pre-wrap; word-break: break-all; }
.log-line:hover { background: rgba(56,189,248,.05); }
.log-no {
  flex: none; color: var(--muted); opacity: .5; text-align: right; min-width: 42px;
  user-select: none;
}
.log-text { flex: 1; color: var(--text); }
.log-empty { color: var(--muted); text-align: center; padding: 40px; font-family: var(--el-font-family, sans-serif); }
.log-hl { background: rgba(245,158,11,.3); color: var(--warn); border-radius: 2px; padding: 0 1px; }

.ai-card { margin-top: 16px; }
/* 悬浮 AI 按钮与对话弹窗 */
.ai-fab {
  position: fixed; right: 24px; bottom: 24px; z-index: 1800;
  width: 52px; height: 52px; border-radius: 50%;
  display: flex; align-items: center; justify-content: center;
  background: linear-gradient(135deg, var(--accent), var(--accent-2));
  color: #04121d; cursor: pointer;
  box-shadow: 0 8px 24px var(--accent-glow);
  transition: transform .15s, box-shadow .15s;
}
.ai-fab:hover { transform: translateY(-2px); box-shadow: 0 12px 32px var(--accent-glow); }
.ai-fab.open { opacity: .85; }

/* 总览：规则日志统计 */
.rlsum-total { font-size: 13px; color: var(--muted); margin-bottom: 12px; }
.rlsum-total b { color: var(--text-bright); font-size: 18px; }
.rlsum-kinds { margin-bottom: 14px; }
.rlsum-kind {
  display: flex; align-items: center; gap: 6px; padding: 8px 10px; margin-bottom: 8px;
  background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px;
}
.rlsum-kind-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); flex: none; }
.rlsum-kind-dot.k-rate { background: var(--danger); }
.rlsum-kind-dot.k-conn { background: var(--danger); }
.rlsum-kind-dot.k-portlimit { background: var(--warn); }
.rlsum-kind-dot.k-icmp { background: var(--accent); }
.rlsum-kind-dot.k-scan { background: var(--purple); }
.rlsum-kind-label { flex: 1; font-size: 12.5px; color: var(--muted); }
.rlsum-kind-num { font-weight: 700; color: var(--text-bright); }
.rlsum-sub { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin-bottom: 8px; }
.rlsum-bars { display: flex; flex-direction: column; gap: 6px; }
.rlsum-bar-row { display: flex; align-items: center; gap: 8px; }
.rlsum-bar-name { width: 130px; flex: none; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rlsum-bar-track { flex: 1; height: 8px; background: var(--panel-2); border-radius: 4px; overflow: hidden; }
.rlsum-bar { height: 100%; background: linear-gradient(90deg, var(--accent), var(--accent-2)); border-radius: 4px; }
.rlsum-bar.port { background: linear-gradient(90deg, var(--purple), var(--accent)); }
.rlsum-bar-num { width: 44px; text-align: right; font-size: 12px; color: var(--text-bright); }
.rlsum-hour { margin-top: 16px; }
.rlsum-hour-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.rlsum-hour-filter { display: flex; gap: 4px; flex-wrap: wrap; }
.rlsum-hour-filter .el-button { padding: 4px 10px; }
.rlsum-custom-range { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
.rlsum-line-wrap { --line-color: var(--accent); display: flex; gap: 8px; position: relative; }
.rlsum-line-wrap.k-rate, .rlsum-line-wrap.k-conn { --line-color: var(--danger); }
.rlsum-line-wrap.k-portlimit { --line-color: var(--warn); }
.rlsum-line-wrap.k-icmp { --line-color: var(--accent); }
.rlsum-line-wrap.k-scan { --line-color: var(--purple); }
.rlsum-line-yaxis { position: relative; width: 34px; flex: none; height: 120px; margin-bottom: 20px; }
.rlsum-line-yaxis span { position: absolute; right: 0; transform: translateY(-50%); font-size: 10px; color: var(--muted); font-family: ui-monospace, Consolas, monospace; line-height: 1; }
.rlsum-line-yaxis span:last-child { transform: translateY(-100%); }
.rlsum-line-plot { position: relative; flex: 1; min-width: 0; height: 120px; margin-bottom: 20px; }
.rlsum-line { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; }
.rlsum-grid { stroke: var(--border); stroke-width: 1; stroke-dasharray: 3 4; vector-effect: non-scaling-stroke; }
.rlsum-area { fill: var(--line-color); fill-opacity: .14; }
.rlsum-poly { fill: none; stroke: var(--line-color); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; vector-effect: non-scaling-stroke; }
.rlsum-dot { position: absolute; width: 6px; height: 6px; border-radius: 50%; background: var(--line-color); border: 1px solid var(--panel-solid); transform: translate(-50%, -50%); box-sizing: border-box; pointer-events: none; transition: width .1s, height .1s; z-index: 2; }
.rlsum-dot.zero { opacity: .4; }
.rlsum-dot.active { width: 10px; height: 10px; border-width: 2px; box-shadow: 0 0 0 3px var(--accent-soft); }
.rlsum-hit { position: absolute; top: 0; bottom: 0; width: 14px; transform: translateX(-50%); z-index: 3; cursor: crosshair; }
.rlsum-tip {
  position: absolute; z-index: 10; transform: translate(10px, -50%);
  min-width: 150px; max-width: 240px; padding: 8px 10px; border-radius: 8px;
  background: var(--panel-solid); border: 1px solid var(--border); box-shadow: var(--shadow);
  pointer-events: none;
}
.rlsum-tip.flipx { transform: translate(calc(-100% - 10px), -50%); }
.rlsum-tip.flipy { transform: translate(10px, 0); }
.rlsum-tip.flipx.flipy { transform: translate(calc(-100% - 10px), 0); }
.rlsum-tip-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; font-size: 11px; color: var(--muted); margin-bottom: 6px; }
.rlsum-tip-total { color: var(--text-bright); font-weight: 700; font-family: ui-monospace, Consolas, monospace; }
.rlsum-tip-rows { display: flex; flex-direction: column; gap: 4px; }
.rlsum-tip-row { display: flex; align-items: center; gap: 6px; font-size: 11.5px; }
.rlsum-tip-label { flex: 1; color: var(--text); }
.rlsum-tip-count { color: var(--text-bright); font-weight: 600; }
.rlsum-tip-empty { font-size: 11.5px; color: var(--muted); }
.rlsum-peak { position: absolute; transform: translate(-50%, -160%); padding: 0 4px; border-radius: 4px; background: var(--panel-2); border: 1px solid var(--border); color: var(--text-bright); font-size: 10px; font-family: ui-monospace, Consolas, monospace; line-height: 16px; white-space: nowrap; pointer-events: none; }
.rlsum-line-xaxis { position: absolute; left: 0; right: 0; top: 100%; height: 20px; }
.rlsum-line-xaxis span { position: absolute; transform: translateX(-50%); font-size: 10px; color: var(--muted); font-family: ui-monospace, Consolas, monospace; white-space: nowrap; }
.rlsum-line-xaxis span:first-child { transform: translateX(0); }
.rlsum-line-xaxis span:last-child { transform: translateX(-100%); }
.ai-head-actions { display: flex; align-items: center; gap: 8px; }
.ai-actions { margin-top: 10px; }
.ai-result { margin-top: 12px; }
.src-alert { margin-bottom: 12px; }
.src-row { display: flex; gap: 8px; margin-bottom: 8px; align-items: center; }
.src-name { width: 160px; flex: none; }

/* ================= 冲突检测 ================= */
.conflict-alert { margin-bottom: 16px; }
.conflict-item { margin-bottom: 12px; position: relative; overflow: hidden; }
.conflict-item::before {
  content: '';
  position: absolute;
  left: 0; top: 0; bottom: 0;
  width: 3px;
  background: var(--border);
}
.conflict-item.danger::before { background: var(--danger); box-shadow: 0 0 14px var(--danger); }
.conflict-item.warn::before { background: var(--warn); box-shadow: 0 0 14px var(--warn); }
.conflict-item.info::before { background: var(--accent); }
.conflict-item.ok::before { background: var(--ok); }
.conflict-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
.sev-dot { width: 8px; height: 8px; border-radius: 50%; flex: none; }
.sev-dot.danger { background: var(--danger); box-shadow: 0 0 8px var(--danger); }
.sev-dot.warn { background: var(--warn); box-shadow: 0 0 8px var(--warn); }
.sev-dot.info, .sev-dot.ok { background: var(--ok); }
.conflict-name { font-weight: 600; font-size: 13.5px; color: var(--text-bright); flex: 1; }
.conflict-detail { font-size: 12.5px; color: var(--muted); line-height: 1.6; margin: 0 0 8px; }
.conflict-hints { margin: 0; padding-left: 18px; font-size: 12px; }
.conflict-hints li { margin-bottom: 4px; line-height: 1.5; }

/* ================= 运行状态 ================= */
.status-alert { margin-bottom: 16px; }
.snap { display: flex; flex-direction: column; gap: 16px; }
.snap-title { font-size: 13px; color: var(--muted); margin: 0 0 8px; font-weight: 500; }

/* ================= 备份 ================= */
.files-cell { display: flex; flex-wrap: wrap; gap: 8px; }
.file-chip { font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.log-cell { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

/* ================= 规则日志 ================= */
.rulelog-tip { margin-bottom: 12px; }
.rulelog-head-actions { display: flex; align-items: center; gap: 10px; }
.rulelog-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
.rulelog-search { flex: 1; min-width: 220px; max-width: 420px; }
.rulelog-range { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.rulelog-dt { width: 170px !important; }
.rulelog-total { font-size: 12.5px; color: var(--muted); }
.rulelog-total b { color: var(--text-bright); font-family: ui-monospace, Consolas, monospace; }
.rulog-toggle { display: flex; align-items: center; flex-wrap: wrap; }
.hlp-head-actions { display: flex; align-items: center; gap: 10px; }
.hlp-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin: 4px 0 14px; }
.hlp-toolbar-right { display: flex; gap: 8px; flex-wrap: wrap; }
.hlp-backend { line-height: 1.5; }
.hlp-stats { margin-top: 16px; }
.dns-form { max-width: 720px; }
.dns-actions { display: flex; gap: 10px; margin: 6px 0 10px; }
.dns-raw { max-height: 220px; }
.notify-form { max-width: 620px; }
.notify-actions { display: flex; gap: 10px; margin-top: 6px; }
.rulelog-pager { display: flex; justify-content: flex-end; margin-top: 12px; }
.kind-tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.rulelog-msg {
  white-space: pre-wrap;
  word-break: break-all;
  line-height: 1.5;
  color: var(--muted);
}
.kind-count {
  display: inline-block; margin-left: 4px; padding: 0 6px; border-radius: 9px;
  background: var(--accent-soft); color: var(--accent);
  font-family: ui-monospace, Consolas, monospace; font-size: 11px; line-height: 16px;
}

/* ================= 响应式 ================= */
/* 移动端抽屉侧栏 */
.sidebar.mobile-drawer {
  position: fixed;
  top: 0;
  left: 0;
  bottom: 0;
  height: 100dvh;
  z-index: 2100;
  transform: translateX(-100%);
  transition: transform .22s ease;
  box-shadow: 8px 0 40px -10px var(--accent-glow);
}
.sidebar.mobile-drawer.drawer-open { transform: translateX(0); }
.drawer-mask {
  position: fixed;
  inset: 0;
  background: var(--overlay);
  z-index: 2050;
  backdrop-filter: blur(2px);
}
.hamburger { margin-right: 2px; }

@media (max-width: 900px) {
  .page-main { padding: 14px; }
  .save-bar { margin: 0 -14px -14px; padding: 10px 14px; }
  .name-input { width: 100%; }
  .rule-title { flex-direction: column; }
  .filter-input { width: 120px; }
}

@media (max-width: 768px) {
  /* 布局横向不再为侧栏预留空间，彻底消除横向溢出 */
  .layout.mobile { display: block; }
  .layout.mobile .main-container { width: 100%; }
  .topbar { padding: 0 12px; }
  .page-main { padding: 12px; overflow-x: hidden; }
  .page { min-width: 0; }
  /* 表格在窄屏可横向滚动而不撑破页面 */
  :deep(.el-table) { width: 100%; }
  :deep(.el-tabs__nav-wrap) { overflow-x: auto; }
  .save-bar { margin: 0 -12px -12px; padding: 10px 12px; }
}

@media (max-width: 640px) {
  .page-title { font-size: 15px; }
  .stat-value { font-size: 22px; }
  .stat-value.small { font-size: 17px; }
  .toolbar { flex-direction: column; align-items: stretch; }
  .topbar-actions .el-tag { display: none; }
}

</style>

<style>
/* 全局：Element Plus 弹窗会 teleport 到 body，scoped 样式不生效，因此 AI 对话弹窗的响应式规则放这里 */
/* AI 对话弹窗（teleport 到 body，需全局样式） */
.ai-chat-head { display: flex; flex-direction: column; gap: 2px; }
.ai-chat-title { display: inline-flex; align-items: center; font-weight: 600; font-size: 15px; color: var(--text-bright); }
.ai-chat-sub { font-size: 11.5px; color: var(--muted); }
.ai-chat-filebar { display: flex; align-items: center; gap: 8px; padding: 6px 8px; margin-bottom: 8px; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; }
.ai-file-select { flex: 1; min-width: 0; }
.ai-chat-body { height: 46vh; min-height: 220px; overflow-y: auto; padding: 4px 2px; display: flex; flex-direction: column; gap: 12px; }
.ai-chat-empty { color: var(--muted); font-size: 12.5px; padding: 6px 0; }
.ai-quick { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
.ai-msg { display: flex; gap: 10px; align-items: flex-start; }
.ai-msg-role { flex: none; width: 30px; height: 30px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 600; background: var(--panel-2); color: var(--muted); margin-top: 2px; }
.ai-msg.user .ai-msg-role { background: var(--accent-soft); color: var(--accent); }
.ai-msg.assistant .ai-msg-role { background: var(--panel-2); color: var(--accent); }
.ai-msg-body { flex: 1; min-width: 0; }
.ai-msg-content { white-space: pre-wrap; word-break: break-word; font-size: 13px; line-height: 1.7; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; color: var(--text); }
.ai-msg.user .ai-msg-content { background: var(--accent-soft); border-color: var(--border-glow); }
.ai-msg-content.typing { color: var(--muted); }
.ai-msg-content.md { white-space: normal; }
.ai-msg-content.md strong { color: var(--text-bright); }
.ai-msg-content .md-h1, .ai-msg-content .md-h2, .ai-msg-content .md-h3 { font-weight: 600; color: var(--text-bright); margin: 6px 0 4px; }
.ai-msg-content .md-h1 { font-size: 15px; }
.ai-msg-content .md-h2 { font-size: 14px; }
.ai-msg-content .md-h3 { font-size: 13.5px; }
.ai-msg-content .md-li { margin: 2px 0; padding-left: 4px; }
.ai-msg-content .md-inline { background: var(--panel-3); border: 1px solid var(--border); border-radius: 4px; padding: 1px 5px; font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.ai-msg-content .md-code { background: var(--panel-3); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; margin: 6px 0; overflow-x: auto; }
.ai-msg-content .md-code code { font-family: ui-monospace, Consolas, monospace; font-size: 12px; white-space: pre; }
.ai-msg-content a { color: var(--accent); }
.ai-cursor { display: inline-block; color: var(--accent); animation: aiBlink 1s steps(2) infinite; margin-left: 2px; }
@keyframes aiBlink { 50% { opacity: 0; } }
.ai-dots { display: inline-flex; gap: 3px; vertical-align: middle; margin-right: 4px; }
.ai-dots i { width: 5px; height: 5px; border-radius: 50%; background: var(--accent); display: inline-block; animation: aiDot 1.2s infinite ease-in-out; }
.ai-dots i:nth-child(2) { animation-delay: .2s; }
.ai-dots i:nth-child(3) { animation-delay: .4s; }
@keyframes aiDot { 0%,80%,100% { opacity: .25; transform: scale(.8); } 40% { opacity: 1; transform: scale(1); } }
.ai-reasoning { margin-bottom: 6px; }
.ai-reasoning .el-collapse-item__header { height: 28px; font-size: 12px; color: var(--muted); background: transparent; border-bottom: none; }
.ai-reasoning .el-collapse-item__wrap { border-bottom: none; background: transparent; }
.ai-reasoning .el-collapse-item__content { padding-bottom: 4px; }
.ai-reasoning-text { font-size: 12px; line-height: 1.6; color: var(--muted); white-space: pre-wrap; border-left: 2px solid var(--border); padding-left: 8px; }
.ai-chat-input { display: flex; gap: 10px; align-items: flex-end; margin-top: 10px; }
.ai-chat-input textarea { font-family: inherit; }
.ai-chat-input .el-button { flex: none; height: 44px; }
.ai-chat-foot { display: flex; align-items: center; gap: 8px; }
.ai-chat-foot .spacer { flex: 1; }
.ai-chat-disabled { padding: 6px 2px; }

@media (max-width: 640px) {
  .ai-fab { right: 16px !important; bottom: 16px !important; width: 48px; height: 48px; }
  .ai-chat-dialog {
    --el-dialog-width: 100vw !important;
    --el-dialog-margin-top: 0 !important;
    width: 100vw !important;
    max-width: 100vw !important;
    margin: 0 !important;
    border-radius: 0 !important;
    height: 100dvh !important;
    max-height: 100dvh !important;
    top: 0 !important;
    display: flex; flex-direction: column;
  }
  .ai-chat-dialog .el-dialog__body { flex: 1; display: flex; flex-direction: column; min-height: 0; padding: 12px; }
  .ai-chat-dialog .el-dialog__header { padding: 12px 14px 8px; }
  .ai-chat-dialog .ai-chat-body { height: auto !important; flex: 1; min-height: 0; overflow-y: auto; }
  .ai-chat-dialog .ai-chat-input { gap: 8px; }
  .ai-chat-dialog .ai-chat-input textarea { font-size: 16px !important; }
  .ai-chat-dialog .ai-chat-input .el-button { height: 44px; }
  .ai-chat-dialog .ai-msg-role { width: 26px; height: 26px; font-size: 11px; }
  .ai-chat-dialog .ai-msg-content { font-size: 14px; }
  .ai-chat-dialog .ai-quick .el-button { flex: 1 1 auto; }
  .ai-chat-dialog .ai-chat-foot { flex-wrap: wrap; }
}
</style>
