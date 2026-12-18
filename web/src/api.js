// 统一封装 fetch：凭据随 cookie 走，错误统一抛出。
async function request(method, url, body) {
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  const res = await fetch(url, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  const text = await res.text()
  let data = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = text
  }

  if (!res.ok) {
    const err = new Error(data?.error || `请求失败 (${res.status})`)
    err.status = res.status
    err.details = data?.details
    throw err
  }
  return data
}

export const api = {
  // 认证
  session: () => request('GET', '/api/session'),
  login: (username, password) => request('POST', '/api/login', { username, password }),
  logout: () => request('POST', '/api/logout'),
  updateAccount: (payload) => request('POST', '/api/account', payload),

  meta: () => request('GET', '/api/meta'),
  stats: ({ range, from, to } = {}) => {
    const q = new URLSearchParams()
    if (range) q.set('range', range)
    if (from) q.set('from', String(from))
    if (to) q.set('to', String(to))
    const s = q.toString()
    return request('GET', '/api/stats' + (s ? `?${s}` : ''))
  },
  bans: (limit) => request('GET', `/api/bans?limit=${limit || 200}`),
  ruleLogs: ({ kind, keyword, page, pageSize, range, from, to } = {}) => {
    const q = new URLSearchParams()
    if (kind) q.set('kind', kind)
    if (keyword) q.set('keyword', keyword)
    if (page) q.set('page', String(page))
    if (pageSize) q.set('pageSize', String(pageSize))
    if (range) q.set('range', range)
    if (from) q.set('from', String(from))
    if (to) q.set('to', String(to))
    return request('GET', `/api/rule-logs?${q.toString()}`)
  },
  conflicts: () => request('GET', '/api/conflicts'),
  tools: () => request('GET', '/api/tools'),
  runTool: (name, args) => request('POST', '/api/tools/run', { name, args }),
  securityScan: () => request('GET', '/api/security/scan'),
  logSources: () => request('GET', '/api/logs/sources'),
  setLogSources: (sources) => request('PUT', '/api/logs/sources', { sources }),
  analyzeLog: (path, tailN) => request('POST', '/api/logs/analyze', { path, tailN }),
  streamLog: (payload) => request('POST', '/api/logs/stream', payload),
  aiStatus: () => request('GET', '/api/ai/status'),
  setAIConfig: (payload) => request('PUT', '/api/ai/config', payload),
  aiAnalyze: (payload) => request('POST', '/api/ai/analyze', payload),
  aiChat: (payload) => request('POST', '/api/ai/chat', payload),
  notifyStatus: () => request('GET', '/api/notify/status'),
  setNotifyConfig: (payload) => request('PUT', '/api/notify/config', payload),
  testNotify: () => request('POST', '/api/notify/test'),
  haproxyConfig: () => request('GET', '/api/haproxy/config'),
  saveHAProxyConfig: (cfg) => request('PUT', '/api/haproxy/config', cfg),
  haproxyPreview: () => request('GET', '/api/haproxy/preview'),
  haproxyCheck: () => request('POST', '/api/haproxy/check'),
  haproxyApply: () => request('POST', '/api/haproxy/apply'),
  dnsStatus: () => request('GET', '/api/dns'),
  saveDNS: (payload) => request('PUT', '/api/dns', payload),
  ipsets: () => request('GET', '/api/ipset'),
  ipsetMembers: (name) => request('GET', `/api/ipset/${encodeURIComponent(name)}`),
  createIpSet: (payload) => request('POST', '/api/ipset', payload),
  deleteIpSet: (name) => request('DELETE', `/api/ipset/${encodeURIComponent(name)}`),
  renameIpSet: (name, newName) =>
    request('POST', `/api/ipset/${encodeURIComponent(name)}/rename`, { name: newName }),
  flushIpSet: (name) => request('POST', `/api/ipset/${encodeURIComponent(name)}/flush`),
  addIpSetMember: (name, value, timeout) =>
    request('POST', `/api/ipset/${encodeURIComponent(name)}/members`, { value, timeout }),
  delIpSetMember: (name, member) =>
    request('DELETE', `/api/ipset/${encodeURIComponent(name)}/members/${encodeURIComponent(member)}`),
  updateIpSetMember: (name, member, value, timeout) =>
    request('PUT', `/api/ipset/${encodeURIComponent(name)}/members/${encodeURIComponent(member)}`, { value, timeout }),

  getConfig: () => request('GET', '/api/config'),
  saveConfig: (cfg) => request('PUT', '/api/config', cfg),
  script: () => request('GET', '/api/script'),
  status: () => request('GET', '/api/status'),
  apply: (mode) => request('POST', '/api/apply', { mode }),

  listBackups: () => request('GET', '/api/backups'),
  createBackup: (reason, withRules) => request('POST', '/api/backups', { reason, withRules }),
  viewBackupFile: (id, name) => request('GET', `/api/backups/${id}/files/${encodeURIComponent(name)}`),
  restoreBackup: (id) => request('POST', `/api/backups/${id}/restore`),
  applyBackup: (id) => request('POST', `/api/backups/${id}/apply`),
  deleteBackup: (id) => request('DELETE', `/api/backups/${id}`),
}

// 下载备份：需要带 cookie，用 fetch + blob。
export async function downloadBackup(id, filename) {
  const res = await fetch(`/api/backups/${id}/download`, { credentials: 'same-origin' })
  if (!res.ok) throw new Error(`下载失败 (${res.status})`)
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename || `firewall-backup-${id}.zip`
  a.click()
  URL.revokeObjectURL(url)
}
