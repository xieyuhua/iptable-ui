// 端口数组 -> 逐行文本（富文本编辑用）
export function formatPorts(arr) {
  return (arr || []).join('\n')
}

// 逐行/空格/逗号文本 -> 去重升序端口数组
export function parsePortText(str) {
  const seen = new Set()
  return String(str)
    .split(/[\s,，]+/)
    .filter(Boolean)
    .map((s) => parseInt(s, 10))
    .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)
    .filter((n) => (seen.has(n) ? false : (seen.add(n), true)))
    .sort((a, b) => a - b)
}

export function clone(v) {
  return JSON.parse(JSON.stringify(v))
}

export function formatBytes(n) {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let v = n
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(i ? 1 : 0)} ${units[i]}`
}

export function formatTime(iso) {
  const d = new Date(iso)
  if (isNaN(d)) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}

// 秒 -> 人类可读时长
export function formatDuration(sec) {
  if (!sec || sec < 0) return '—'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = Math.floor(sec % 60)
  if (d) return `${d}天${h}时`
  if (h) return `${h}时${m}分`
  if (m) return `${m}分${s}秒`
  return `${s}秒`
}
