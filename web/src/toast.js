// ElMessage 由 unplugin-auto-import 自动注入，无需显式 import。
// 兼容原有调用：notify(message, 'success' | 'error' | 'info' | 'warning')
export function notify(message, type = 'info', timeout = 4000) {
  const map = { success: 'success', error: 'error', info: 'info', warning: 'warning', warn: 'warning' }
  ElMessage({
    message,
    type: map[type] || 'info',
    duration: timeout,
    showClose: true,
    groupable: true,
  })
}

export const toasts = []
