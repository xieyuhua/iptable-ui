import { ref, watch } from 'vue'

const KEY = 'fw_ui_theme'
const stored = localStorage.getItem(KEY) || 'dark'
export const themeMode = ref(stored)

const media = window.matchMedia('(prefers-color-scheme: light)')

function resolve(mode) {
  if (mode === 'system') return media.matches ? 'light' : 'dark'
  return mode
}

// Element Plus 通过 html.dark 切换暗色；本应用同时用 data-theme 驱动自定义变量
function apply() {
  const effective = resolve(themeMode.value)
  const html = document.documentElement
  html.dataset.theme = effective
  html.classList.toggle('dark', effective === 'dark')
}

export function applyTheme() {
  apply()
}

export function setTheme(mode) {
  themeMode.value = mode
  localStorage.setItem(KEY, mode)
}

media.addEventListener('change', () => {
  if (themeMode.value === 'system') apply()
})

watch(themeMode, apply, { immediate: true })
