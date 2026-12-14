import puppeteer from 'puppeteer-core'

const BASE = process.env.BASE
const PASS = process.env.PASS
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
const browser = await puppeteer.launch({ executablePath: EDGE, headless: 'new', args: ['--no-sandbox', '--disable-gpu'] })
const page = await browser.newPage()
await page.setViewport({ width: 1440, height: 900 })
const errors = []
page.on('pageerror', (e) => errors.push('pageerror: ' + e.message))
page.on('console', (m) => { if (m.type() === 'error' && !/favicon|net::ERR|401/.test(m.text())) errors.push('console: ' + m.text()) })

await page.goto(BASE, { waitUntil: 'networkidle2' })
await page.waitForSelector('.el-input')
const inputs = await page.$$('.el-input input')
await inputs[0].click({ clickCount: 3 })
await page.keyboard.down('Control'); await page.keyboard.press('KeyA'); await page.keyboard.up('Control')
await page.keyboard.press('Backspace')
await inputs[0].type('admin')
await inputs[1].click(); await inputs[1].type(PASS)
await page.keyboard.press('Enter')
await page.waitForSelector('.el-menu', { timeout: 15000 })

const report = { menus: await page.$$eval('.el-menu-item', (e) => e.map((x) => x.textContent.trim())) }

const clickMenu = (t) => page.evaluate((label) => {
  const el = [...document.querySelectorAll('.el-menu-item')].find((i) => i.textContent.trim() === label)
  if (!el) return false
  el.click(); return true
}, t)

// 安全扫描
await clickMenu('安全扫描')
await new Promise((r) => setTimeout(r, 900))
report.security = await page.evaluate(() => ({
  cards: document.querySelectorAll('.sec-item').length,
  hasAlert: !!document.querySelector('.sec-summary'),
  hasFilter: document.querySelectorAll('.el-radio-button').length,
}))

// 日志分析
await clickMenu('日志分析')
await new Promise((r) => setTimeout(r, 1200))
report.logs = await page.evaluate(() => ({
  sources: document.querySelectorAll('.log-src').length,
  hasAI: !!document.querySelector('.ai-card'),
  aiTag: document.querySelector('.ai-card .el-tag')?.textContent?.trim(),
  hasEmpty: !!document.querySelector('.pad'),
}))

// 打开来源白名单弹窗
report.srcDialogOpen = await page.evaluate(() => {
  const btns = [...document.querySelectorAll('.card-header .el-button')]
  // 第一个卡片头里的设置按钮
  const setBtn = btns[0]
  if (setBtn) { setBtn.click(); return true }
  return false
})
await new Promise((r) => setTimeout(r, 500))
report.srcDialog = await page.evaluate(() => ({
  open: !!document.querySelector('.el-dialog__title'),
  rows: document.querySelectorAll('.src-row').length,
}))

// 运维工具页也确认
await clickMenu('运维工具')
await new Promise((r) => setTimeout(r, 900))
report.tools = await page.evaluate(() => ({
  cards: document.querySelectorAll('.tool-card').length,
  groups: document.querySelectorAll('.tool-group').length,
}))

report.errors = errors
console.log(JSON.stringify(report, null, 2))
await browser.close()
process.exit(errors.length ? 1 : 0)
