<script setup>
import { ref } from 'vue'
import { api } from '../api'
import { themeMode, setTheme } from '../theme'

const emit = defineEmits(['logged-in'])

const form = ref({ username: 'admin', password: '' })
const busy = ref(false)
const error = ref('')

async function submit() {
  if (busy.value || !form.value.password) return
  error.value = ''
  busy.value = true
  try {
    const res = await api.login(form.value.username.trim(), form.value.password)
    emit('logged-in', res.username)
  } catch (e) {
    error.value = e.message
  } finally {
    busy.value = false
  }
}

function cycleTheme() {
  const order = ['dark', 'light', 'system']
  setTheme(order[(order.indexOf(themeMode.value) + 1) % order.length])
}
</script>

<template>
  <div class="login-wrap">
    <el-button class="theme-corner" circle text @click="cycleTheme" title="切换主题">
      <el-icon :size="18"><Moon v-if="themeMode === 'dark'" /><Sunny v-else-if="themeMode === 'light'" /><Monitor v-else /></el-icon>
    </el-button>

    <el-card class="login-card" shadow="always">
      <div class="brand">
        <span class="logo">◈</span>
        <div>
          <h1>防火墙管理</h1>
          <p class="sub">FIREWALL CONTROL CENTER</p>
        </div>
      </div>

      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item label="用户名">
          <el-input v-model="form.username" size="large" placeholder="admin">
            <template #prefix><el-icon><User /></el-icon></template>
          </el-input>
        </el-form-item>
        <el-form-item label="密码">
          <el-input
            v-model="form.password"
            type="password"
            size="large"
            show-password
            placeholder="请输入密码"
            @keyup.enter="submit"
          >
            <template #prefix><el-icon><Lock /></el-icon></template>
          </el-input>
        </el-form-item>

        <el-alert v-if="error" :title="error" type="error" :closable="false" show-icon class="err" />

        <el-button
          type="primary"
          size="large"
          class="block"
          :loading="busy"
          :disabled="!form.password"
          @click="submit"
        >
          登 录
        </el-button>
      </el-form>

      <el-divider />
      <p class="hint">
        首次启动时终端会打印随机生成的密码；<br />
        也可通过环境变量 FW_UI_USER / FW_UI_PASSWORD 指定。
      </p>
    </el-card>
  </div>
</template>

<style scoped>
.login-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  position: relative;
}
.theme-corner { position: absolute; top: 16px; right: 16px; }
.login-card {
  width: min(400px, 100%);
  border-radius: 16px !important;
  background: var(--panel) !important;
  backdrop-filter: blur(14px);
}
.brand { display: flex; gap: 12px; align-items: center; margin-bottom: 20px; }
.logo { font-size: 34px; color: var(--accent); text-shadow: 0 0 20px var(--accent-glow); }
h1 {
  font-size: 19px;
  margin: 0 0 2px;
  background: linear-gradient(90deg, var(--text-bright), var(--accent));
  -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
  letter-spacing: .04em;
}
.sub { margin: 0; font-size: 10.5px; letter-spacing: .18em; color: var(--muted); }
.block { width: 100%; margin-top: 8px; letter-spacing: .3em; }
.err { margin-bottom: 12px; }
.hint { color: var(--muted); font-size: 11.5px; line-height: 1.7; margin: 0; text-align: center; }
</style>
