import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import AutoImport from 'unplugin-auto-import/vite'
import Components from 'unplugin-vue-components/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'

// 开发时把 /api 代理到本地 Go 服务；构建产物输出到 dist，由 go:embed 打包。
export default defineConfig({
  plugins: [
    vue(),
    // 自动导入 ElMessage / ElMessageBox 等函数式 API 及其样式
    AutoImport({
      resolvers: [ElementPlusResolver()],
      imports: ['vue'],
      dts: false,
    }),
    // 自动导入模板中使用的 el-* 组件及按需样式
    Components({
      resolvers: [ElementPlusResolver()],
      dts: false,
    }),
  ],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 800,
    rollupOptions: {
      output: {
        manualChunks: {
          vue: ['vue'],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8004',
    },
  },
})
