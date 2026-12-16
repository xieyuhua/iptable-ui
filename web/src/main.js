import { createApp } from 'vue'

// 按需引入 Element Plus 的基础样式（组件样式由 unplugin 自动注入）
import 'element-plus/theme-chalk/base.css'
import 'element-plus/theme-chalk/dark/css-vars.css'

// 仅注册实际用到的图标
import {
  DataBoard, Setting, Document, CircleCloseFilled, Collection, WarningFilled,
  Odometer, Box, User, SwitchButton, Expand, Fold, VideoPlay, Refresh, Plus, Tickets,
  Check, Moon, Sunny, Monitor, Lock, Delete, FolderAdd, Promotion, Edit, Tools, CopyDocument, MagicStick, Search, Bell, View, Connection,
} from '@element-plus/icons-vue'

import App from './App.vue'
import './theme'
import './style.css'

const icons = {
  DataBoard, Setting, Document, CircleCloseFilled, Collection, WarningFilled,
  Odometer, Box, User, SwitchButton, Expand, Fold, VideoPlay, Refresh, Plus, Tickets,
  Check, Moon, Sunny, Monitor, Lock, Delete, FolderAdd, Promotion, Edit, Tools, CopyDocument, MagicStick, Search, Bell, View, Connection,
}

const app = createApp(App)
for (const [name, comp] of Object.entries(icons)) {
  app.component(name, comp)
}
app.mount('#app')
