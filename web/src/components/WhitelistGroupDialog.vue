<script setup>
import { ref } from 'vue'
import { notify } from '../toast'

const props = defineProps({
  visible: { type: Boolean, default: false },
  mode: { type: String, default: 'edit' }, // create | edit
  group: { type: Object, default: () => ({ name: '', note: '', entries: [] }) },
})
const emit = defineEmits(['update:visible', 'save'])

const bulk = ref('')
const bulkNote = ref('')
const bulkErr = ref('')
const ipRe = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/

function close() {
  emit('update:visible', false)
}

function bulkAdd() {
  bulkErr.value = ''
  const items = bulk.value
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (!items.length) return
  const existing = new Set(props.group.entries.map((e) => e.ip))
  let added = 0
  const bad = []
  for (const ip of items) {
    if (!ipRe.test(ip)) {
      bad.push(ip)
      continue
    }
    if (!existing.has(ip)) {
      props.group.entries.push({ ip, note: bulkNote.value.trim() })
      existing.add(ip)
      added++
    }
  }
  bulk.value = ''
  bulkNote.value = ''
  if (bad.length) bulkErr.value = `格式不正确已跳过：${bad.slice(0, 5).join('、')}${bad.length > 5 ? '…' : ''}`
  if (added) notify(`已加入 ${added} 个 IP`, 'success')
}

function removeEntry(idx) {
  props.group.entries.splice(idx, 1)
}

function save() {
  if (!props.group.name.trim()) {
    notify('请填写分组名称', 'warning')
    return
  }
  emit('save')
  close()
}
</script>

<template>
  <el-dialog
    :model-value="visible"
    :title="mode === 'create' ? '新增白名单分组' : '编辑白名单分组'"
    width="min(760px, 94vw)"
    top="6vh"
    @update:model-value="(v) => emit('update:visible', v)"
  >
    <el-form label-position="top">
      <el-row :gutter="12">
        <el-col :xs="24" :sm="10">
          <el-form-item label="分组名称" required>
            <el-input v-model="group.name" placeholder="例如：内网 / 办公出口" maxlength="40" show-word-limit />
          </el-form-item>
        </el-col>
        <el-col :xs="24" :sm="14">
          <el-form-item label="分组备注">
            <el-input v-model="group.note" placeholder="用途说明（可选）" maxlength="100" show-word-limit />
          </el-form-item>
        </el-col>
      </el-row>
    </el-form>

    <el-divider content-position="left"><span class="divider-text">批量加入 IP</span></el-divider>
    <el-row :gutter="12">
      <el-col :xs="24" :sm="15">
        <el-input
          v-model="bulk"
          type="textarea"
          :rows="3"
          class="bulk-area"
          placeholder="1.1.1.1&#10;2.2.2.2&#10;10.0.0.0/8&#10;（一行一个，或空格/逗号分隔）"
        />
      </el-col>
      <el-col :xs="24" :sm="9">
        <div class="bulk-side">
          <el-input v-model="bulkNote" placeholder="统一备注（可选）" />
          <el-button type="primary" @click="bulkAdd">
            <el-icon><Plus /></el-icon>&nbsp;批量加入
          </el-button>
        </div>
      </el-col>
    </el-row>
    <el-alert v-if="bulkErr" :title="bulkErr" type="warning" :closable="false" show-icon class="bulk-err" />

    <el-divider content-position="left">
      <span class="divider-text">IP 列表（{{ group.entries.length }}）</span>
    </el-divider>
    <el-table :data="group.entries" size="small" max-height="320" empty-text="暂无 IP，可在上方批量加入">
      <el-table-column label="IP / CIDR" width="240">
        <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
      </el-table-column>
      <el-table-column label="备注">
        <template #default="{ row }">
          <el-input
            :model-value="row.note"
            size="small"
            placeholder="备注（可空）"
            @update:model-value="(v) => (row.note = v)"
          />
        </template>
      </el-table-column>
      <el-table-column width="80" align="right">
        <template #default="{ $index }">
          <el-button type="danger" plain size="small" @click="removeEntry($index)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>

    <template #footer>
      <el-button @click="close">取消</el-button>
      <el-button type="primary" @click="save">
        {{ mode === 'create' ? '创建分组' : '保存' }}
      </el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.mono { font-family: ui-monospace, Consolas, monospace; }
.divider-text { font-size: 12px; color: var(--muted); }
.bulk-area :deep(textarea) { font-family: ui-monospace, Consolas, monospace; }
.bulk-side { display: flex; flex-direction: column; gap: 8px; }
.bulk-err { margin-top: 10px; }
@media (max-width: 640px) {
  .bulk-side { margin-top: 8px; }
}
</style>
