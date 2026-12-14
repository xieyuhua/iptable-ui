<script setup>
import { computed } from 'vue'

const props = defineProps({ modelValue: { type: String, default: '' } })
const emit = defineEmits(['update:modelValue'])

const UNITS = [
  { value: 'second', label: '秒' },
  { value: 'minute', label: '分钟' },
  { value: 'hour', label: '小时' },
]

const parsed = computed(() => {
  const m = /^(\d+)\/(second|sec|minute|min|hour|day)$/.exec(props.modelValue || '')
  if (!m) return { value: 60, unit: 'minute' }
  let unit = m[2]
  if (unit === 'sec') unit = 'second'
  if (unit === 'min') unit = 'minute'
  return { value: Number(m[1]), unit }
})

function emitChange(value, unit) {
  if (!value || value < 1) return
  emit('update:modelValue', `${value}/${unit}`)
}
</script>

<template>
  <div class="limit">
    <el-input-number
      :model-value="parsed.value"
      :min="1"
      :max="999999"
      controls-position="right"
      style="flex: 1"
      @update:model-value="(v) => emitChange(v, parsed.unit)"
    />
    <el-select
      :model-value="parsed.unit"
      style="width: 88px; flex: none"
      @update:model-value="(u) => emitChange(parsed.value, u)"
    >
      <el-option v-for="u in UNITS" :key="u.value" :value="u.value" :label="u.label" />
    </el-select>
  </div>
</template>

<style scoped>
.limit { display: flex; gap: 6px; }
</style>
