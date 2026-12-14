<script setup>
import { ref, watch } from 'vue'

const props = defineProps({ modelValue: { type: Array, default: () => [] } })
const emit = defineEmits(['update:modelValue'])

const text = ref((props.modelValue || []).join(','))

watch(
  () => props.modelValue,
  (v) => {
    const cur = normalize(text.value).join(',')
    if (cur !== (v || []).join(',')) text.value = (v || []).join(',')
  }
)

function normalize(s) {
  const seen = new Set()
  return String(s)
    .split(/[\s,，]+/)
    .filter(Boolean)
    .map((x) => parseInt(x, 10))
    .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)
    .filter((n) => (seen.has(n) ? false : (seen.add(n), true)))
    .sort((a, b) => a - b)
}

function onInput(v) {
  text.value = v
  emit('update:modelValue', normalize(v))
}
</script>

<template>
  <el-input
    :model-value="text"
    placeholder="80,443,54126"
    @update:model-value="onInput"
  />
</template>
