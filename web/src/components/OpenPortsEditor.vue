<script setup>
import { ref, watch } from 'vue'
import { parsePortText } from '../utils'

const props = defineProps({
  tcp: { type: Array, default: () => [] },
  udp: { type: Array, default: () => [] },
})
const emit = defineEmits(['update', 'change'])

const tcpText = ref((props.tcp || []).join('\n'))
const udpText = ref((props.udp || []).join('\n'))

function syncFromProps() {
  if (parsePortText(tcpText.value).join(',') !== (props.tcp || []).join(',')) {
    tcpText.value = (props.tcp || []).join('\n')
  }
  if (parsePortText(udpText.value).join(',') !== (props.udp || []).join(',')) {
    udpText.value = (props.udp || []).join('\n')
  }
}
watch(() => [props.tcp, props.udp], syncFromProps, { deep: true })

function emitUpdate() {
  emit('update', { tcp: parsePortText(tcpText.value), udp: parsePortText(udpText.value) })
  emit('change')
}

function tidy() {
  tcpText.value = parsePortText(tcpText.value).join('\n')
  udpText.value = parsePortText(udpText.value).join('\n')
}
</script>

<template>
  <el-row :gutter="16">
    <el-col :xs="24" :md="12">
      <div class="port-block">
        <div class="port-label">
          <el-icon><Monitor /></el-icon>
          <span>TCP 开放端口</span>
          <el-tag size="small" type="primary">{{ parsePortText(tcpText).length }}</el-tag>
        </div>
        <el-input
          v-model="tcpText"
          type="textarea"
          :rows="12"
          class="port-area"
          placeholder="80&#10;443&#10;8004"
          @input="emitUpdate"
          @blur="tidy"
        />
      </div>
    </el-col>
    <el-col :xs="24" :md="12">
      <div class="port-block">
        <div class="port-label">
          <el-icon><Promotion /></el-icon>
          <span>UDP 开放端口</span>
          <el-tag size="small" type="primary">{{ parsePortText(udpText).length }}</el-tag>
        </div>
        <el-input
          v-model="udpText"
          type="textarea"
          :rows="12"
          class="port-area"
          placeholder="8004"
          @input="emitUpdate"
          @blur="tidy"
        />
      </div>
    </el-col>
  </el-row>
</template>

<style scoped>
.port-block { margin-bottom: 8px; }
.port-label {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 8px;
  color: var(--muted);
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: .04em;
}
.port-area :deep(textarea) {
  font-family: ui-monospace, Consolas, monospace;
  line-height: 1.6;
}
</style>
