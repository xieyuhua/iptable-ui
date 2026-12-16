package haproxy

import "time"

// timeNow 单独封装便于测试替换。
func timeNow() string { return time.Now().Format("2006-01-02 15:04:05") }
