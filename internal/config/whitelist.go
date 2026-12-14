package config

import "encoding/json"

// WhitelistEntry 是白名单条目：IP/CIDR + 备注。
// 兼容旧版本配置：旧格式是纯字符串数组，仅含 IP，没有备注。
type WhitelistEntry struct {
	IP   string `json:"ip"`
	Note string `json:"note,omitempty"`
}

// UnmarshalJSON 同时接受 "1.2.3.4" 和 {"ip":"1.2.3.4","note":"..."}。
func (w *WhitelistEntry) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		w.IP = s
		w.Note = ""
		return nil
	}
	type plain WhitelistEntry
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*w = WhitelistEntry(p)
	return nil
}

// WhitelistGroup 是一组白名单 IP，便于按来源/用途归类。
type WhitelistGroup struct {
	Name    string           `json:"name"`
	Note    string           `json:"note,omitempty"`
	Entries []WhitelistEntry `json:"entries"`
}

// WhitelistGroups 兼容旧格式：旧的 whitelist 是扁平的 IP 数组，
// 这里统一转换为一个名为「默认分组」的组。
type WhitelistGroups []WhitelistGroup

func (g *WhitelistGroups) UnmarshalJSON(data []byte) error {
	var raws []json.RawMessage
	if err := json.Unmarshal(data, &raws); err != nil {
		return err
	}
	groups := WhitelistGroups{}
	for _, raw := range raws {
		// 含 entries 字段的是分组对象
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err == nil {
			if _, ok := probe["entries"]; ok {
				var gr WhitelistGroup
				if err := json.Unmarshal(raw, &gr); err != nil {
					return err
				}
				groups = append(groups, gr)
				continue
			}
		}
		// 否则视为扁平条目（字符串或 {ip,note}）
		var e WhitelistEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		if len(groups) == 0 {
			groups = append(groups, WhitelistGroup{Name: "默认分组"})
		}
		groups[len(groups)-1].Entries = append(groups[len(groups)-1].Entries, e)
	}
	*g = groups
	return nil
}
