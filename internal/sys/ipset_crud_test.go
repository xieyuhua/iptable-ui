package sys

import (
	"os"
	"path/filepath"
	"testing"
)

// 用 Go 桩 exe 端到端验证 CRUD（仅当桩存在时运行）。
func TestIPSetCRUDWithStub(t *testing.T) {
	stub := filepath.Join("..", "..", "testbin", "ipset.exe")
	if _, err := os.Stat(stub); err != nil {
		t.Skip("stub ipset.exe 不存在，跳过")
	}
	store := t.TempDir()
	// PATH 最前面放桩所在目录（Windows 用分号）
	binDir, _ := filepath.Abs(filepath.Dir(stub))
	os.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	os.Setenv("FAKE_IPSET_DIR", store)

	if !IPSetAvailable() {
		t.Skip("桩不可用")
	}

	// 创建
	if err := CreateIPSet("t1", "hash:ip", 3600); err != nil {
		t.Fatalf("create: %v", err)
	}
	// 重复创建应失败
	if err := CreateIPSet("t1", "hash:ip", 0); err == nil {
		t.Fatal("duplicate create should fail")
	}
	// 加成员
	if err := AddIPSetMember("t1", "1.2.3.4", 0); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := AddIPSetMember("t1", "10.0.0.0/8", 0); err != nil {
		t.Fatalf("add2: %v", err)
	}
	// 列表
	sets, err := ListIPSets()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sets) != 1 || sets[0].Name != "t1" || sets[0].Type != "hash:ip" {
		t.Fatalf("list wrong: %+v", sets)
	}
	if sets[0].Entries != 2 {
		t.Fatalf("entries = %d, want 2", sets[0].Entries)
	}
	// 成员
	members, err := ListIPSetMembers("t1")
	if err != nil || len(members) != 2 {
		t.Fatalf("members: %v %+v", err, members)
	}
	// 修改
	if err := UpdateIPSetMember("t1", "1.2.3.4", "5.6.7.8", 0); err != nil {
		t.Fatalf("update: %v", err)
	}
	members, _ = ListIPSetMembers("t1")
	if len(members) != 2 {
		t.Fatalf("after update members = %+v", members)
	}
	var hasNew, hasOld bool
	for _, m := range members {
		if m.Value == "5.6.7.8" {
			hasNew = true
		}
		if m.Value == "1.2.3.4" {
			hasOld = true
		}
	}
	if !hasNew || hasOld {
		t.Fatalf("update result wrong: %+v", members)
	}
	// 删除成员
	if err := DelIPSetMember("t1", "5.6.7.8"); err != nil {
		t.Fatalf("del: %v", err)
	}
	// 清空
	if err := FlushIPSet("t1"); err != nil {
		t.Fatalf("flush: %v", err)
	}
	members, _ = ListIPSetMembers("t1")
	if len(members) != 0 {
		t.Fatalf("after flush = %+v", members)
	}
	// 重命名
	if err := RenameIPSet("t1", "t2"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	sets, _ = ListIPSets()
	if len(sets) != 1 || sets[0].Name != "t2" {
		t.Fatalf("after rename: %+v", sets)
	}
	// 删除集合
	if err := DestroyIPSet("t2"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	sets, _ = ListIPSets()
	if len(sets) != 0 {
		t.Fatalf("after destroy: %+v", sets)
	}
}
