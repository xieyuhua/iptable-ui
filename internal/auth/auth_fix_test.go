package auth

import (
	"path/filepath"
	"testing"
)

// 回归：改名时传空密码不得清空原密码
func TestUpdateKeepsPasswordWhenEmpty(t *testing.T) {
	st, _, err := Open(filepath.Join(t.TempDir(), "acc.json"), "admin", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	// 只改用户名
	if err := st.Update("root", ""); err != nil {
		t.Fatalf("update name only: %v", err)
	}
	// 原密码仍可用
	if err := st.Verify("root", "secret123"); err != nil {
		t.Fatalf("password should be preserved: %v", err)
	}
	// 空密码不可登录
	if err := st.Verify("root", ""); err == nil {
		t.Fatal("empty password must not authenticate")
	}
}

// 回归：改密码后旧密码失效、新密码可用
func TestUpdateChangesPassword(t *testing.T) {
	st, _, _ := Open(filepath.Join(t.TempDir(), "acc.json"), "admin", "oldpass1")
	if err := st.Update("admin", "newpass2"); err != nil {
		t.Fatal(err)
	}
	if err := st.Verify("admin", "oldpass1"); err == nil {
		t.Fatal("old password should fail")
	}
	if err := st.Verify("admin", "newpass2"); err != nil {
		t.Fatalf("new password should work: %v", err)
	}
}

func TestLoginThrottle(t *testing.T) {
	th := NewLoginThrottle()
	key := "1.2.3.4"
	// 前 4 次失败仍允许
	for i := 0; i < 4; i++ {
		if _, ok := th.Allow(key); !ok {
			t.Fatalf("should allow attempt %d", i)
		}
		th.Fail(key)
	}
	// 第 5 次失败触发锁定
	th.Fail(key)
	if wait, ok := th.Allow(key); ok || wait <= 0 {
		t.Fatalf("should be locked, got wait=%v ok=%v", wait, ok)
	}
	// 其它 IP 不受影响
	if _, ok := th.Allow("5.6.7.8"); !ok {
		t.Fatal("other IP should not be locked")
	}
	// 成功登录清除
	th.Success(key)
	if _, ok := th.Allow(key); !ok {
		t.Fatal("success should clear throttle")
	}
}
