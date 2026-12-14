package sys

import (
	"strings"
	"testing"
)

func TestIPSetNameValidation(t *testing.T) {
	bad := []string{
		"", "a b", "a;rm -rf /", "a|b", "a&b", "$(id)", "`id`", "a/b", "a..b",
		strings.Repeat("x", 32),
	}
	for _, n := range bad {
		if err := DestroyIPSet(n); err == nil {
			t.Fatalf("DestroyIPSet should reject %q", n)
		}
		if err := FlushIPSet(n); err == nil {
			t.Fatalf("FlushIPSet should reject %q", n)
		}
		if err := AddIPSetMember(n, "1.2.3.4", 0); err == nil {
			t.Fatalf("AddIPSetMember should reject set %q", n)
		}
	}
	good := []string{"blockip", "scanneripset2", "my-set_1", "a.b:c"}
	for _, n := range good {
		if !nameRe.MatchString(n) {
			t.Fatalf("name %q should be valid", n)
		}
	}
}

func TestIPSetMemberValidation(t *testing.T) {
	bad := []string{"", "1.2.3.4; rm -rf /", "$(id)", "a b", strings.Repeat("1", 65)}
	for _, m := range bad {
		if err := AddIPSetMember("blockip", m, 0); err == nil {
			t.Fatalf("should reject member %q", m)
		}
	}
	good := []string{"1.2.3.4", "10.0.0.0/8", "1.2.3.4,80", "2001:db8::/32"}
	for _, m := range good {
		if !memberRe.MatchString(m) {
			t.Fatalf("member %q should be valid", m)
		}
	}
}

func TestIPSetTypeValidation(t *testing.T) {
	good := []string{"hash:ip", "hash:net", "hash:ip,port", "bitmap:port", "list:set"}
	for _, ty := range good {
		if !setTypeRe.MatchString(ty) {
			t.Fatalf("type %q should be valid", ty)
		}
	}
	bad := []string{"", "hash:ip; rm", "foo", "hash:foo"}
	for _, ty := range bad {
		if setTypeRe.MatchString(ty) {
			t.Fatalf("type %q should be rejected", ty)
		}
	}
}
