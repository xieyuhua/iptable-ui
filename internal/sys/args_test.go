package sys

import (
	"strings"
	"testing"
)

func TestSystemdRunArgsModern(t *testing.T) {
	opts := CreateOptions{ScriptPath: "/www/go/new.sh", WorkDir: "/", TimerName: "fw"}
	args := SystemdRunArgs(opts, systemdRunCaps{
		Property: true, ServiceType: true, NoBlock: true, Collect: true, Description: true,
	})
	j := strings.Join(args, " ")
	for _, want := range []string{"--no-block", "--collect", "-p Type=oneshot", "WorkingDirectory=/", "--unit=fw"} {
		if !strings.Contains(j, want) {
			t.Fatalf("modern missing %q: %v", want, args)
		}
	}
	// 新版应直接执行脚本，不需要 sh -c 包装
	if strings.Contains(j, "/bin/sh") {
		t.Fatalf("modern should not wrap in sh: %v", args)
	}
}

// CentOS 7 systemd 219：没有 -p/--no-block，只有 --service-type/--collect
func TestSystemdRunArgsCentOS7(t *testing.T) {
	opts := CreateOptions{ScriptPath: "/www/go/new.sh", WorkDir: "/www", TimerName: "fw"}
	args := SystemdRunArgs(opts, systemdRunCaps{
		Property: false, ServiceType: true, NoBlock: false, Collect: true, Description: true,
	})
	j := strings.Join(args, " ")
	if strings.Contains(j, "-p ") || strings.Contains(j, "--property") {
		t.Fatalf("219 must not use -p: %v", args)
	}
	if strings.Contains(j, "--no-block") {
		t.Fatalf("219 must not use --no-block: %v", args)
	}
	if !strings.Contains(j, "--service-type=oneshot") {
		t.Fatalf("219 should use --service-type=oneshot: %v", args)
	}
	// 工作目录通过 sh -c 的 cd 实现
	if !strings.Contains(j, "/bin/sh") || !strings.Contains(j, "cd '/www'") {
		t.Fatalf("219 should wrap with sh -c cd: %v", args)
	}
	if !strings.Contains(j, "'/www/go/new.sh'") {
		t.Fatalf("219 should exec quoted script: %v", args)
	}
}

func TestSystemdRunArgsMinimal(t *testing.T) {
	opts := CreateOptions{ScriptPath: "/x/new.sh", WorkDir: "/", TimerName: "fw"}
	args := SystemdRunArgs(opts, systemdRunCaps{})
	j := strings.Join(args, " ")
	if strings.Contains(j, "-p ") || strings.Contains(j, "--collect") ||
		strings.Contains(j, "--no-block") || strings.Contains(j, "--service-type") {
		t.Fatalf("minimal caps should omit all optional flags: %v", args)
	}
	if !strings.Contains(j, "--unit=fw") || !strings.Contains(j, "/bin/sh") {
		t.Fatalf("minimal must still run: %v", args)
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("/www/go/new.sh"); got != "'/www/go/new.sh'" {
		t.Fatalf("quote = %s", got)
	}
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("quote with apostrophe = %s", got)
	}
}

func TestIsUnrecognizedOption(t *testing.T) {
	yes := []string{
		"systemd-run: unrecognized option '--no-block'",
		"systemd-run: invalid option -- 'x'",
		"Unknown option --no-block",
	}
	for _, s := range yes {
		if !isUnrecognizedOption(s) {
			t.Fatalf("should detect: %q", s)
		}
	}
	no := "Failed to connect to bus: No such file or directory"
	if isUnrecognizedOption(no) {
		t.Fatalf("should not be option error: %q", no)
	}
}

// CentOS 7 实际错误文本
func TestIsUnknownProperty(t *testing.T) {
	real := "Unknown assignment Type=oneshot.\nFailed to create bus message: No such device or address"
	if !isUnknownProperty(real) {
		t.Fatal("should detect 219 Unknown assignment")
	}
	if isUnknownProperty("Job for fw.service failed") {
		t.Fatal("should not treat job failure as property error")
	}
}

func TestSystemdUnavailable(t *testing.T) {
	yes := []string{
		"Failed to connect to bus: No such file or directory",
		"System has not been booted with systemd as init system (PID 1). Can't operate.",
	}
	for _, s := range yes {
		if !systemdUnavailable(s) {
			t.Fatalf("should detect unavailable: %q", s)
		}
	}
	if systemdUnavailable(`exec: "/www/go/new.sh": permission denied`) {
		t.Fatal("script error must not be treated as systemd unavailable")
	}
}
