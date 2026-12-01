//go:build linux

// 真实 cgroup OOM / 限额对照组：把真实生产签发入口放进 systemd user scope 的
// 32 MiB cgroup 限额里，由内核 OOM killer 真实杀死内存子进程。断言内核事实
// （memory.max / memory.swap.max / memory.events oom_kill）、SIGKILL 事实
// （wait status）、真实签发产物与 scope 零残留，而不是只看测试内构造的错误
// 文案。真实用例默认跳过，原因见 real_gate_test.go 的 requireRealFault。
package fault

import (
	"strconv"
	"strings"
	"testing"
)

// TestRealCgroupSigningUnderLimit 是对照组：同样的 32 MiB 限额、同样的真实
// 签发入口，不施加内存压力时必须正常签出并落盘。它证明「限额本身不会弄坏
// 正常签发」，让 OOM 用例的失败归因只可能是内存压力。
func TestRealCgroupSigningUnderLimit(t *testing.T) {
	requireRealFault(t, "systemd user scope 32M 限额下跑真实签发入口（对照组）")

	run := runScope(t, "sign")
	if run.runErr != nil {
		t.Fatalf("对照组 scope 退出失败: err=%v exit=%d signaled=%v signal=%v\nstderr=%s",
			run.runErr, run.exitCode, run.signaled, run.signal, run.stderr)
	}
	assertScopeLimit(t, run)
	if run.evidence["phase"] != "sign" {
		t.Fatalf("对照组取证 phase=%q，期望 sign；取证：%v", run.evidence["phase"], run.evidence)
	}
	if !strings.Contains(run.stderr, "真实签发完成") {
		t.Fatalf("对照组替身未打印真实签发完成标记：stderr=%s", run.stderr)
	}
	assertRealSignedPair(t, run.dir)
	assertScopeGone(t, run)

	t.Logf("对照组：scope 内 memory.max=%s memory.swap.max=%s，真实签发成功（%s），scope=%s 已回收（%s）",
		run.evidence["memory.max"], run.evidence["memory.swap.max"],
		run.evidence["cert.file"], run.unit, run.elapsed.Round(1e6))
}

// TestRealCgroupOOM 是真实故障用例：同一 cgroup 内派生内存子进程，内核 OOM
// killer 以 SIGKILL 终止它；leader 存活并记录 memory.events，最终必须满足：
//   - 限额真实生效（memory.max=33554432 / memory.swap.max=0）；
//   - 内核 OOM 真实发生（memory.events oom_kill ≥ 1）；
//   - 子进程确实死于 SIGKILL（wait status signaled=killed / exit=-1）；
//   - 真实签发在 OOM 前已完成且无半成品；
//   - 输出可读的 OOM 诊断，且 scope 无残留。
func TestRealCgroupOOM(t *testing.T) {
	requireRealFault(t, "systemd user scope 32M 限额内真实 OOM（SIGKILL）")

	run := runScope(t, "oom-leader")
	if run.runErr != nil {
		t.Fatalf("OOM 用例的 leader 应存活并正常退出，实际 err=%v exit=%d signaled=%v signal=%v\nstderr=%s",
			run.runErr, run.exitCode, run.signaled, run.signal, run.stderr)
	}
	assertScopeLimit(t, run)
	if run.evidence["phase"] != "oom" {
		t.Fatalf("OOM 取证 phase=%q，期望 oom；取证：%v", run.evidence["phase"], run.evidence)
	}

	// 证据 1：内核记账，OOM 真的发生且被计为 oom_kill。
	requireEvidenceIntAtLeast(t, run, "memory.events.oom", 1)
	oomKill := requireEvidenceIntAtLeast(t, run, "memory.events.oom_kill", 1)
	// 证据 2：wait status，子进程死于 SIGKILL（不是正常退出、不是 exit code 伪造）。
	requireEvidence(t, run, "hog.signaled", "true")
	requireEvidence(t, run, "hog.signal", "killed")
	requireEvidence(t, run, "hog.exit_code", "-1")
	// 证据 3：真实签发在 OOM 之前完成，产物完整可回读。
	requireEvidence(t, run, "cert.domain", "cgroup-real.example.com")
	requireEvidence(t, run, "cert.self_signed", "true")
	requireEvidence(t, run, "cert.count", "1")
	assertRealSignedPair(t, run.dir)

	// 可读错误：leader 在 scope 内已经输出，父测试核对原文，再在报告里落一条诊断。
	if !strings.Contains(run.stderr, "cgroup OOM") || !strings.Contains(run.stderr, "SIGKILL") {
		t.Fatalf("缺少可读的 OOM 诊断：stderr=%s", run.stderr)
	}
	diagnosis := lastNonEmptyLine(run.stderr)
	if !strings.Contains(diagnosis, "OOM") || !strings.Contains(diagnosis, "SIGKILL") {
		t.Fatalf("OOM 诊断不可读：%s", diagnosis)
	}
	t.Logf("%s；scope 内 memory.max=%s memory.swap.max=%s，oom_kill=%s，真实签发=%s，scope=%s 无残留",
		diagnosis, run.evidence["memory.max"], run.evidence["memory.swap.max"],
		strconv.Itoa(oomKill), run.evidence["cert.file"], run.unit)

	// 证据 4：--collect 之后 scope 零残留。
	assertScopeGone(t, run)
}
