//go:build linux

// 真实 cgroup 软限用例（对照组 + 节流存活组）：资源红线是目标，不是斩杀线。
//
// 旧实现用 systemd 瞬时 scope 施加 MemoryMax=32M，让 helper 撞上硬限触发内核
// memcg OOM（被 SIGKILL），并断言 137 / oom_kill≥1。这与「被动被杀在任何情况下
// 都不允许」冲突。现在只施加 memory.high 软限（公共基础设施见
// cgroup_softlimit_test.go，启动器见 real_harness_linux_test.go）：
//  1. 在当前进程所属 cgroup 的可写祖先上直接建委派子树（不经 systemd-run），
//     memory.max / memory.swap.max 显式钉在 max——内核没有可执行的斩杀线；
//  2. 启动器先把自己登记进子树，再把软限设为「当前用量 + 4 MiB」后 exec 测试
//     二进制，保证 helper 从启动起就在软限内；
//  3. 父测试观测到高水位后把软限升到 64 MiB（仍无硬限），让签发正常完成；
//  4. 断言 memory.events.high ≥ 1（对照组允许为 0）、oom = oom_kill = 0、
//     helper exit 0（不得被信号杀）、真实签发产物完整、子树无残留进程。
//
// 真实注入仍由 KORE_REAL_FAULT=1 门控，单独验收命令：
// `KORE_REAL_FAULT=1 go test -count=1 -run TestRealCgroup -v ./tests/fault/`
package fault

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
)

// TestRealCgroupSigningUnderLimit 是对照组：同样的委派子树与软限启动路径、
// 同样的真实签发入口，helper 只签发、不额外分配大内存。它证明「软限基础设施
// 本身不会弄坏正常签发」，让节流用例的失败归因只可能是内存压力。
func TestRealCgroupSigningUnderLimit(t *testing.T) {
	requireRealFault(t, "委派 cgroup 软限下跑真实签发入口（对照组，不施加内存压力）")

	cgroupDir := createFaultCgroup(t, "ssl")
	run := runSoftLimitHelper(t, cgroupDir, cgroupHelperSign)

	assertCgroupSoftLimitEvidence(t, run, cgroupHelperSign)
	// 对照组不施压：高水位可以为 0，但绝不能出现任何 OOM 记账。
	if run.events.OOM != 0 || run.events.OOMKill != 0 {
		t.Fatalf("对照组出现 OOM 事件（违反资源红线）：oom=%d oom_kill=%d\n%s",
			run.events.OOM, run.events.OOMKill, run.events.raw)
	}
	if run.signaled {
		t.Fatalf("对照组 helper 被信号 %v 终止（exit=%d），违反资源红线\nstderr=%s",
			run.signal, run.exitCode, run.stderr)
	}
	assertRealSignedPair(t, run.dir)
	requireCgroupEmpty(t, cgroupDir)

	t.Logf("对照组：子树 memory.max=%s memory.swap.max=%s，真实签发成功（%s），exit=0；"+
		"events high=%d oom=%d oom_kill=%d；high 是否触发=%v",
		run.evidence["memory.max"], run.evidence["memory.swap.max"], run.evidence["cert.file"],
		run.events.High, run.events.OOM, run.events.OOMKill, run.relaxed)
}

// TestRealCgroupThrottledSigningSurvives 是软限节流用例：helper 在完成真实签发
// 后再分配并逐页触碰 8 MiB，内核 memory.high 真实触发节流与回收。最终必须满足：
//   - 软限真实触发（memory.events.high ≥ 1）；
//   - 内核没有斩杀（oom = oom_kill = 0），helper 存活到自行 exit 0（未被信号杀）；
//   - 真实签发的证书/私钥成对落盘且可被生产 List 回读；
//   - 子树无残留进程。
func TestRealCgroupThrottledSigningSurvives(t *testing.T) {
	requireRealFault(t, "委派 cgroup 软限内真实签发 + 8 MiB 分配（节流不斩杀）")

	cgroupDir := createFaultCgroup(t, "ssl")
	run := runSoftLimitHelper(t, cgroupDir, cgroupHelperThrottle)

	assertCgroupSoftLimitEvidence(t, run, cgroupHelperThrottle)
	if run.events.High < 1 {
		t.Fatalf("memory.events.high=%d，期望 ≥1（软限未触发，用例没有验证到节流）\n%s",
			run.events.High, run.events.raw)
	}
	if run.events.OOM != 0 || run.events.OOMKill != 0 {
		t.Fatalf("软限期间出现 OOM 事件（违反资源红线）：oom=%d oom_kill=%d\n%s",
			run.events.OOM, run.events.OOMKill, run.events.raw)
	}
	// 节流不等于斩杀：helper 必须自行 exit 0，而不是死于 SIGKILL。
	if run.signaled {
		t.Fatalf("helper 被信号 %v 终止（exit=%d），软限演变成了被动斩杀\nstderr=%s",
			run.signal, run.exitCode, run.stderr)
	}
	if run.exitCode != 0 {
		t.Fatalf("helper exit=%d，期望 0\nstderr=%s", run.exitCode, run.stderr)
	}
	requireEvidence(t, run, "helper.ballast_bytes", strconv.Itoa(helperBallastBytes))
	assertRealSignedPair(t, run.dir)
	requireCgroupEmpty(t, cgroupDir)

	t.Logf("节流证据：子树 memory.max=%s memory.swap.max=%s，high=%d oom=%d oom_kill=%d；"+
		"helper 存活至 exit 0（观测到高水位时仍在运行=%v），真实签发=%s；子树无残留进程",
		run.evidence["memory.max"], run.evidence["memory.swap.max"],
		run.events.High, run.events.OOM, run.events.OOMKill, run.relaxed,
		run.evidence["cert.file"])
}

// assertCgroupSoftLimitEvidence 断言 helper 落盘的 cgroup 与证书事实：软限路径
// 没有设置任何硬限，真实生产签发已完成且可回读。
func assertCgroupSoftLimitEvidence(t *testing.T, run *cgroupRun, phase string) {
	t.Helper()
	if run.cgroup == "" {
		t.Fatalf("取证缺少 cgroup 路径；全部取证：%v", run.evidence)
	}
	requireEvidence(t, run, "phase", phase)
	requireEvidence(t, run, "memory.max", "max")
	requireEvidence(t, run, "memory.swap.max", "max")
	requireEvidence(t, run, "cert.domain", "cgroup-real.example.com")
	requireEvidence(t, run, "cert.self_signed", "true")
	requireEvidence(t, run, "cert.count", "1")
}

// requireCgroupEmpty 断言软限子树内没有残留进程（helper 及其所有子进程都已退出）。
func requireCgroupEmpty(t *testing.T, dir string) {
	t.Helper()
	if pids := cgroupPids(dir); len(pids) != 0 {
		t.Fatalf("软限子树 %s 仍有残留进程：%v", dir, pids)
	}
}

// assertRealSignedPair 断言真实生产签发已完成：证书/私钥成对落盘、无临时文件
// 残留，并能被生产 List 回读解析。
func assertRealSignedPair(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取 helper 证书目录失败: %v", err)
	}
	certCount, keyCount, tmpCount := 0, 0, 0
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case strings.HasSuffix(name, ".crt"):
			certCount++
		case strings.HasSuffix(name, ".key"):
			keyCount++
		case strings.HasPrefix(name, ".kore-ssl-") && strings.HasSuffix(name, ".tmp"):
			tmpCount++
		}
		if entry.IsDir() {
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil {
			t.Fatalf("读取 %s 元数据失败: %v", name, statErr)
		}
		if info.Size() == 0 {
			t.Fatalf("证书目录存在空文件 %s", name)
		}
	}
	if certCount != 1 || keyCount != 1 || tmpCount != 0 {
		t.Fatalf("真实签发应得到 1 证书 + 1 私钥、无 .tmp，实际 crt=%d key=%d tmp=%d（entries=%v）",
			certCount, keyCount, tmpCount, entries)
	}
	svc := certs.NewService(certs.Options{Dir: dir})
	list, perr := svc.List()
	if perr != nil {
		t.Fatalf("生产 List 回读 helper 证书失败: %v", perr)
	}
	if list.Count != 1 || !list.Certs[0].SelfSigned || list.Certs[0].Domain != "cgroup-real.example.com" {
		t.Fatalf("生产 List 回读结果不符: %+v", list)
	}
}
