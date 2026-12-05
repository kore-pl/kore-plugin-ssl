//go:build linux

// 真实故障注入 harness（cgroup 维度，软限节流）：资源红线是目标，不是斩杀线。
//
// 把真实生产签发入口放进「当前进程所属 cgroup 的可写祖先」上新建的委派子树，
// 只施加 memory.high 软限（节流 / 背压 / 回收）；memory.max 与 memory.swap.max
// 显式钉在 max——内核没有可执行的斩杀线，任何情况下都不允许进程被 OOM killer
// 杀死（公共基础设施见 cgroup_softlimit_test.go）。
//
// 与 cgroup_test.go 的构造注入（certs.Options{Fault:...}）不同：这里不是让生产
// 代码返回预置错误，而是让 certs.Service.SelfSign（真实生产签发入口）先在软限内
// 跑完并原子落盘；throttle 模式再在同一进程内分配并逐页触碰 8 MiB，由内核
// memory.high 真实触发节流。父测试从三个来源取证：
//  1. cgroup 内 memory.events 的 high / oom / oom_kill；
//  2. helper 的 wait status（必须 exit 0，不得被信号杀）；
//  3. helper 落盘的证书事实与 cgroup 事实（memory.max=max、memory.swap.max=max）。
//
// 替身说明：插件进程不是自包含 CLI，其协议面必须由 kore 内核经 UDS 驱动
// （main.go:run → handshake → serve），cgroup 故障域在进程层，无法在单测里挂
// 真实内核；因此替身 = 同一测试二进制 + 真实 certs 生产入口。
package fault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
)

const (
	// 替身模式与父/子进程通信变量（只作用于本套件派生进程）。
	cgroupHelperEnv   = "KORE_SSLF_CGROUP_HELPER"
	cgroupCertDirEnv  = "KORE_SSLF_CGROUP_CERT_DIR"
	cgroupEvidenceEnv = "KORE_SSLF_CGROUP_EVIDENCE"

	// cgroupHelperSign 只跑真实签发（对照组）；cgroupHelperThrottle 签发后再
	// 分配 8 MiB 触发软限节流。两种模式都绝不设硬限。
	cgroupHelperSign     = "sign"
	cgroupHelperThrottle = "throttle"

	// softLimitHeadroom 是启动器写入的软限余量：当前用量 + 4 MiB。
	softLimitHeadroom = 4 << 20
	// softLimitRelaxed 是父测试观测到高水位后放开到的软限（仍无硬限）。
	softLimitRelaxed = 64 << 20
	// helperBallastBytes 是 throttle 模式签发后分配并逐页触碰的堆内存。
	helperBallastBytes = 8 << 20

	// realCgroupBudget 是单次 helper 运行的兜底预算；正常路径为百毫秒级。
	realCgroupBudget = 90 * time.Second
	// realCgroupPoll 是父测试轮询 memory.events 的间隔。
	realCgroupPoll = 20 * time.Millisecond
)

// TestMain 在测试二进制被软限启动器拉起时切到替身模式；否则正常跑测试。
func TestMain(m *testing.M) {
	if mode := os.Getenv(cgroupHelperEnv); mode != "" {
		os.Exit(runCgroupHelper(mode))
	}
	os.Exit(m.Run())
}

// runCgroupHelper 是软限子树内的替身入口：sign 只做真实签发；throttle 在真实
// 签发后再分配 8 MiB 触发 memory.high 节流，然后自行 exit 0。
func runCgroupHelper(mode string) int {
	dir := os.Getenv(cgroupCertDirEnv)
	evidence := os.Getenv(cgroupEvidenceEnv)
	if dir == "" || evidence == "" {
		fmt.Fprintln(os.Stderr, "helper: 缺少证书目录/取证文件环境变量")
		return 2
	}
	switch mode {
	case cgroupHelperSign:
		return helperSign(dir, evidence)
	case cgroupHelperThrottle:
		return helperThrottle(dir, evidence)
	default:
		fmt.Fprintf(os.Stderr, "helper: 未知模式 %q\n", mode)
		return 2
	}
}

// helperSign 在软限内完成一次真实生产签发，并把 cgroup 与证书事实落盘。
func helperSign(dir, evidence string) int {
	info, perr := helperSignAndRecord(dir, evidence, cgroupHelperSign)
	if perr != nil {
		fmt.Fprintf(os.Stderr, "helper: %v\n", perr)
		return 3
	}
	fmt.Fprintf(os.Stderr, "helper: 真实签发完成 domain=%s file=%s\n", info.Domain, info.File)
	return 0
}

// helperThrottle 先真实签发，再在同一进程内分配并逐页触碰 8 MiB：memory.high
// 只触发节流与回收，绝不会杀进程——若被信号终止，用例必须失败。
func helperThrottle(dir, evidence string) int {
	info, perr := helperSignAndRecord(dir, evidence, cgroupHelperThrottle)
	if perr != nil {
		fmt.Fprintf(os.Stderr, "helper: %v\n", perr)
		return 3
	}
	fmt.Fprintf(os.Stderr, "helper: 真实签发完成 domain=%s file=%s\n", info.Domain, info.File)

	ballast := allocateBallast(helperBallastBytes)
	if err := appendEvidence(evidence, "helper.ballast_bytes", strconv.Itoa(len(ballast))); err != nil {
		fmt.Fprintf(os.Stderr, "helper: 写取证文件失败: %v\n", err)
		return 4
	}
	fmt.Fprintf(os.Stderr, "helper: 已分配并触碰 %d 字节（软限节流下仍存活）\n", len(ballast))
	return 0
}

// helperBallastSink 持有 throttle 模式的分配，防止被 GC 回收后 RSS 回落。
var helperBallastSink []byte

// allocateBallast 分配 n 字节并逐页写，确保每个 4 KiB 页都真实触达（计入 cgroup 用量）。
func allocateBallast(n int) []byte {
	ballast := make([]byte, n)
	for off := 0; off < n; off += 4096 {
		ballast[off] = byte(off)
	}
	helperBallastSink = ballast
	return ballast
}

// helperSignAndRecord 跑真实生产签发（SelfSign → List 回读），并记录 cgroup
// 事实与证书事实；返回证书信息。
func helperSignAndRecord(dir, evidence, phase string) (*certs.CertInfo, error) {
	svc := certs.NewService(certs.Options{Dir: dir})
	info, perr := svc.SelfSign(certs.SelfSignRequest{
		Domain:  "cgroup-real.example.com",
		Days:    30,
		KeyType: "rsa2048",
	})
	if perr != nil {
		return nil, fmt.Errorf("真实自签失败: %w", perr)
	}
	list, perr := svc.List()
	if perr != nil {
		return nil, fmt.Errorf("真实回读失败: %w", perr)
	}
	if list.Count != 1 {
		return nil, fmt.Errorf("真实回读证书数=%d，期望 1", list.Count)
	}
	cgroupPath, memMax, swapMax, err := readSelfCgroupFacts()
	if err != nil {
		return nil, fmt.Errorf("读取 cgroup 事实失败: %w", err)
	}
	for key, value := range map[string]string{
		"phase":              phase,
		"cgroup":             cgroupPath,
		"memory.max":         memMax,
		"memory.swap.max":    swapMax,
		"cert.domain":        info.Domain,
		"cert.file":          info.File,
		"cert.self_signed":   strconv.FormatBool(info.SelfSigned),
		"cert.count":         strconv.Itoa(list.Count),
		"cert.days_left_gt0": strconv.FormatBool(info.DaysLeft > 0),
	} {
		if err := appendEvidence(evidence, key, value); err != nil {
			return nil, fmt.Errorf("写取证文件失败: %w", err)
		}
	}
	return info, nil
}

// readSelfCgroupFacts 从 /proc/self/cgroup 与 /sys/fs/cgroup 读取本进程所在
// cgroup 的路径、memory.max 与 memory.swap.max。
func readSelfCgroupFacts() (string, string, string, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", "", "", fmt.Errorf("读 /proc/self/cgroup: %w", err)
	}
	cgroupPath := ""
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok {
			cgroupPath = path
		}
	}
	if cgroupPath == "" {
		return "", "", "", errors.New("/proc/self/cgroup 中没有 cgroup v2 (0::) 行")
	}
	read := func(name string) (string, error) {
		value, readErr := os.ReadFile(filepath.Join("/sys/fs/cgroup", cgroupPath, name))
		if readErr != nil {
			return "", fmt.Errorf("读 %s: %w", name, readErr)
		}
		return strings.TrimSpace(string(value)), nil
	}
	memMax, err := read("memory.max")
	if err != nil {
		return "", "", "", err
	}
	swapMax, err := read("memory.swap.max")
	if err != nil {
		return "", "", "", err
	}
	return cgroupPath, memMax, swapMax, nil
}

// appendEvidence 向取证文件追加一行 KEY=VALUE。
func appendEvidence(path, key, value string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	_, err = fmt.Fprintf(file, "%s=%s\n", key, value)
	return err
}

// writeSoftLimitLauncher 写入软限启动器：先把自身登记进委派子树，若软限仍是
// max 就收紧到「当前用量 + 4 MiB」，再 exec 测试二进制（helper 模式由环境变量
// 传达）。进程 exec 前后同一 PID，从启动起就在软限内。
func writeSoftLimitLauncher(t *testing.T, scriptDir, cgroupDir, exe string) string {
	t.Helper()
	body := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$$" > %s || exit 90
if [ "$(cat %s)" = "max" ]; then
  current=$(cat %s) || exit 91
  echo $((current + %d)) > %s || exit 92
fi
exec %s '-test.run=^$'
`,
		shellQuote(filepath.Join(cgroupDir, "cgroup.procs")),
		shellQuote(filepath.Join(cgroupDir, "memory.high")),
		shellQuote(filepath.Join(cgroupDir, "memory.current")),
		softLimitHeadroom,
		shellQuote(filepath.Join(cgroupDir, "memory.high")),
		shellQuote(exe))
	path := filepath.Join(scriptDir, "softlimit-launcher.sh")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatalf("写入软限启动器失败: %v", err)
	}
	return path
}

// cgroupRun 是一次软限 helper 运行的完整取证。
type cgroupRun struct {
	dir          string
	cgroup       string
	evidencePath string
	stdout       string
	stderr       string
	runErr       error
	exitCode     int
	signaled     bool
	signal       syscall.Signal
	elapsed      time.Duration
	relaxed      bool
	evidence     map[string]string
	events       cgroupEvents
}

// runSoftLimitHelper 在委派子树内以软限跑一次 helper，并返回全部取证。
//
// 启动器把自身登记进 cgroup 并把 memory.high 收紧到「当前用量 + 4 MiB」后
// exec 测试二进制；父测试并发轮询 memory.events，一旦观测到高水位就先确认
// helper 仍存活（软限不得演变成被动斩杀），再把 high 放宽到 64 MiB，让签发与
// 8 MiB 分配正常完成。helper 必须以 exit 0 结束，不得被信号杀。
func runSoftLimitHelper(t *testing.T, cgroupDir, mode string) *cgroupRun {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("定位测试二进制失败: %v", err)
	}
	dir := t.TempDir()
	evidencePath := filepath.Join(dir, "evidence.txt")
	launcher := writeSoftLimitLauncher(t, t.TempDir(), cgroupDir, exe)

	cmd := exec.Command(launcher)
	cmd.Env = append(os.Environ(),
		cgroupHelperEnv+"="+mode,
		cgroupCertDirEnv+"="+dir,
		cgroupEvidenceEnv+"="+evidencePath,
		"GOMEMLIMIT=off",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动软限启动器失败: %v", err)
	}
	pid := cmd.Process.Pid

	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()

	run := &cgroupRun{dir: dir, evidencePath: evidencePath}
	deadline := time.Now().Add(realCgroupBudget)
	var runErr error
	done := false
	for !done {
		select {
		case runErr = <-waited:
			done = true
		default:
		}
		if !run.relaxed && readCgroupEvents(t, cgroupDir).High >= 1 {
			run.relaxed = true
			if !done {
				requireProcessAlive(t, pid, "")
				writeMemoryHigh(t, cgroupDir, softLimitRelaxed)
			}
		}
		if done {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			<-waited
			t.Fatalf("helper 在 %s 内未结束（高水位已观测=%v）\nstdout=%s\nstderr=%s",
				realCgroupBudget, run.relaxed, stdout.String(), stderr.String())
		}
		time.Sleep(realCgroupPoll)
	}

	run.runErr = runErr
	run.elapsed = time.Since(start)
	run.stdout, run.stderr = stdout.String(), stderr.String()
	run.events = readCgroupEvents(t, cgroupDir)
	if ps := cmd.ProcessState; ps != nil {
		run.exitCode = ps.ExitCode()
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			run.signaled, run.signal = true, ws.Signal()
		}
	}
	if runErr != nil {
		t.Fatalf("软限 helper 未正常退出: err=%v exit=%d signaled=%v signal=%v\nstdout=%s\nstderr=%s",
			runErr, run.exitCode, run.signaled, run.signal, run.stdout, run.stderr)
	}
	run.evidence = readEvidenceFile(t, evidencePath)
	run.cgroup = run.evidence["cgroup"]
	return run
}

// readEvidenceFile 读取并解析 helper 落盘的 KEY=VALUE 取证。
func readEvidenceFile(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 cgroup 取证文件失败（helper 未在软限子树内跑起来？）: %v", err)
	}
	evidence := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		evidence[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if len(evidence) == 0 {
		t.Fatalf("cgroup 取证文件为空: %s", path)
	}
	return evidence
}

// requireEvidence 断言取证字段存在且等于期望值。
func requireEvidence(t *testing.T, run *cgroupRun, key, want string) {
	t.Helper()
	got, ok := run.evidence[key]
	if !ok {
		t.Fatalf("cgroup 取证缺少字段 %q；全部取证：%v", key, run.evidence)
	}
	if got != want {
		t.Fatalf("cgroup 取证 %s=%q，期望 %q；全部取证：%v", key, got, want, run.evidence)
	}
}
