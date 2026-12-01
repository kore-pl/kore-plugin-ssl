//go:build linux

// 真实故障注入 harness（cgroup 维度）：把真实生产签发入口放进 systemd user
// scope 的 cgroup 限额里，由内核 OOM killer 真实杀死一个内存子进程，再从
// 三个独立来源取证：
//  1. cgroup 内 /sys/fs/cgroup 的 memory.max、memory.swap.max、memory.events；
//  2. 子进程 wait status（SIGKILL，128+9=137）；
//  3. systemd 的单元状态与 cgroup 目录（--collect 后 LoadState=not-found）。
//
// 与 cgroup_test.go 的构造注入（certs.Options{Fault:...}）不同：这里不是让
// 生产代码返回预置错误，而是让 certs.Service.SelfSign（真实生产签发入口）
// 先在 32 MiB 限额内跑完并原子落盘，再从同一 cgroup 内派生内存子进程触发
// 内核 OOM。替身说明：插件进程不是自包含 CLI，其协议面必须由 kore 内核经
// UDS 驱动（main.go:run → handshake → serve），cgroup 故障域在进程层，无法
// 在单测里挂真实内核；因此替身 = 同一测试二进制 + 真实 certs 生产入口。
package fault

import (
	"bytes"
	"context"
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
	cgroupUnitEnv     = "KORE_SSLF_CGROUP_UNIT"

	// cgroupMemoryMax / cgroupMemorySwapMax 与任务口径一致：32 MiB 硬上限、禁 swap。
	cgroupMemoryMax     = "32M"
	cgroupMemoryMaxByte = 32 << 20
	cgroupMemorySwapMax = "0"

	// scopeUnitPrefix 是本套件创建的 transient scope 前缀。
	scopeUnitPrefix = "sslf-fault"
	// realScopeTimeout 是单次 scope 运行的兜底预算；正常路径为百毫秒级。
	realScopeTimeout = 90 * time.Second
	// scopeSettleBudget 是等待 --collect 回收 scope 的上限。
	scopeSettleBudget = 5 * time.Second
)

// TestMain 在测试二进制被 systemd-run 启动时切到替身模式；否则正常跑测试。
func TestMain(m *testing.M) {
	if mode := os.Getenv(cgroupHelperEnv); mode != "" {
		os.Exit(runCgroupHelper(mode))
	}
	os.Exit(m.Run())
}

// runCgroupHelper 是 scope 内的替身入口：sign 只做真实签发；oom-leader 先
// 真实签发，再派生 hog 子进程触发内核 OOM 并落盘取证；hog 是内存子进程。
func runCgroupHelper(mode string) int {
	if mode == "hog" {
		return helperHog()
	}
	dir := os.Getenv(cgroupCertDirEnv)
	evidence := os.Getenv(cgroupEvidenceEnv)
	unit := os.Getenv(cgroupUnitEnv)
	if dir == "" || evidence == "" || unit == "" {
		fmt.Fprintln(os.Stderr, "helper: 缺少证书目录/取证文件/unit 环境变量")
		return 2
	}
	switch mode {
	case "sign":
		return helperSign(dir, evidence, unit)
	case "oom-leader":
		return helperOOMLeader(dir, evidence, unit)
	default:
		fmt.Fprintf(os.Stderr, "helper: 未知模式 %q\n", mode)
		return 2
	}
}

// helperSign 在 32 MiB 限额内完成一次真实生产签发，并把 cgroup 事实落盘。
func helperSign(dir, evidence, unit string) int {
	info, perr := helperSignAndRecord(dir, evidence, unit, "sign")
	if perr != nil {
		fmt.Fprintf(os.Stderr, "helper: %v\n", perr)
		return 3
	}
	fmt.Fprintf(os.Stderr, "helper: 真实签发完成 domain=%s file=%s\n", info.Domain, info.File)
	return 0
}

// helperOOMLeader 先跑真实签发，再派生 hog 子进程；内核 OOM killer 杀死子进程
// 后，leader 仍存活（OOMPolicy=continue），读取 memory.events 并落盘，最后
// 输出一条可读的 OOM 诊断。
func helperOOMLeader(dir, evidence, unit string) int {
	info, cgroupPath, perr := helperSignAndRecordWithCgroup(dir, evidence, unit, "oom")
	if perr != nil {
		fmt.Fprintf(os.Stderr, "helper: %v\n", perr)
		return 3
	}
	fmt.Fprintf(os.Stderr, "helper: 真实签发完成 domain=%s file=%s\n", info.Domain, info.File)

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper: 定位测试二进制失败: %v\n", err)
		return 5
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), cgroupHelperEnv+"=hog")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "helper: 启动 hog 子进程失败: %v\n", err)
		return 5
	}
	hogPID := cmd.Process.Pid
	_ = appendEvidence(evidence, "hog.pid", strconv.Itoa(hogPID))
	waitErr := cmd.Wait()

	var (
		exitCode = -1
		signaled = false
		sigName  = ""
		ws       syscall.WaitStatus
	)
	if ps := cmd.ProcessState; ps != nil {
		exitCode = ps.ExitCode()
		if status, ok := ps.Sys().(syscall.WaitStatus); ok {
			ws = status
			signaled = status.Signaled()
			if signaled {
				sigName = status.Signal().String()
			}
		}
	}
	_ = appendEvidence(evidence, "hog.exit_code", strconv.Itoa(exitCode))
	_ = appendEvidence(evidence, "hog.signaled", strconv.FormatBool(signaled))
	_ = appendEvidence(evidence, "hog.signal", sigName)

	events := readMemoryEvents(cgroupPath)
	_ = appendEvidence(evidence, "memory.events.oom", strconv.Itoa(events["oom"]))
	_ = appendEvidence(evidence, "memory.events.oom_kill", strconv.Itoa(events["oom_kill"]))

	if waitErr == nil {
		fmt.Fprintln(os.Stderr, "helper: hog 子进程正常退出（cgroup 限额未生效）")
		return 6
	}
	if !signaled || ws.Signal() != syscall.SIGKILL {
		fmt.Fprintf(os.Stderr, "helper: hog 子进程未被 SIGKILL 终止（wait=%v exit=%d）\n", waitErr, exitCode)
		return 7
	}
	fmt.Fprintf(os.Stderr,
		"helper: cgroup OOM：hog 子进程 pid=%d 被内核 OOM killer 以 SIGKILL 终止（memory.events oom=%d oom_kill=%d）\n",
		hogPID, events["oom"], events["oom_kill"])
	return 0
}

// helperHog 是内存子进程：持续持有并逐页触碰 4 MiB 块，直到 cgroup MemoryMax
// 触顶被内核 OOM killer 终止；若限额未生效，最多 512 MiB 后退出。
func helperHog() int {
	const chunk = 4 << 20
	var hold [][]byte
	for i := 0; i < 128; i++ {
		b := make([]byte, chunk)
		for off := 0; off < len(b); off += 4096 {
			b[off] = byte(i)
		}
		hold = append(hold, b)
	}
	_ = hold
	fmt.Fprintln(os.Stderr, "helper: 未触发 cgroup OOM（内存上限未生效）")
	return 4
}

// helperSignAndRecord 跑真实生产签发（SelfSign → List 回读），并记录 cgroup
// 限额事实与证书事实；返回证书信息。
func helperSignAndRecord(dir, evidence, unit, phase string) (*certs.CertInfo, error) {
	info, _, err := helperSignAndRecordWithCgroup(dir, evidence, unit, phase)
	return info, err
}

// helperSignAndRecordWithCgroup 是 helperSignAndRecord 的完整版，额外返回
// cgroup 路径供 leader 读取 memory.events。
func helperSignAndRecordWithCgroup(dir, evidence, unit, phase string) (*certs.CertInfo, string, error) {
	svc := certs.NewService(certs.Options{Dir: dir})
	info, perr := svc.SelfSign(certs.SelfSignRequest{
		Domain:  "cgroup-real.example.com",
		Days:    30,
		KeyType: "rsa2048",
	})
	if perr != nil {
		return nil, "", fmt.Errorf("真实自签失败: %w", perr)
	}
	list, perr := svc.List()
	if perr != nil {
		return nil, "", fmt.Errorf("真实回读失败: %w", perr)
	}
	if list.Count != 1 {
		return nil, "", fmt.Errorf("真实回读证书数=%d，期望 1", list.Count)
	}
	cgroupPath, memMax, swapMax, err := readSelfCgroupFacts()
	if err != nil {
		return nil, "", fmt.Errorf("读取 cgroup 限额失败: %w", err)
	}
	for key, value := range map[string]string{
		"phase":              phase,
		"unit":               unit,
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
			return nil, "", fmt.Errorf("写取证文件失败: %w", err)
		}
	}
	return info, cgroupPath, nil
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
		if strings.HasPrefix(line, "0::") {
			cgroupPath = strings.TrimPrefix(line, "0::")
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

// readMemoryEvents 读取 memory.events 的计数（oom / oom_kill 等）。
func readMemoryEvents(cgroupPath string) map[string]int {
	events := make(map[string]int)
	data, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", cgroupPath, "memory.events"))
	if err != nil {
		return events
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if value, convErr := strconv.Atoi(fields[1]); convErr == nil {
			events[fields[0]] = value
		}
	}
	return events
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

// requireCgroupSupport 做真实注入前的环境探测：命令、systemd 用户会话变量、
// cgroup v2，并在一个一次性 scope 上核对 MemoryMax=32M / MemorySwapMax=0
// 确实生效。任何一项不满足都打印原因并 skip，不把环境缺失伪装成通过。
func requireCgroupSupport(t *testing.T) {
	t.Helper()
	for _, bin := range []string{"systemd-run", "systemctl"} {
		if _, err := exec.LookPath(bin); err != nil {
			skipRealFault(t, fmt.Sprintf(
				"不可用环境：PATH 中无 %s（%v）；复现命令 `systemd-run --user --scope -p MemoryMax=32M -p MemorySwapMax=0 -- true`", bin, err))
		}
	}
	xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	dbus := strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	if xdg == "" || dbus == "" {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：缺少 systemd 用户会话变量（XDG_RUNTIME_DIR=%q，DBUS_SESSION_BUS_ADDRESS=%q）；复现命令 `systemd-run --user --scope -p MemoryMax=32M -p MemorySwapMax=0 -- true`", xdg, dbus))
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/sys/fs/cgroup", &stat); err != nil || stat.Type != 0x63677270 {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：/sys/fs/cgroup 不是 cgroup v2（err=%v，type=%#x）；本用例依赖 memory.max 与 memory.events", err, stat.Type))
	}

	probeUnit := newScopeUnit("probe")
	probe := `cgroup_path=$(sed -n 's/^0:://p' /proc/self/cgroup); cat "/sys/fs/cgroup$cgroup_path/memory.max"`
	out, err := exec.Command("systemd-run", "--user", "--scope", "--quiet", "--collect",
		"--unit="+probeUnit,
		"-p", "MemoryMax="+cgroupMemoryMax,
		"-p", "MemorySwapMax="+cgroupMemorySwapMax,
		"-p", "OOMPolicy=continue",
		"--", "sh", "-c", probe).CombinedOutput()
	if err != nil {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：systemd-run --user --scope 预检失败（%v；原文：%s）；复现命令 `systemd-run --user --scope -p MemoryMax=32M -p MemorySwapMax=0 -- sh -c 'cat /sys/fs/cgroup$(sed -n \"s/^0:://p\" /proc/self/cgroup)/memory.max'`",
			err, lastNonEmptyLine(string(out))))
	}
	if got := strings.TrimSpace(string(out)); got != strconv.Itoa(cgroupMemoryMaxByte) {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：瞬时 scope 内 memory.max=%q，期望 %d（限额未生效）；原文：%s",
			got, cgroupMemoryMaxByte, lastNonEmptyLine(string(out))))
	}
}

// newScopeUnit 生成唯一的瞬时 scope 名（--collect 结束后 systemd 自动卸载）。
func newScopeUnit(kind string) string {
	return fmt.Sprintf("%s-%s-%d-%d", scopeUnitPrefix, kind, os.Getpid(), time.Now().UnixNano())
}

// scopeRun 是一次 systemd user scope 运行的完整取证。
type scopeRun struct {
	unit         string
	dir          string
	evidencePath string
	stdout       string
	stderr       string
	runErr       error
	exitCode     int
	signaled     bool
	signal       syscall.Signal
	elapsed      time.Duration
	evidence     map[string]string
	cgroup       string
}

// runScope 在 systemd user scope 中以 MemoryMax=32M / MemorySwapMax=0 跑替身
// 进程（OOMPolicy=continue 保证 leader 在子进程被 OOM 后仍能落盘取证；
// --collect 保证正常/失败都自动回收单元）。
func runScope(t *testing.T, mode string) *scopeRun {
	t.Helper()
	requireCgroupSupport(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("定位测试二进制失败: %v", err)
	}
	dir := t.TempDir()
	unit := newScopeUnit(mode)
	evidencePath := filepath.Join(dir, "evidence.txt")
	args := []string{
		"--user", "--scope", "--quiet", "--collect",
		"--unit=" + unit,
		"-p", "MemoryMax=" + cgroupMemoryMax,
		"-p", "MemorySwapMax=" + cgroupMemorySwapMax,
		"-p", "OOMPolicy=continue",
		"--setenv=" + cgroupHelperEnv + "=" + mode,
		"--setenv=" + cgroupCertDirEnv + "=" + dir,
		"--setenv=" + cgroupEvidenceEnv + "=" + evidencePath,
		"--setenv=" + cgroupUnitEnv + "=" + unit,
		"--setenv=GOMEMLIMIT=off",
		"--", exe, "-test.run=^$",
	}
	ctx, cancel := context.WithTimeout(context.Background(), realScopeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemd-run", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	start := time.Now()
	runErr := cmd.Run()
	run := &scopeRun{
		unit:         unit,
		dir:          dir,
		evidencePath: evidencePath,
		stdout:       stdout.String(),
		stderr:       stderr.String(),
		runErr:       runErr,
		elapsed:      time.Since(start),
	}
	if ps := cmd.ProcessState; ps != nil {
		run.exitCode = ps.ExitCode()
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			run.signaled, run.signal = true, ws.Signal()
		}
	}
	// --collect 正常会卸载单元；异常路径兜底清理，避免给宿主留 failed 记录。
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "--user", "reset-failed", unit+".scope").Run()
	})
	run.evidence = readEvidenceFile(t, evidencePath)
	run.cgroup = run.evidence["cgroup"]
	return run
}

// readEvidenceFile 读取并解析替身落盘的 KEY=VALUE 取证。
func readEvidenceFile(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 cgroup 取证文件失败（替身未在 scope 内跑起来？）: %v", err)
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
func requireEvidence(t *testing.T, run *scopeRun, key, want string) {
	t.Helper()
	got, ok := run.evidence[key]
	if !ok {
		t.Fatalf("cgroup 取证缺少字段 %q；全部取证：%v", key, run.evidence)
	}
	if got != want {
		t.Fatalf("cgroup 取证 %s=%q，期望 %q；全部取证：%v", key, got, want, run.evidence)
	}
}

// requireEvidenceIntAtLeast 断言取证里的计数字段 ≥ 期望值。
func requireEvidenceIntAtLeast(t *testing.T, run *scopeRun, key string, want int) int {
	t.Helper()
	raw, ok := run.evidence[key]
	if !ok {
		t.Fatalf("cgroup 取证缺少字段 %q；全部取证：%v", key, run.evidence)
	}
	got, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("cgroup 取证 %s=%q 不是整数: %v", key, raw, err)
	}
	if got < want {
		t.Fatalf("cgroup 取证 %s=%d，期望 ≥%d；全部取证：%v", key, got, want, run.evidence)
	}
	return got
}

// assertScopeLimit 断言 scope 内 cgroup 真的吃到了 MemoryMax / MemorySwapMax。
func assertScopeLimit(t *testing.T, run *scopeRun) {
	t.Helper()
	requireEvidence(t, run, "memory.max", strconv.Itoa(cgroupMemoryMaxByte))
	requireEvidence(t, run, "memory.swap.max", cgroupMemorySwapMax)
	if run.cgroup == "" || !strings.Contains(run.cgroup, run.unit) {
		t.Fatalf("替身 cgroup=%q 不含 unit %q（不在目标 scope 内）；取证：%v", run.cgroup, run.unit, run.evidence)
	}
	if run.evidence["unit"] != run.unit {
		t.Fatalf("取证 unit=%q，期望 %q", run.evidence["unit"], run.unit)
	}
}

// assertRealSignedPair 断言真实生产签发已完成：证书/私钥成对落盘、无临时文件
// 残留，并能被生产 List 回读解析。
func assertRealSignedPair(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取替身证书目录失败: %v", err)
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
		t.Fatalf("生产 List 回读替身证书失败: %v", perr)
	}
	if list.Count != 1 || !list.Certs[0].SelfSigned || list.Certs[0].Domain != "cgroup-real.example.com" {
		t.Fatalf("生产 List 回读结果不符: %+v", list)
	}
}

// assertScopeGone 断言 --collect 之后 scope 无残留：systemd LoadState=not-found、
// cgroup 目录消失、不在 list-units 全量视图里——三者任一不满足都算残留。
func assertScopeGone(t *testing.T, run *scopeRun) {
	t.Helper()
	deadline := time.Now().Add(scopeSettleBudget)
	var (
		loadState  string
		cgroupStat error
		listed     bool
	)
	for {
		loadState = systemctlValue(t, run.unit+".scope", "LoadState")
		_, cgroupStat = os.Stat(filepath.Join("/sys/fs/cgroup", run.cgroup))
		listed = scopeListed(t, run.unit)
		if loadState == "not-found" && errors.Is(cgroupStat, os.ErrNotExist) && !listed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("瞬时 scope 残留：%s.scope LoadState=%s，cgroup 目录 %s stat=%v，list-units listed=%v",
				run.unit, loadState, filepath.Join("/sys/fs/cgroup", run.cgroup), cgroupStat, listed)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// systemctlValue 读取 systemd 单元属性值（--value 去掉属性名）。
func systemctlValue(t *testing.T, unit, property string) string {
	t.Helper()
	out, err := exec.Command("systemctl", "--user", "show", unit,
		"--property="+property, "--value").Output()
	if err != nil {
		t.Fatalf("systemctl --user show %s --property=%s 失败: %v", unit, property, err)
	}
	return strings.TrimSpace(string(out))
}

// scopeListed 判断 scope 是否仍出现在 systemctl 的 list-units 全量视图中。
func scopeListed(t *testing.T, unit string) bool {
	t.Helper()
	out, err := exec.Command("systemctl", "--user", "list-units", "--all",
		"--no-legend", "--plain", "--type=scope").CombinedOutput()
	if err != nil {
		t.Fatalf("枚举用户 scope 失败: %v（原文：%s）", err, lastNonEmptyLine(string(out)))
	}
	return strings.Contains(string(out), unit+".scope")
}

// lastNonEmptyLine 取多行输出的最后一条非空行（报错带原文，不刷屏）。
func lastNonEmptyLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			return line
		}
	}
	return ""
}
