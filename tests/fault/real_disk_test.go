//go:build linux

// 真实 ENOSPC 用例（方法级）：证书目录挂 64 KiB tmpfs，走生产
// certs.Service.SelfSign → issueSelfSigned → certStore.writePair → atomicWriteFile
// 真实落盘。断言：
//  1. 控制组：同一 tmpfs 上超过剩余空间的直接写返回 syscall.ENOSPC（内核限额真实生效）；
//  2. 生产路径：留 1 页空闲时私钥写成功、证书写失败 → 生产回滚私钥；填满 0 页时
//     私钥首写即失败；两次都返回 E_INTERNAL 且 message 含内核 errno 原文；
//  3. 无半写残留：两种失败后证书目录零文件（无 .crt/.key/.tmp），生产 List 回读 0 张。
//
// 挂 64 KiB tmpfs 需要 CAP_SYS_ADMIN，因此父用例用 `unshare -rm` 复跑本测试二进制、
// 只执行子用例；父进程只做环境探测与结论转述，子进程里的断言全是硬失败（不 skip），
// 避免「子进程 skip、父进程 exit 0」的假通过。
//
// 默认 go test 打印门控原文后 skip；真实注入由
// `KORE_REAL_FAULT=1 go test -count=1 ./tests/fault/...` 单独验收。
package fault

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

const (
	// realENOSPCChildEnv 把「已在 user+mount 命名空间内」传达给复用的测试二进制：
	// 值为挂了 64 KiB tmpfs 的根目录。
	realENOSPCChildEnv = "KORE_SSLF_ENOSPC_DIR"

	// realENOSPCChildCase 是子用例过滤表达式：父进程复跑同一二进制时只跑它。
	realENOSPCChildCase = "^TestRealENOSPCCertWriteNoHalf$"

	// realENOSPCTmpfsSize 是 tmpfs 容量：远小于一次正常签发之外的填充，便于精确控制空闲页。
	realENOSPCTmpfsSize = "64k"

	// realENOSPCPageBytes 是 tmpfs 的分配粒度（Linux 4 KiB 页）。
	realENOSPCPageBytes = 4096

	// realENOSPCEvidenceMarker 是子用例成功时必须出现的证据标记；父进程据此区分
	// 「子用例真跑通过」与「子用例 skip 后 exit 0」。
	realENOSPCEvidenceMarker = "真实 ENOSPC 证据："
)

// TestRealENOSPCCertWriteNoHalf 真实 ENOSPC（方法级）：证书目录是 64 KiB tmpfs，
// 生产 SelfSign 真实写私钥/证书触发内核 ENOSPC → 可读错误 + 回滚 + 无半写残留。
func TestRealENOSPCCertWriteNoHalf(t *testing.T) {
	requireRealFault(t, "64 KiB tmpfs 内生产 SelfSign 真实内核 ENOSPC")
	if dir := os.Getenv(realENOSPCChildEnv); dir != "" {
		requireENOSPCCertWriteNoHalf(t, dir)
		return
	}

	unshare := requireBin(t, "unshare", "复现命令 `unshare -rm sh -c 'mount -t tmpfs -o size=64k tmpfs <dir> && dd if=/dev/zero of=<dir>/x bs=1024 count=512'`")
	sh := requireBin(t, "sh", "复现命令 `unshare -rm sh -c 'mount -t tmpfs -o size=64k tmpfs <dir> && dd if=/dev/zero of=<dir>/x bs=1024 count=512'`")
	binary, err := os.Executable()
	if err != nil {
		t.Fatalf("定位测试二进制失败: %v", err)
	}
	root := t.TempDir()

	// 环境探测：同一命名空间里挂 64 KiB tmpfs 并写 512 KiB，必须拿到内核 ENOSPC。
	// 不具备 user namespace / tmpfs 限额的宿主在这里 skip，并打印可复现命令与原文。
	probe := `mount -t tmpfs -o size=` + realENOSPCTmpfsSize + ` tmpfs "$1" || exit 97
dd if=/dev/zero of="$1/probe.bin" bs=1024 count=512
status=$?
rm -f "$1/probe.bin"
exit $status`
	probeOut, probeErr := exec.Command(unshare, "-rm", sh, "-c", probe, "sh", root).CombinedOutput()
	if probeErr == nil || !strings.Contains(string(probeOut), "No space left on device") {
		skipRealFault(t, "不可用环境：user+mount 命名空间或 tmpfs 限额不可用（退出："+
			errText(probeErr)+"；原文："+lastLine(string(probeOut))+"）；复现命令 `unshare -rm sh -c 'mount -t tmpfs -o size=64k tmpfs <dir> && dd if=/dev/zero of=<dir>/x bs=1024 count=512'`")
	}

	// 子用例：同一二进制在新命名空间内只跑本用例，断言落在生产签发路径上。
	child := `mount -t tmpfs -o size=` + realENOSPCTmpfsSize + ` tmpfs "$1" || exit 97
exec "$2" -test.run="$3" -test.v -test.timeout=120s`
	cmd := exec.Command(unshare, "-rm", sh, "-c", child, "sh", root, binary, realENOSPCChildCase)
	cmd.Env = append(os.Environ(), realFaultEnv+"=1", realENOSPCChildEnv+"="+root)
	childOut, childErr := cmd.CombinedOutput()
	if childErr != nil {
		t.Fatalf("真实 ENOSPC 子用例失败（退出 %v）：\n%s", childErr, childOut)
	}
	if !strings.Contains(string(childOut), realENOSPCEvidenceMarker) {
		t.Fatalf("子用例退出 0 但没有 ENOSPC 证据标记（skip 不等于通过）：\n%s", childOut)
	}
	for _, line := range strings.Split(string(childOut), "\n") {
		if strings.Contains(line, realENOSPCEvidenceMarker) {
			t.Logf("子用例证据：%s", strings.TrimSpace(line))
		}
	}
	t.Logf("真实 ENOSPC 父进程核对：子用例在 unshare -rm 命名空间内 exit 0 且带证据标记；末行：%s",
		lastLine(string(childOut)))
}

// requireENOSPCCertWriteNoHalf 是命名空间内的子用例：在已挂 64 KiB tmpfs 的根目录上
// 走生产 SelfSign 真实落盘路径，分两阶段精确控制空闲页，断言内核 ENOSPC 被读成可读
// 错误且失败路径零残留。子用例内的环境问题一律硬失败，不 skip。
func requireENOSPCCertWriteNoHalf(t *testing.T, root string) {
	t.Helper()

	// 证据 0：目录容量确实是 64 KiB（tmpfs 限额已生效，不是普通目录）。
	_, totalBytes := tmpfsBytes(t, root)
	if totalBytes == 0 || totalBytes > 128<<10 {
		t.Fatalf("tmpfs 容量 = %d 字节，期望 ≤128 KiB 的限额（限额未生效）", totalBytes)
	}
	certDir := filepath.Join(root, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatalf("创建证书目录失败: %v", err)
	}

	// 证据 1：控制组——内核对本目录超过整盘容量的写入真的返回 ENOSPC。
	// 写入量取「总量 + 2 页」，空盘上也必然写穿限额；失败后删除释放已占用页。
	controlPath := filepath.Join(root, "kernel-probe.bin")
	controlBytes := totalBytes + 2*realENOSPCPageBytes
	controlErr := os.WriteFile(controlPath, make([]byte, controlBytes), 0o600)
	_ = os.Remove(controlPath)
	if !errors.Is(controlErr, syscall.ENOSPC) {
		t.Fatalf("控制组：写 %d 字节（容量 %d）未返回 ENOSPC，而是 %v", controlBytes, totalBytes, controlErr)
	}

	// 阶段 A：留 1 页空闲 → 私钥原子写成功，证书写失败，生产必须回滚私钥。
	fillA := fillTmpfsToFreePages(t, root, "a", realENOSPCPageBytes)
	svcA := certs.NewService(certs.Options{Dir: certDir})
	infoA, perrA := svcA.SelfSign(certs.SelfSignRequest{Domain: "enospc-a.example.com", Days: 30})
	requireENOSPCFailure(t, infoA, perrA, "写入证书失败")
	requireEmptyCertDir(t, certDir)
	requireEmptyCertList(t, svcA)

	// 阶段 B：填满 0 页空闲 → 私钥首写即失败，生产必须清理临时文件。
	fillB := fillTmpfsToFreePages(t, root, "b", 0)
	svcB := certs.NewService(certs.Options{Dir: certDir})
	infoB, perrB := svcB.SelfSign(certs.SelfSignRequest{Domain: "enospc-b.example.com", Days: 30})
	requireENOSPCFailure(t, infoB, perrB, "写入私钥失败")
	requireEmptyCertDir(t, certDir)
	requireEmptyCertList(t, svcB)

	t.Logf("%stmpfs 容量 %d 字节；控制组 %d 字节写入 → %v；"+
		"阶段A 留 %d 字节空闲（填充 %d）→ %s（%q），回滚私钥后目录零文件；"+
		"阶段B 留 0 字节空闲（填充 %d）→ %s（%q），清理临时文件后目录零文件；"+
		"生产 List 回读均为 count=0",
		realENOSPCEvidenceMarker, totalBytes, controlBytes, controlErr,
		realENOSPCPageBytes, fillA, perrA.Code, perrA.Message,
		fillB, perrB.Code, perrB.Message)
}

// requireENOSPCFailure 断言生产签发返回 E_INTERNAL、message 含内核 errno 原文与失败阶段，
// 且不是超时分支（写失败必须立即返回）。
func requireENOSPCFailure(t *testing.T, info *certs.CertInfo, perr *certs.CertError, wantStage string) {
	t.Helper()
	if info != nil {
		t.Fatalf("ENOSPC 下不应返回证书，得到 %+v", info)
	}
	if perr == nil {
		t.Fatal("ENOSPC 下应返回可读错误，实际成功")
	}
	if perr.Code != pluginapi.E_INTERNAL {
		t.Fatalf("错误码=%q，期望 %q（message=%q）", perr.Code, pluginapi.E_INTERNAL, perr.Message)
	}
	if !strings.Contains(strings.ToLower(perr.Message), "no space left on device") {
		t.Fatalf("错误信息未含内核 ENOSPC 原文（应至少出现 no space left on device）: %q", perr.Message)
	}
	if !strings.Contains(perr.Message, wantStage) {
		t.Fatalf("错误信息未命中生产失败阶段 %q: %q", wantStage, perr.Message)
	}
	if strings.Contains(perr.Message, "超时") {
		t.Fatalf("ENOSPC 场景落到超时分支（写失败应当立即返回）: %q", perr.Message)
	}
}

// requireEmptyCertDir 断言证书目录没有任何文件：无 .crt/.key 半成品、无 .tmp 临时文件。
func requireEmptyCertDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取证书目录失败: %v", err)
	}
	for _, entry := range entries {
		t.Fatalf("ENOSPC 失败后证书目录仍残留 %q（半写或未回滚）", entry.Name())
	}
}

// requireEmptyCertList 断言生产 List 回读不到任何证书（不是只靠目录扫描自证）。
func requireEmptyCertList(t *testing.T, svc *certs.Service) {
	t.Helper()
	list, perr := svc.List()
	if perr != nil {
		t.Fatalf("生产 List 回读失败: %v", perr)
	}
	if list == nil || list.Count != 0 {
		t.Fatalf("ENOSPC 后生产 List 应回读 0 张证书，实际 %+v", list)
	}
}

// tmpfsBytes 返回 root 所在文件系统的剩余与总字节数。
func tmpfsBytes(t *testing.T, root string) (uint64, uint64) {
	t.Helper()
	var stat syscall.Statfs_t
	if err := syscall.Statfs(root, &stat); err != nil {
		t.Fatalf("statfs %s 失败: %v", root, err)
	}
	size := uint64(stat.Bsize)
	return stat.Bfree * size, stat.Blocks * size
}

// fillTmpfsToFreePages 用填充文件把 root 的剩余空间精确压到 leaveBytes，
// 并回读 statfs 确认；返回本次写入的填充字节数。leaveBytes 必须是页的整数倍。
func fillTmpfsToFreePages(t *testing.T, root, label string, leaveBytes uint64) uint64 {
	t.Helper()
	free, total := tmpfsBytes(t, root)
	if free < leaveBytes {
		t.Fatalf("填充前剩余 %d 字节 < 目标 %d（容量 %d）", free, leaveBytes, total)
	}
	fill := free - leaveBytes
	if fill > 0 {
		path := filepath.Join(root, fmt.Sprintf("filler-%s.bin", label))
		if err := os.WriteFile(path, make([]byte, fill), 0o600); err != nil {
			t.Fatalf("填充 tmpfs（阶段 %s，%d 字节）失败: %v", label, fill, err)
		}
	}
	gotFree, gotTotal := tmpfsBytes(t, root)
	if gotFree != leaveBytes {
		t.Fatalf("填充后剩余 = %d 字节，期望 %d（容量 %d，填充 %d）", gotFree, leaveBytes, gotTotal, fill)
	}
	return fill
}

// errText 把 error 压成一行，nil 时返回 "nil"（skip 证据不丢）。
func errText(err error) string {
	if err == nil {
		return "nil"
	}
	return strings.Join(strings.Fields(err.Error()), " ")
}

// lastLine 取多行输出的最后一条非空行（报错带原文，不刷屏）。
func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			return line
		}
	}
	return ""
}
