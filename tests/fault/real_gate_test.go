// 真实故障套件的门控与 skip 打印。真实用例默认不执行，只有 KORE_REAL_FAULT=1
// 才进入；未开启时跳过并打印原因，避免「静默跳过」被误读成「真的通过」。
package fault

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

// realFaultEnv 是真实故障套件的环境门控：只有值为 "1" 时才真正注入。
const realFaultEnv = "KORE_REAL_FAULT"

// requireRealFault 检查门控；未开启时打印原因并跳过。
// 原因同时用 fmt.Printf 打到测试输出（-v 下可见）并作为 t.Skip 的原文，
// 门控状态必须可核对，不能只是一行 SKIP。
func requireRealFault(t *testing.T, scenario string) {
	t.Helper()
	if os.Getenv(realFaultEnv) == "1" {
		return
	}
	reason := fmt.Sprintf(
		"环境门控未开启：只有 %s=1 才运行真实故障用例（%s）；当前 %s=%q（默认 go test 不访问 systemd/cgroup/真实子进程/tmpfs/真实慢上游）",
		realFaultEnv, scenario, realFaultEnv, os.Getenv(realFaultEnv))
	fmt.Printf("[SKIP] %s: %s\n", t.Name(), reason)
	t.Skip(reason)
}

// skipRealFault 打印真实环境缺失的具体原因（含原始输出）并跳过当前用例。
// 环境确实不具备时跳过，不把缺失伪装成通过；具备时用例硬跑。
func skipRealFault(t *testing.T, reason string) {
	t.Helper()
	fmt.Printf("[SKIP] %s: %s\n", t.Name(), reason)
	t.Skip(reason)
}

// requireBin 返回 PATH 中的可执行文件绝对路径；缺失时打印可复现命令并跳过，
// 不把「机器上没装这个命令」写成用例失败，也不静默跳过。
func requireBin(t *testing.T, name, hint string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		skipRealFault(t, fmt.Sprintf("不可用环境：PATH 中无 %s（%v）；%s", name, err, hint))
	}
	return path
}
