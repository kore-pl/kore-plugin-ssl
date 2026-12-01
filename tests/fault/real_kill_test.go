//go:build linux

// 真实 SIGKILL 用例：ssl 的签发命令面是生产 ACMEIssue → runACMETool →
// exec.CommandContext 拉起的本机 certbot / acme.sh 子进程（acme.go:257-266）。
// ssl.selfsign 走原生 crypto/x509，不经过子进程，因此"签发命令被 kill -9"的
// 真实故障域就在这条外部客户端通道上。
//
// 替身是一个真实 sh 脚本，经既有 Options.ACMETools（测试注入客户端路径，生产恒为
// nil）被生产解析并在 ACMEIssue 中拉起；脚本先把停机前原文写到 stderr、把生产构造
// 的 argv 与自身 PID 登记到文件，然后 exec sleep 等待外部 kill -9。断言不依赖构造的
// 错误串：
//  1. 生产 ACMEIssue 返回可读 E_UPSTREAM，message 含工具名与内核归因 "signal: killed"，
//     且不是 300s 超时分支；
//  2. 错误 hint（工具输出尾部）保留替身停机前的原文，证明错误可读；
//  3. 被杀 PID 已被生产 exec.Wait 回收（kill(pid,0)=ESRCH）；
//  4. 失败路径零落盘：既有证书/私钥字节不变，目录里没有任何新证书/私钥（含半成品）。
//
// 默认 go test 打印门控原文后 skip；真实注入由
// `KORE_REAL_FAULT=1 go test -count=1 ./tests/fault/...` 单独验收。
package fault

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

const (
	// realKillReadyBudget 是等待替身登记 PID 的上限。
	realKillReadyBudget = 10 * time.Second
	// realKillCallBudget 是注入 SIGKILL 后等待生产方法收敛的上限。
	realKillCallBudget = 10 * time.Second
)

// killableCertbotStandIn 是 certbot 替身模板：--version 让生产探测通过；签发调用时
// 先输出停机前原文，再登记 argv 与 PID，最后 exec sleep 等待外部 SIGKILL。
// 顺序有意为之：PID 文件最后写，父测试看到它时前两项已落盘，避免 kill 抢跑导致断言抖动。
const killableCertbotStandIn = `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "certbot 9.9.9-test"
  exit 0
fi
echo "替身 certbot 已启动，等待 SIGKILL" >&2
printf '%s\n' "$*" > @ARGS@
printf '%s\n' "$$" > @PID@
exec sleep 30
`

// TestRealSIGKILLIssuanceStandIn 真实 SIGKILL：生产 ACMEIssue 拉起签发命令替身，
// 测试从外部 kill -9 → 可读 E_UPSTREAM + 既有状态零改动、无新证书/私钥半成品。
func TestRealSIGKILLIssuanceStandIn(t *testing.T) {
	requireRealFault(t, "生产 ACMEIssue 拉起的签发命令替身被外部 kill -9")
	requireBin(t, "sh", "复现命令 `sh -c 'printf \"%s\\n\" \"$$\" > runner.pid; exec sleep 30'` + `kill -9 <pid>`")
	requireBin(t, "sleep", "复现命令 `sh -c 'printf \"%s\\n\" \"$$\" > runner.pid; exec sleep 30'` + `kill -9 <pid>`")

	dir := t.TempDir()
	scriptDir := t.TempDir()
	pidPath := filepath.Join(scriptDir, "runner.pid")
	argsPath := filepath.Join(scriptDir, "runner.argv")
	toolPath := filepath.Join(scriptDir, "certbot")
	script := strings.NewReplacer(
		"@ARGS@", shellQuote(argsPath),
		"@PID@", shellQuote(pidPath),
	).Replace(killableCertbotStandIn)
	if err := os.WriteFile(toolPath, []byte(script), 0o755); err != nil {
		t.Fatalf("写入签发命令替身失败: %v", err)
	}

	// 先真实签一张自签证书作为既有状态：故障路径不得改写它，也不得新增任何证书文件。
	svc := certs.NewService(certs.Options{
		Dir:       dir,
		ACMETools: map[string]string{"certbot": toolPath},
	})
	if _, perr := svc.SelfSign(certs.SelfSignRequest{Domain: "existing.example.com", Days: 30}); perr != nil {
		t.Fatalf("准备既有自签证书失败: %v", perr)
	}
	before := snapshotFiles(t, dir)

	type outcome struct {
		result *certs.ACMEIssueResult
		perr   *certs.CertError
	}
	done := make(chan outcome, 1)
	go func() {
		result, callErr := svc.ACMEIssue(certs.ACMEIssueRequest{
			Domain:  "kill-real.example.com",
			Email:   "ops@example.com",
			Confirm: true,
		})
		done <- outcome{result: result, perr: callErr}
	}()

	pid := waitStandInPID(t, pidPath)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	// 先证真：进程活着才谈得上「被 kill -9 杀死」。
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("替身 pid=%d 在注入前已不存在（%v），PID 文件可能是陈旧值", pid, err)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill -9 真实签发命令替身 pid=%d 失败: %v", pid, err)
	}

	var got outcome
	select {
	case got = <-done:
	case <-time.After(realKillCallBudget):
		t.Fatalf("SIGKILL 后生产 ACMEIssue 未在 %s 内收敛", realKillCallBudget)
	}
	if got.result != nil {
		t.Fatalf("签发命令被 SIGKILL 后不应返回证书: %+v", got.result)
	}
	if got.perr == nil {
		t.Fatal("签发命令被 SIGKILL 后应返回可读错误，实际成功")
	}
	if got.perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("错误码=%q，期望 %q（message=%q）", got.perr.Code, pluginapi.E_UPSTREAM, got.perr.Message)
	}
	if !strings.Contains(got.perr.Message, "certbot") {
		t.Fatalf("错误信息未点名签发工具 certbot: %q", got.perr.Message)
	}
	// "signal: killed" 是 Go 对 SIGKILL 的内核归因；SIGTERM 会写成 "terminated"。
	if !strings.Contains(got.perr.Message, "signal: killed") {
		t.Fatalf("错误信息未含内核归因 signal: killed: %q", got.perr.Message)
	}
	if strings.Contains(got.perr.Message, "超时") {
		t.Fatalf("错误落到超时分支，说明子进程不是被 SIGKILL 终止的: %q", got.perr.Message)
	}
	if !strings.Contains(got.perr.Hint, "等待 SIGKILL") {
		t.Fatalf("错误 hint 未保留替身停机前原文（可读性不足）: %q", got.perr.Hint)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("SIGKILL 后替身 pid=%d 未被生产 Wait 回收（kill(pid,0)=%v，期望 ESRCH）", pid, err)
	}

	// argv 由生产 acmeArgs 构造：证明被杀的确实是 ACMEIssue 拉起的那次调用。
	rawArgs, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("读取替身 argv 失败: %v", err)
	}
	argv := strings.TrimSpace(string(rawArgs))
	for _, want := range []string{"certonly", "--standalone", "-d", "kill-real.example.com"} {
		if !strings.Contains(argv, want) {
			t.Fatalf("生产构造的 argv 缺 %q: %q", want, argv)
		}
	}

	// 失败路径零落盘：既有证书/私钥逐字节不变，没有新增任何文件（含 .crt/.key/.tmp）。
	assertFilesUnchanged(t, dir, before)
	list, perr := svc.List()
	if perr != nil || list == nil || list.Count != 1 || list.Certs[0].Domain != "existing.example.com" {
		t.Fatalf("故障后生产 List 回读不符（应仍只有既有证书）: %+v / %+v", list, perr)
	}

	t.Logf("真实 SIGKILL 证据：生产 ACMEIssue 拉起签发命令替身 pid=%d（argv=%q）；"+
		"外部 kill -9 后返回 %s（%q），hint=%q；kill(pid,0)=ESRCH；既有证书 %q 字节未变，"+
		"证书目录无新增文件（无半成品证书/私钥）",
		pid, argv, got.perr.Code, got.perr.Message, got.perr.Hint, list.Certs[0].File)
}

// waitStandInPID 轮询等待替身把 PID 写入文件，超时即失败。
func waitStandInPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(realKillReadyBudget)
	var lastErr error
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if convErr == nil && pid > 0 {
				return pid
			}
			lastErr = convErr
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待签发命令替身登记 PID 超时（%s）: %v", realKillReadyBudget, lastErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// shellQuote 把路径安全地嵌入替身脚本的单引号串。
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
