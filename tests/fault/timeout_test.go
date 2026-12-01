package fault

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestFaultTimeout 注入超时故障：selfsign 在预算内未完成时返回 E_UPSTREAM，
// 且不留下半成品。
func TestFaultTimeout(t *testing.T) {
	svc, dir := newService(t, certs.FaultTimeout)
	info, perr := svc.SelfSign(certs.SelfSignRequest{Domain: "slow.example.com"})
	if info != nil {
		t.Fatalf("超时故障下不应返回证书，得到 %+v", info)
	}
	assertError(t, perr, pluginapi.E_UPSTREAM, "超时")
	assertNoCertFiles(t, dir)
}

// TestRealHandshakeTimeout 用"只监听不说 TLS"的真实 TCP 端点验证握手超时：
// 连接能建立但握手永远等不到 ServerHello，Verify 必须在预算内放弃并返回
// reachable=false，而不是挂死或报成协议错误。
//
// 补强断言（相对于只查 reachable=false）：耗时必须真的等满预算而不是快速
// 失败、错误必须是超时类、地址必须命中监听端点——否则连接被拒/解析失败也
// 会让 reachable=false 假通过。
func TestRealHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听本地端口失败: %v", err)
	}
	defer func() { _ = listener.Close() }()

	const budget = 200 * time.Millisecond
	svc := certs.NewService(certs.Options{Dir: t.TempDir(), VerifyTimeout: budget})
	start := time.Now()
	result, perr := svc.Verify(certs.VerifyRequest{Domain: listener.Addr().String()})
	elapsed := time.Since(start)
	if perr != nil {
		t.Fatalf("握手超时不应是协议错误，得到 %v", perr)
	}
	if result.Reachable {
		t.Fatalf("握手未完成不应 reachable=true: %+v", result)
	}
	if result.Error == "" {
		t.Fatal("握手超时应带 error 说明")
	}
	if !isTimeoutError(result.Error) {
		t.Fatalf("错误不是超时类，可能是别的失败（连接被拒/解析失败）：%q", result.Error)
	}
	if result.Address != listener.Addr().String() {
		t.Fatalf("探测地址=%q，期望监听地址 %q", result.Address, listener.Addr().String())
	}
	if result.Matched {
		t.Fatalf("握手失败不应 matched=true: %+v", result)
	}
	// 必须真的等满预算：快于预算说明失败原因不是握手超时。
	if elapsed < budget*3/4 {
		t.Fatalf("握手超时过早返回（%s < 预算 %s），失败原因可疑：error=%q", elapsed, budget, result.Error)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("握手超时未按预算生效，耗时 %s", elapsed)
	}
	t.Logf("真实握手超时：预算=%s 实际=%s error=%q", budget, elapsed.Round(time.Millisecond), result.Error)
}

// TestRealSlowUpstreamProductionTimeout 是"真实慢上游 + 生产超时"用例：上游
// 接受 TCP 连接但一个 TLS 字节都不回，服务用零值 VerifyTimeout 走生产默认
// 预算（internal/certs/verify.go:12 的 10s），必须等满秒级预算后放弃。
// 默认跳过（KORE_REAL_FAULT=1 时执行），避免普通测试固定等待 10s。
func TestRealSlowUpstreamProductionTimeout(t *testing.T) {
	requireRealFault(t, "真实慢上游 + 生产默认 TLS 握手预算")

	addr := startStalledTLSUpstream(t)
	svc := certs.NewService(certs.Options{Dir: t.TempDir()}) // 零值 VerifyTimeout → 生产默认
	start := time.Now()
	result, perr := svc.Verify(certs.VerifyRequest{Domain: addr})
	elapsed := time.Since(start)
	if perr != nil {
		t.Fatalf("慢上游握手超时不应是协议错误，得到 %v", perr)
	}
	if result.Reachable {
		t.Fatalf("慢上游未完成握手不应 reachable=true: %+v", result)
	}
	if !isTimeoutError(result.Error) {
		t.Fatalf("错误不是超时类：%q", result.Error)
	}
	if result.Address != addr {
		t.Fatalf("探测地址=%q，期望慢上游地址 %q", result.Address, addr)
	}
	// 生产默认预算 10s：必须真的等到秒级预算，而不是快速失败；上限防止挂死。
	if elapsed < 8*time.Second || elapsed > 15*time.Second {
		t.Fatalf("生产默认握手预算未生效：耗时 %s（期望 8s–15s，生产值 10s）error=%q", elapsed, result.Error)
	}
	t.Logf("真实慢上游：%s 不回 TLS，生产预算在 %s 截断，error=%q", addr, elapsed.Round(time.Millisecond), result.Error)
}

// startStalledTLSUpstream 起一个只 Accept、不回任何 TLS 字节的上游，返回地址。
// 连接保持到测试结束，确保客户端卡在握手而不是读到 EOF。
func startStalledTLSUpstream(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听慢上游端口失败: %v", err)
	}
	done := make(chan struct{})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				<-done
				_ = c.Close()
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(done)
		_ = listener.Close()
	})
	return listener.Addr().String()
}

// isTimeoutError 判断探测错误是否属于超时类（Go 网络错误或中文超时）。
func isTimeoutError(message string) bool {
	lower := strings.ToLower(message)
	return strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "deadline") ||
		strings.Contains(message, "超时")
}
