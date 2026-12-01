//go:build linux

package boundary

import (
	"fmt"
	"sync"
	"testing"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
)

// 并发：部署编排的账本是共享可变状态（deploy-state.json + deployMu）。
//
// 真实威胁面：前端多标签页同时点「部署到站点」、或 scheduler 重试与人工重试撞在一起。
// 若账本读改写没有串行化，会出现"两个 reload 同时发、attempts 相互覆盖"的静默错乱。
// 本用例断言：并发 apply 不丢条目、不死锁、无数据竞争（必须用 -race 跑）。
func TestConcurrentDeployApplyNoLostRecord(t *testing.T) {
	const goroutines = 8
	dir := t.TempDir()
	svc := newService(t, dir)

	domains := make([]string, goroutines)
	for i := 0; i < goroutines; i++ {
		domains[i] = fmt.Sprintf("deploy-%02d.kore.local", i)
		mustSelfSign(t, svc, domains[i])
	}

	start := make(chan struct{})
	errCh := make(chan error, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			// 站点不可达 → 每条都会落 deploy_failed 账本条目；关键是"不丢、不错乱"。
			if _, perr := svc.DeployApply(certs.DeployApplyRequest{
				Name: domains[index], Sites: []string{fmt.Sprintf("site-%02d.kore.local", index)},
			}); perr != nil {
				errCh <- fmt.Errorf("deploy.apply %s: %s/%s", domains[index], perr.Code, perr.Message)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("并发部署返回协议错误（部署失败是观测值，不应是协议错误）: %v", err)
	}

	status, perr := svc.DeployStatus()
	if perr != nil {
		t.Fatalf("读取部署状态失败: %s/%s", perr.Code, perr.Message)
	}
	if status.Count != goroutines {
		t.Fatalf("并发部署后账本条目=%d，期望 %d（丢更新）", status.Count, goroutines)
	}
	for _, rec := range status.Records {
		if rec.State != certs.DeployFailed {
			t.Fatalf("站点不可达应判 deploy_failed，实际 %s（%s）", rec.State, rec.Cert)
		}
		if rec.Attempts != 1 {
			t.Fatalf("%s 的 attempts=%d，期望 1（并发下被覆盖）", rec.Cert, rec.Attempts)
		}
		if rec.NextRetryAt == "" {
			t.Fatalf("%s 首次失败必须给出下次重试时间", rec.Cert)
		}
	}
}
