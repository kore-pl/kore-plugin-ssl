package fault

import (
	"os"
	"testing"

	"github.com/pengtang1024/kore-plugin-ssl/internal/certs"
)

// TestFaultCoversDeployMethods 校验 0.9.0 新增的部署编排三方法在入口被故障拦截：
// 故障下不下发、不回读、不写部署账本；并设无故障对照组防"永远失败"的假通过。
func TestFaultCoversDeployMethods(t *testing.T) {
	cases := []struct {
		name     string
		kind     certs.FaultKind
		wantCode string
		wantHint string
	}{
		{"kill", certs.FaultKill, "E_UPSTREAM", "kill"},
		{"timeout", certs.FaultTimeout, "E_UPSTREAM", "超时"},
		{"disk-full", certs.FaultDiskFull, "E_INTERNAL", "ENOSPC"},
		{"cgroup-limit", certs.FaultCgroupLimit, "E_INTERNAL", "OOM"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, dir := newService(t, tc.kind)
			applied, perr := svc.DeployApply(certs.DeployApplyRequest{Name: "fault.kore.local"})
			if applied != nil {
				t.Fatalf("故障下 deploy.apply 不应返回结果: %+v", applied)
			}
			assertError(t, perr, tc.wantCode, tc.wantHint)

			status, perr := svc.DeployStatus()
			if status != nil {
				t.Fatalf("故障下 deploy.status 不应返回结果: %+v", status)
			}
			assertError(t, perr, tc.wantCode, tc.wantHint)

			retried, perr := svc.DeployRetry(certs.DeployRetryRequest{})
			if retried != nil {
				t.Fatalf("故障下 deploy.retry 不应返回结果: %+v", retried)
			}
			assertError(t, perr, tc.wantCode, tc.wantHint)

			// 故障路径不得落部署账本（否则前端会看到伪造的部署态）。
			for _, entry := range mustReadDir(t, dir) {
				if entry.Name() == "deploy-state.json" {
					t.Fatal("故障路径不应写入部署账本 deploy-state.json")
				}
			}
		})
	}

	// 对照组：无故障时三个方法都正常返回（无账本 = 空视图，不是错误）。
	svc, dir := newService(t, certs.FaultNone)
	status, perr := svc.DeployStatus()
	if perr != nil || status.Count != 0 {
		t.Fatalf("对照组 deploy.status 应成功且 count=0，实际 %+v / %+v", status, perr)
	}
	if status.RecommendedTask.Schedule == "" {
		t.Fatal("对照组应给出推荐重试任务周期")
	}
	retried, perr := svc.DeployRetry(certs.DeployRetryRequest{})
	if perr != nil || retried.Checked != 0 {
		t.Fatalf("对照组 deploy.retry 应成功且 checked=0，实际 %+v / %+v", retried, perr)
	}
	// 对照组 deploy.apply 对不存在证书应 E_NOTFOUND（不是内部错误）。
	if _, perr := svc.DeployApply(certs.DeployApplyRequest{Name: "missing.kore.local"}); perr == nil || perr.Code != "E_NOTFOUND" {
		t.Fatalf("对照组对不存在证书应 E_NOTFOUND，实际 %+v", perr)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("证书目录应存在: %v", err)
	}
}
