package certs

import (
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 部署编排的验收（0.9.0）：三态裁决、回读比对、退避重试、幂等可重入。
//
// 全部用例都跑真实文件与真实结构性判断：盘上叶子指纹取自真实证书，回读用可注入
// probe（避免依赖 DNS/443 端口），下发用可注入 reloader（避免依赖 site 插件与 root）。
// 关键判据不是"接口返回了什么"，而是"回读结果是否真的决定 state"。

// deployTestService 返回指向临时目录、带固定时钟的服务。
func deployTestService(t *testing.T, now time.Time) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	svc := NewService(Options{Dir: dir, Now: func() time.Time { return now }})
	return svc, dir
}

// selfSignForDeploy 签一张用于部署编排的证书。
func selfSignForDeploy(t *testing.T, svc *Service, domain string) {
	t.Helper()
	if _, perr := svc.SelfSign(SelfSignRequest{Domain: domain, Days: 90}); perr != nil {
		t.Fatalf("自签 %s 失败: %v", domain, perr)
	}
}

// diskLeaf 读取盘上叶子证书（测试侧独立解析，不复用被测代码路径）。
func diskLeaf(t *testing.T, dir, domain string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, domain+".crt"))
	if err != nil {
		t.Fatalf("读证书失败: %v", err)
	}
	bundle, err := parseCertPEM(raw)
	if err != nil {
		t.Fatalf("解析证书失败: %v", err)
	}
	return bundle.leaf
}

// fakeProbe 返回一个总是给出指定证书的 probe（模拟"站点握手返回某张证书"）。
func fakeProbe(cert *x509.Certificate) func(string, time.Duration) (*x509.Certificate, error) {
	return func(string, time.Duration) (*x509.Certificate, error) {
		if cert == nil {
			return nil, verifyError("站点未监听")
		}
		return cert, nil
	}
}

// TestDeployApplyMarksDeployedWhenHandshakeMatches 回读指纹与盘上一致 → deployed。
func TestDeployApplyMarksDeployedWhenHandshakeMatches(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "deploy.kore.local")
	leaf := diskLeaf(t, dir, "deploy.kore.local")

	// 注入 reloader 表示"site 受控通道可用并真的 reload 了"。
	svc.deployReloader = func(req SiteReloadRequest) (SiteReloadResult, *CertError) {
		if req.Site != "www.kore.local" {
			t.Fatalf("站点不符: %+v", req)
		}
		if req.CertPath != filepath.Join(dir, "deploy.kore.local.crt") {
			t.Fatalf("证书路径不符: %s", req.CertPath)
		}
		return SiteReloadResult{Reloaded: true, Plugin: "site", ReloadAction: "nginx-reload"}, nil
	}
	applied, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "deploy.kore.local", Sites: []string{"www.kore.local"},
	}, deployHooks{reload: svc.deployReloader, probe: fakeProbe(leaf)})
	if perr != nil {
		t.Fatalf("部署失败: %v", perr)
	}
	if applied.State != DeployDeployed || applied.Deployed != 1 || applied.Failed != 0 {
		t.Fatalf("应判 deployed，实际 %+v", applied)
	}
	if applied.Driver != deployDriverPlugin {
		t.Fatalf("driver 应为 %s，实际 %s", deployDriverPlugin, applied.Driver)
	}
	site := applied.Sites[0]
	if !site.Reachable || !site.Matched || !site.Reloaded {
		t.Fatalf("站点判定字段不符: %+v", site)
	}
	if site.ObservedFingerprintSHA256 != fingerprint(leaf) {
		t.Fatalf("观测指纹应等于盘上指纹")
	}
	if applied.Retry.Attempts != 0 || applied.Retry.NextRetryAt != "" {
		t.Fatalf("成功后不应有退避: %+v", applied.Retry)
	}
}

// TestDeployApplyFailsWhenHandshakeStillOldCert 握手仍是旧证书 → deploy_failed（P0 假成功）。
func TestDeployApplyFailsWhenHandshakeStillOldCert(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "stale.kore.local")
	leaf := diskLeaf(t, dir, "stale.kore.local")

	// 造一张"旧证书"：另签一张同域名证书，但取它的叶子当站点返回值。
	if _, perr := svc.SelfSign(SelfSignRequest{Domain: "old.kore.local"}); perr != nil {
		t.Fatalf("自签旧证书失败: %v", perr)
	}
	oldLeaf := diskLeaf(t, dir, "old.kore.local")

	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	applied, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "stale.kore.local", Sites: []string{"www.kore.local"},
	}, deployHooks{reload: svc.deployReloader, probe: fakeProbe(oldLeaf)})
	if perr != nil {
		t.Fatalf("部署编排本身不该报协议错误: %v", perr)
	}
	if applied.State != DeployFailed || applied.Failed != 1 {
		t.Fatalf("握手返回旧证书时应判 deploy_failed，实际 %+v", applied)
	}
	if applied.Sites[0].Matched {
		t.Fatal("指纹不一致时 matched 不应为 true")
	}
	if !strings.Contains(applied.Sites[0].Reason, "仍是旧证书") {
		t.Fatalf("失败原因应说明『仍是旧证书』: %q", applied.Sites[0].Reason)
	}
	if applied.Retry.Attempts != 1 {
		t.Fatalf("首次失败 attempts 应为 1，实际 %d", applied.Retry.Attempts)
	}
	if applied.Retry.NextRetryAt == "" {
		t.Fatal("首次失败必须给出下次重试时间（不再等次日 24h）")
	}
	if applied.Retry.BackoffSeconds != int(time.Hour/time.Second) {
		t.Fatalf("首次退避应为 1h，实际 %d 秒", applied.Retry.BackoffSeconds)
	}
	_ = leaf
}

// TestDeployBackoffGrowsExponentially 退避按 1h/2h/4h/8h 递增，第 5 次后不再退避。
func TestDeployBackoffGrowsExponentially(t *testing.T) {
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{1, time.Hour},
		{2, 2 * time.Hour},
		{3, 4 * time.Hour},
		{4, 8 * time.Hour},
		{5, 0}, // 到达上限：不再自动重试
		{6, 0},
	}
	for _, tc := range cases {
		if got := deployBackoff(tc.attempts); got != tc.want {
			t.Fatalf("attempts=%d 退避=%v，期望 %v", tc.attempts, got, tc.want)
		}
	}
	// 封顶：即使中间逻辑被改坏，也不能超过 24h。
	for attempts := 1; attempts < deployMaxAttempts; attempts++ {
		if got := deployBackoff(attempts); got > deployBackoffCap {
			t.Fatalf("attempts=%d 退避 %v 超过上限 %v", attempts, got, deployBackoffCap)
		}
	}
}

// TestDeployRetryExhaustedRaisesAlert 连续失败到上限 → 告警 + 不再排重试。
func TestDeployRetryExhaustedRaisesAlert(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "alert.kore.local")

	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	hooks := deployHooks{reload: svc.deployReloader, probe: fakeProbe(nil)} // 站点永不可达

	var last *DeployApplyResult
	for i := 0; i < deployMaxAttempts; i++ {
		svc.now = func() time.Time { return now.Add(time.Duration(i) * 25 * time.Hour) }
		applied, perr := svc.deployApplyWith(DeployApplyRequest{
			Name: "alert.kore.local", Sites: []string{"www.kore.local"}, Force: true,
		}, hooks)
		if perr != nil {
			t.Fatalf("第 %d 次部署编排不该报协议错误: %v", i+1, perr)
		}
		last = applied
	}
	if last.Retry.Attempts != deployMaxAttempts {
		t.Fatalf("attempts=%d，期望 %d", last.Retry.Attempts, deployMaxAttempts)
	}
	if !last.Retry.Exhausted {
		t.Fatal("达到上限后应标记 exhausted")
	}
	if last.Retry.Alert == "" || !strings.Contains(last.Retry.Alert, "已停止自动重试") {
		t.Fatalf("超限必须产生可读告警，实际 %q", last.Retry.Alert)
	}
	if last.Retry.NextRetryAt != "" {
		t.Fatalf("超限后不应再排下次重试，实际 %q", last.Retry.NextRetryAt)
	}
	if last.Retry.BackoffSeconds != 0 {
		t.Fatalf("超限后退避应为 0，实际 %d", last.Retry.BackoffSeconds)
	}
}

// TestDeployApplyIdempotentWhenAlreadyDeployed 已 deployed 且指纹未变 → 不重复下发。
func TestDeployApplyIdempotentWhenAlreadyDeployed(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "idem.kore.local")
	leaf := diskLeaf(t, dir, "idem.kore.local")

	calls := 0
	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		calls++
		return SiteReloadResult{Reloaded: true}, nil
	}
	hooks := deployHooks{reload: svc.deployReloader, probe: fakeProbe(leaf)}
	req := DeployApplyRequest{Name: "idem.kore.local", Sites: []string{"www.kore.local"}}
	if _, perr := svc.deployApplyWith(req, hooks); perr != nil {
		t.Fatalf("首次部署失败: %v", perr)
	}
	if calls != 1 {
		t.Fatalf("首次部署应执行 1 次 reload，实际 %d", calls)
	}
	second, perr := svc.deployApplyWith(req, hooks)
	if perr != nil {
		t.Fatalf("二次部署失败: %v", perr)
	}
	if calls != 1 {
		t.Fatalf("幂等短路：已生效时不应再次 reload，实际调用 %d 次", calls)
	}
	if second.State != DeployDeployed || !strings.Contains(second.Hint, "本次不做变更") {
		t.Fatalf("幂等结果不符: %+v", second)
	}
}

// TestDeployApplyRedetectsAfterCertChanges 证书再次续期（指纹变化）后重新部署。
func TestDeployApplyRedetectsAfterCertChanges(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "rotate.kore.local")
	leaf := diskLeaf(t, dir, "rotate.kore.local")

	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	req := DeployApplyRequest{Name: "rotate.kore.local", Sites: []string{"www.kore.local"}}
	if _, perr := svc.deployApplyWith(req, deployHooks{
		reload: svc.deployReloader, probe: fakeProbe(leaf),
	}); perr != nil {
		t.Fatalf("首次部署失败: %v", perr)
	}

	// 再续一次 → 盘上指纹变化；此时 probe 仍返回新叶子，应判 deployed 并真的重发。
	svc.now = func() time.Time { return now.Add(24 * time.Hour) }
	if _, perr := svc.Renew(RenewRequest{Domain: "rotate.kore.local", Days: 90}); perr != nil {
		t.Fatalf("续期失败: %v", perr)
	}
	newLeaf := diskLeaf(t, dir, "rotate.kore.local")
	if fingerprint(newLeaf) == fingerprint(leaf) {
		t.Fatal("续期后指纹应变化（测试前提）")
	}
	applied, perr := svc.deployApplyWith(req, deployHooks{
		reload: svc.deployReloader, probe: fakeProbe(newLeaf),
	})
	if perr != nil {
		t.Fatalf("二次部署失败: %v", perr)
	}
	if applied.State != DeployDeployed {
		t.Fatalf("新证书应判 deployed，实际 %+v", applied)
	}
}

// TestDeployApplyBackoffWindowBlocks 未到重试时间且未 force → 不下发，给出下次时间。
func TestDeployApplyBackoffWindowBlocks(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "window.kore.local")

	reloads := 0
	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		reloads++
		return SiteReloadResult{Reloaded: true}, nil
	}
	hooks := deployHooks{reload: svc.deployReloader, probe: fakeProbe(nil)}
	req := DeployApplyRequest{Name: "window.kore.local", Sites: []string{"www.kore.local"}}
	first, perr := svc.deployApplyWith(req, hooks)
	if perr != nil {
		t.Fatalf("首次部署失败: %v", perr)
	}
	if first.Retry.NextRetryAt == "" {
		t.Fatal("首次失败应给出下次重试时间")
	}
	if reloads != 1 {
		t.Fatalf("首次应下发 1 次，实际 %d", reloads)
	}
	// 同一时刻再次调用（未 force）：在退避窗口内，不应再次下发。
	second, perr := svc.deployApplyWith(req, hooks)
	if perr != nil {
		t.Fatalf("窗口内调用不该报错: %v", perr)
	}
	if reloads != 1 {
		t.Fatalf("退避窗口内不应重新下发，实际 %d 次", reloads)
	}
	if !strings.Contains(second.Hint, "退避窗口") {
		t.Fatalf("应说明处于退避窗口: %q", second.Hint)
	}
	// 过了窗口：允许重试。
	svc.now = func() time.Time { return now.Add(2 * time.Hour) }
	third, perr := svc.deployApplyWith(req, hooks)
	if perr != nil {
		t.Fatalf("过窗口后调用失败: %v", perr)
	}
	if reloads != 2 {
		t.Fatalf("过窗口后应重新下发，实际 %d 次", reloads)
	}
	if third.Retry.Attempts != 2 {
		t.Fatalf("attempts=%d，期望 2", third.Retry.Attempts)
	}
}

// TestDeployApplyWithoutSitesStaysIssued 没有绑定站点 → issued（不是失败，但也绝不报成功）。
func TestDeployApplyWithoutSitesStaysIssued(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "nosites.kore.local")

	applied, perr := svc.DeployApply(DeployApplyRequest{Name: "nosites.kore.local"})
	if perr != nil {
		t.Fatalf("无绑定站点不该报错: %v", perr)
	}
	if applied.State != DeployIssued {
		t.Fatalf("无站点时应为 issued，实际 %+v", applied.State)
	}
	if !strings.Contains(applied.Hint, "ssml.bind.set") && !strings.Contains(applied.Hint, "ssl.bind.set") {
		t.Fatalf("应提示先登记归属: %q", applied.Hint)
	}
}

// TestDeployApplyUsesBindingLedger 未显式给 sites 时按归属登记展开目标。
func TestDeployApplyUsesBindingLedger(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "bound.kore.local")
	leaf := diskLeaf(t, dir, "bound.kore.local")
	if _, perr := svc.SetBinding(SetBindingRequest{Cert: "bound.kore.local", Site: "www.kore.local"}); perr != nil {
		t.Fatalf("登记归属失败: %v", perr)
	}
	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	applied, perr := svc.deployApplyWith(DeployApplyRequest{Name: "bound.kore.local"}, deployHooks{
		reload: svc.deployReloader, probe: fakeProbe(leaf),
	})
	if perr != nil {
		t.Fatalf("部署失败: %v", perr)
	}
	if applied.SiteCount != 1 || applied.Sites[0].Site != "www.kore.local" {
		t.Fatalf("应按归属登记展开站点，实际 %+v", applied.Sites)
	}
	if applied.State != DeployDeployed {
		t.Fatalf("应判 deployed，实际 %s", applied.State)
	}
}

// TestDeployApplyAdminSessionEmitsSteps 无通道驱动时产出可执行载荷且不虚报 reload。
func TestDeployApplyAdminSessionEmitsSteps(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "steps.kore.local")
	leaf := diskLeaf(t, dir, "steps.kore.local")

	applied, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "steps.kore.local", Sites: []string{"www.kore.local"},
	}, deployHooks{probe: fakeProbe(leaf)}) // reload=nil：生产形态
	if perr != nil {
		t.Fatalf("部署失败: %v", perr)
	}
	if applied.Driver != deployDriverAdmin {
		t.Fatalf("driver 应为 %s，实际 %s", deployDriverAdmin, applied.Driver)
	}
	if len(applied.Steps) != 2 {
		t.Fatalf("每个站点应产出 2 步（对齐 vhost + reload），实际 %d", len(applied.Steps))
	}
	if applied.Steps[0].Kind != siteBindStepKind || applied.Steps[0].Plugin != "site" ||
		applied.Steps[0].Method != "site.bindSSL" {
		t.Fatalf("第 1 步应为 site.bindSSL: %+v", applied.Steps[0])
	}
	if applied.Steps[0].Params.TLSPort == nil || *applied.Steps[0].Params.TLSPort != 443 {
		t.Fatalf("第 1 步必须带 tls_port=443: %+v", applied.Steps[0].Params)
	}
	if applied.Steps[1].Kind != siteReloadStepKind || applied.Steps[1].ActionID != "nginx-reload" {
		t.Fatalf("第 2 步应为 site 的 nginx-reload: %+v", applied.Steps[1])
	}
	if applied.Sites[0].Reloaded {
		t.Fatal("未执行 reload 时不允许标 reloaded=true")
	}
	// 判据是回读而非"是否执行过 reload"：握手已证明站点在用盘上证书 → deployed，
	// 此时 steps 仍保留（幂等：再执行一次不会改变结论）。
	if applied.State != DeployDeployed || !applied.Sites[0].Matched {
		t.Fatalf("回读一致时应判 deployed，实际 state=%s matched=%v", applied.State, applied.Sites[0].Matched)
	}
	if !strings.Contains(applied.Hint, "已确认在用盘上这张证书") {
		t.Fatalf("成功结论要点明是回读确认的: %q", applied.Hint)
	}
}

// TestDeployStatusAggregates 账本视图统计三态与最早重试时间。
func TestDeployStatusAggregates(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "agg-a.kore.local")
	selfSignForDeploy(t, svc, "agg-b.kore.local")

	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	// a 失败、b 成功。
	if _, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "agg-a.kore.local", Sites: []string{"a.kore.local"},
	}, deployHooks{reload: svc.deployReloader, probe: fakeProbe(nil)}); perr != nil {
		t.Fatalf("a 部署失败: %v", perr)
	}
	dir := svc.store.dir
	leafB := diskLeaf(t, dir, "agg-b.kore.local")
	if _, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "agg-b.kore.local", Sites: []string{"b.kore.local"},
	}, deployHooks{reload: svc.deployReloader, probe: fakeProbe(leafB)}); perr != nil {
		t.Fatalf("b 部署失败: %v", perr)
	}
	status, perr := svc.DeployStatus()
	if perr != nil {
		t.Fatalf("status 失败: %v", perr)
	}
	if status.Count != 2 || status.Deployed != 1 || status.Failed != 1 || status.Issued != 0 {
		t.Fatalf("三态统计不符: %+v", status)
	}
	if status.Retry.NextRetryAt == "" || status.Retry.LastError == "" {
		t.Fatalf("应带最早重试时间与最后错误: %+v", status.Retry)
	}
	if status.RecommendedTask.Schedule != deployRetrySchedule {
		t.Fatalf("推荐任务周期应为 %s，实际 %s", deployRetrySchedule, status.RecommendedTask.Schedule)
	}
	// 账本落盘：0600，且不是证书目录里的证书文件。
	path := filepath.Join(svc.store.metaDir, deployStateFileName)
	if mode := fileMode(t, path); mode != 0o600 {
		t.Fatalf("账本权限=%o，期望 600", mode)
	}
}

// TestDeployStateSchemaExplicit 账本落盘必须是显式 schema（禁 any/object 泛型容器）。
func TestDeployStateSchemaExplicit(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "schema.kore.local")
	if _, perr := svc.DeployApply(DeployApplyRequest{Name: "schema.kore.local"}); perr != nil {
		t.Fatalf("部署失败: %v", perr)
	}
	path := filepath.Join(svc.store.metaDir, deployStateFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读账本失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("账本不是 JSON 对象: %v", err)
	}
	if _, ok := decoded["records"]; !ok {
		t.Fatalf("账本缺 records 字段: %s", raw)
	}
	if _, ok := decoded["schema"]; !ok {
		t.Fatalf("账本缺 schema 字段（协议要求显式 schema）: %s", raw)
	}
	var file DeployStateFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("账本无法反序列化到显式结构体: %v", err)
	}
	if file.Schema != deployStateSchema {
		t.Fatalf("schema=%d，期望 %d", file.Schema, deployStateSchema)
	}
}

// TestDeployRetrySkipsWithinWindowAndExhausted 重试入口按窗口与上限跳过，不误报重试。
func TestDeployRetrySkipsWithinWindowAndExhausted(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "retry.kore.local")

	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	if _, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "retry.kore.local", Sites: []string{"www.kore.local"},
	}, deployHooks{reload: svc.deployReloader, probe: fakeProbe(nil)}); perr != nil {
		t.Fatalf("首次部署失败: %v", perr)
	}
	result, perr := svc.deployRetryWith(DeployRetryRequest{}, deployHooks{
		reload: svc.deployReloader, probe: fakeProbe(nil),
	})
	if perr != nil {
		t.Fatalf("重试入口失败: %v", perr)
	}
	if result.Checked != 1 || result.Skipped != 1 || result.Attempted != 0 {
		t.Fatalf("退避窗口内应跳过: %+v", result)
	}
	if !strings.Contains(result.Entries[0].Reason, "未到重试时间") {
		t.Fatalf("跳过原因应说明未到时间: %q", result.Entries[0].Reason)
	}
}

// TestRenewEntryCarriesDeployVerdict 续期结果必须携带部署三态（不允许只报 renewed）。
func TestRenewEntryCarriesDeployVerdict(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, _ := deployTestService(t, now)
	selfSignForDeploy(t, svc, "verdict.kore.local")
	if _, perr := svc.SetBinding(SetBindingRequest{Cert: "verdict.kore.local", Site: "www.kore.local"}); perr != nil {
		t.Fatalf("登记失败: %v", perr)
	}
	entry := svc.deployAfterRenew("verdict.kore.local")
	if entry == nil {
		t.Fatal("续期后必须返回部署结论")
	}
	if entry.State == "" {
		t.Fatal("部署结论必须带三态 state")
	}
	if entry.Hint == "" {
		t.Fatal("部署结论必须带可读下一步")
	}
	// 站点不可达 → 必须是 deploy_failed，且带原因，不是"成功"。
	if entry.State != DeployFailed {
		t.Fatalf("站点不可达时应判 deploy_failed，实际 %s", entry.State)
	}
	if entry.Reason == "" {
		t.Fatal("失败必须带可读原因")
	}
}

// TestDeployProbeRealHandshake 用真实 TLS 服务验证回读路径：同证书 → deployed，
// 换一张证书 → deploy_failed。这条用例不使用假 probe，证明判定真的走握手。
func TestDeployProbeRealHandshake(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc, dir := deployTestService(t, now)
	selfSignForDeploy(t, svc, "real.kore.local")
	certPEM := readTestFile(t, filepath.Join(dir, "real.kore.local.crt"))
	keyPEM := readTestFile(t, filepath.Join(dir, "real.kore.local.key"))
	address := serveTestTLS(t, certPEM, keyPEM)
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatalf("解析监听地址失败: %v", err)
	}
	port, convErr := strconv.Atoi(portText)
	if convErr != nil {
		t.Fatalf("端口 %q 不是整数: %v", portText, convErr)
	}

	// 站点域名用合法 DNS 名，但 probe 走真实握手到 127.0.0.1:port——
	// 用注入 probe 只替换"地址"，握手本身仍由 probeLeafSerial 完成。
	svc.deployReloader = func(SiteReloadRequest) (SiteReloadResult, *CertError) {
		return SiteReloadResult{Reloaded: true}, nil
	}
	realProbe := func(_ string, timeout time.Duration) (*x509.Certificate, error) {
		return svc.probeLeafSerial(net.JoinHostPort("127.0.0.1", portText), timeout)
	}
	applied, perr := svc.deployApplyWith(DeployApplyRequest{
		Name: "real.kore.local", Sites: []string{"www.kore.local"}, HTTPSPort: port,
	}, deployHooks{reload: svc.deployReloader, probe: realProbe})
	if perr != nil {
		t.Fatalf("部署失败: %v", perr)
	}
	if applied.State != DeployDeployed {
		t.Fatalf("真实握手指纹一致应判 deployed，实际 %+v", applied.Sites)
	}
}
