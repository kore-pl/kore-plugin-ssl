package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// 部署编排执行体（0.9.0）：把"证书已落盘"推进到"站点真的在用新证书"。
//
// 三段固定顺序，任一段失败即 deploy_failed，且**不允许**在未回读的情况下报成功：
//
//	① 展开目标站点：显式 sites > 站点归属登记（bindings.json）
//	② 逐站点下发：驱动可用（plugin-channel）时执行 site.bindSSL + nginx-reload；
//	   驱动不可用（生产默认，admin-session）时只产出受控通道载荷
//	③ 逐站点回读：TLS 握手取叶子证书，serial + SHA-256 指纹与盘上叶子比对
//
// 幂等与可重入：
//   - 已 deployed 且盘上指纹未变 → 直接返回 deployed，不重复下发（attempts 归零）；
//   - 盘上指纹变了（又续了一次）→ 视为新目标，状态回落 issued 后重试；
//   - deploy_failed 且未过退避窗口 → 不发送，如实返回 next_retry_at（force=true 可强制）。

// SiteDeployer 是部署编排依赖的可注入面：站点展开、通道驱动、时钟。
// 生产用 NewService 的默认值；测试直接替换，不需要真实 nginx。
type deployHooks struct {
	// reload 是站点受控通道驱动；nil 表示本进程无权执行（生产默认）。
	reload SiteReloaderFunc
	// probe 是 TLS 回读；nil 用真实握手。测试可替换成假服务端。
	probe func(address string, timeout time.Duration) (*x509.Certificate, error)
}

// resolveDeploySites 展开部署目标：显式清单优先，否则取归属登记里该证书的站点。
//
// 归属登记是"证书 → 站点"的唯一账本（binding.go）：一张证书只能属于一个站点，
// 所以正常情况最多返回一条；显式 sites 允许运维在登记缺失时手工指定。
func (s *Service) resolveDeploySites(cert string, explicit []string) ([]string, *CertError) {
	seen := make(map[string]struct{}, len(explicit))
	out := make([]string, 0, len(explicit))
	appendSite := func(raw string) *CertError {
		site := strings.TrimSpace(raw)
		if site == "" {
			return invalidParam("站点域名不能为空")
		}
		if perr := validateDomain(site); perr != nil {
			return perr
		}
		if _, dup := seen[site]; dup {
			return nil
		}
		seen[site] = struct{}{}
		out = append(out, site)
		return nil
	}
	for _, site := range explicit {
		if perr := appendSite(site); perr != nil {
			return nil, perr
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	file, err := s.store.loadBindings()
	if err != nil {
		return nil, internalErr("读取站点归属登记失败: " + err.Error())
	}
	for _, rec := range file.Bindings {
		if rec.Cert != cert && rec.Site != cert {
			continue
		}
		if perr := appendSite(rec.Site); perr != nil {
			return nil, perr
		}
	}
	return out, nil
}

// probeLeafSerial 用真实 TLS 握手取对端叶子证书；与 ssl.verify 同一口径
// （InsecureSkipVerify：自签/过期也要能取元数据再如实呈现）。
func (s *Service) probeLeafSerial(address string, timeout time.Duration) (*x509.Certificate, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		},
	}
	conn, err := dialer.Dial("tcp", address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, verifyError("连接未升级为 TLS")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errNoPeerCert
	}
	return state.PeerCertificates[0], nil
}

// deployTarget 描述一次部署要做的全部事实（盘上叶子 + 目标站点 + 端口）。
type deployTarget struct {
	cert      string
	certPath  string
	keyPath   string
	leaf      *x509.Certificate
	sites     []string
	httpsPort int
}

// prepareDeployTarget 校验入参并读出盘上叶子证书（部署的期望值来源）。
func (s *Service) prepareDeployTarget(name string, sites []string, httpsPort int) (*deployTarget, *CertError) {
	cert := strings.TrimSpace(name)
	if cert == "" {
		return nil, invalidParam("缺少必填字段 name（证书主域名）")
	}
	if perr := validateDomain(cert); perr != nil {
		return nil, perr
	}
	port, perr := normalizeProbePort(httpsPort, defaultHTTPSPort, "https_port")
	if perr != nil {
		return nil, perr
	}
	now := nowOr(s.now)
	path, info, err := s.store.findCert(cert, now)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newCertHintError(codeNotFound,
				"证书目录中未找到 domain "+cert+" 的证书",
				"先用 ssl.acme.builtin.issue / ssl.selfsign / ssl.import 产出证书，再部署到站点")
		}
		return nil, internalErr("定位证书失败: " + err.Error())
	}
	if info.Error != "" {
		return nil, invalidParam("证书 " + info.File + " 无法解析: " + info.Error)
	}
	leaf, err := readLeafCertificate(path)
	if err != nil {
		return nil, internalErr("读取证书叶子失败: " + err.Error())
	}
	resolved, perr := s.resolveDeploySites(cert, sites)
	if perr != nil {
		return nil, perr
	}
	base := trimCertSuffix(filepathBase(path))
	return &deployTarget{
		cert:      cert,
		certPath:  s.store.certAbsPath(filepathBase(path)),
		keyPath:   s.store.certAbsPath(base + keySuffix),
		leaf:      leaf,
		sites:     resolved,
		httpsPort: port,
	}, nil
}

// buildSteps 产出站点受控通道载荷：对齐 vhost（幂等）+ 真 reload（必须的一步）。
//
// 为什么两步都要：
//   - site.bindSSL 在 vhost 字节未变时短路（reload_skipped=true），所以它**不能**
//     单独承担"让新证书生效"；
//   - nginx-reload 是唯一能让 nginx 重新加载证书文件的动作，但它需要 vhost 已经
//     指向本证书路径，因此先对齐再 reload。
func buildSteps(site, certPath, keyPath string, tlsPort int) []DeployStep {
	return []DeployStep{
		{
			Kind:   siteBindStepKind,
			Plugin: sitePluginID,
			Method: siteBindSSLMethod,
			Params: SiteActionParams{
				Domain: site, CertPath: certPath, KeyPath: keyPath,
				ForceHTTPS: boolPtr(true), TLSPort: intPtr(tlsPort),
			},
			Reason: "对齐站点证书路径（幂等）：vhost 已指向同一路径时 site 会短路，不会产生无意义写入",
		},
		{
			Kind:     siteReloadStepKind,
			Plugin:   sitePluginID,
			ActionID: siteReloadActionID,
			Reason:   "让 nginx 重新加载证书文件：续期只覆盖文件，不 reload 就还在用旧证书（假成功根因）",
		},
	}
}

// intPtr 返回整型指针（部署载荷的可选字段）。
func intPtr(v int) *int { return &v }

// filepathBase 是 filepath.Base 的薄封装，避免业务文件到处 import path/filepath。
func filepathBase(path string) string {
	if index := strings.LastIndexAny(path, `/\`); index >= 0 {
		return path[index+1:]
	}
	return path
}

// readLeafCertificate 读取证书文件里的叶子证书（首块 CERTIFICATE）。
func readLeafCertificate(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	bundle, err := parseCertPEM(raw)
	if err != nil {
		return nil, err
	}
	return bundle.leaf, nil
}

// judgeSite 对单个站点做回读裁决：只有握手成功且 serial + 指纹都与盘上一致才算 deployed。
func (s *Service) judgeSite(hooks deployHooks, status *DeploySiteStatus) {
	status.CheckedAt = nowOr(s.now).UTC().Format(time.RFC3339)
	if status.CertPath == "" {
		status.State = DeployIssued
		status.Reason = "未找到可部署的证书路径"
		status.NextStep = "先用 ssl.bind.set 登记证书→站点归属，或显式给 sites 参数"
		return
	}
	address := net.JoinHostPort(status.Site, fmt.Sprintf("%d", status.HTTPSPort))
	probe := hooks.probe
	if probe == nil {
		probe = s.probeLeafSerial
	}
	leaf, err := probe(address, deployProbeTimeout)
	if err != nil {
		status.Reachable = false
		status.Matched = false
		status.State = DeployFailed
		status.Reason = truncateReason(fmt.Sprintf("TLS 握手失败（%s）: %v", address, err))
		status.NextStep = "确认站点已监听 " + fmt.Sprintf("%d", status.HTTPSPort) +
			" 端口且在运行；自定义 TLS 端口用 https_port 显式指定"
		return
	}
	status.Reachable = true
	status.ObservedSerial = leaf.SerialNumber.Text(16)
	status.ObservedFingerprintSHA256 = fingerprint(leaf)
	status.Matched = status.ObservedFingerprintSHA256 == status.FingerprintSHA256
	if status.Matched {
		status.State = DeployDeployed
		status.Reason = ""
		status.NextStep = ""
		return
	}
	status.State = DeployFailed
	status.Reason = truncateReason(fmt.Sprintf(
		"握手取到的证书仍是旧证书：盘上指纹 %s，站点返回 %s",
		shortFingerprint(status.FingerprintSHA256), shortFingerprint(status.ObservedFingerprintSHA256)))
	status.NextStep = "执行步骤里的 nginx-reload（或点『部署到站点』）；仍不生效时检查站点配置的证书指令是否指向 " +
		status.CertPath
}

// shortFingerprint 截短指纹便于人读（完整值仍在结构化字段里）。
func shortFingerprint(fp string) string {
	if len(fp) <= 16 {
		return fp
	}
	return fp[:16] + "…"
}

// DeployApply 执行续期后部署编排：展开站点 → 下发（能力允许时）→ 回读裁决 → 落账本。
func (s *Service) DeployApply(req DeployApplyRequest) (*DeployApplyResult, *CertError) {
	return s.deployApplyWith(req, deployHooks{reload: s.deployReloader})
}

// deployApplyWith 是带注入面的实现（测试替换 reload / probe）。
func (s *Service) deployApplyWith(req DeployApplyRequest, hooks deployHooks) (*DeployApplyResult, *CertError) {
	if perr := faultError(s.fault); perr != nil {
		return nil, perr
	}
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	target, perr := s.prepareDeployTarget(req.Name, req.Sites, req.HTTPSPort)
	if perr != nil {
		return nil, perr
	}
	now := nowOr(s.now)
	state, err := s.store.loadDeployState()
	if err != nil {
		return nil, internalErr("读取部署账本失败: " + err.Error())
	}
	record, index := findDeployRecord(state.Records, target.cert)
	result := &DeployApplyResult{
		Cert:   target.cert,
		Driver: deployDriverAdmin,
		Sites:  []DeploySiteStatus{},
		Steps:  []DeployStep{},
	}
	if hooks.reload != nil {
		result.Driver = deployDriverPlugin
	}
	diskFingerprint := fingerprint(target.leaf)
	// 幂等短路：已 deployed 且盘上指纹未变，说明没有新证书要铺，不重复下发。
	if record.State == DeployDeployed && recordFingerprint(record) == diskFingerprint && len(record.Sites) > 0 {
		result.State = DeployDeployed
		result.Sites = record.Sites
		result.Record = record
		result.Retry = retryStatusOf(record)
		result.SiteCount = len(record.Sites)
		result.Deployed = len(record.Sites)
		result.Hint = "站点已在用盘上这张证书（指纹与上次部署一致），本次不做变更"
		return result, nil
	}
	// 退避窗口：未到点且未强制 → 不下发，如实回报下次重试时间。
	if !req.Force && record.State == DeployFailed && record.Attempts > 0 && record.NextRetryAt != "" {
		if next, parseErr := time.Parse(time.RFC3339, record.NextRetryAt); parseErr == nil && now.Before(next) {
			result.State = DeployFailed
			result.Sites = record.Sites
			result.Record = record
			result.Retry = retryStatusOf(record)
			result.SiteCount = len(record.Sites)
			result.Failed = len(record.Sites)
			result.Hint = fmt.Sprintf("部署仍在退避窗口内：已试 %d/%d 次，下次重试 %s；要立刻重试传 force=true",
				record.Attempts, deployMaxAttempts, record.NextRetryAt)
			return result, nil
		}
	}
	if len(target.sites) == 0 {
		// 没有绑定站点：这不是失败（证书还没部署目标），但必须明确说"还没生效"。
		record = DeployRecord{
			Cert: target.cert, State: DeployIssued, Attempts: 0, MaxAttempts: deployMaxAttempts,
			Sites: []DeploySiteStatus{}, UpdatedAt: now.UTC().Format(time.RFC3339),
		}
		upsertDeployRecord(&state, index, record)
		if err := s.store.saveDeployState(state); err != nil {
			return nil, internalErr("写入部署账本失败: " + err.Error())
		}
		result.State = DeployIssued
		result.Record = record
		result.Retry = retryStatusOf(record)
		result.Hint = "没有绑定站点：先用 ssl.bind.set 登记证书→站点归属，再用 ssl.deploy.apply（或用 sites 显式指定）"
		return result, nil
	}
	// 逐站点下发 + 回读。
	statuses := make([]DeploySiteStatus, 0, len(target.sites))
	steps := make([]DeployStep, 0, len(target.sites)*2)
	anyFailed := false
	anyUnconfirmed := false
	for _, site := range target.sites {
		status := DeploySiteStatus{
			Site: site, HTTPSPort: target.httpsPort,
			CertPath: target.certPath, KeyPath: target.keyPath,
			Serial: target.leaf.SerialNumber.Text(16), FingerprintSHA256: diskFingerprint,
		}
		if hooks.reload != nil {
			outcome, reloadErr := hooks.reload(SiteReloadRequest{
				Site: site, CertPath: target.certPath, KeyPath: target.keyPath, TLSPort: target.httpsPort,
			})
			status.Reloaded = outcome.Reloaded
			if reloadErr != nil {
				status.Reason = truncateReason("站点受控通道 reload 失败: " + reloadErr.Message)
				status.NextStep = reloadErr.Hint
				if status.NextStep == "" {
					status.NextStep = "检查 site 插件是否启用、kored 是否以 root 运行（root-action 通道需要 root）"
				}
			}
		} else {
			steps = append(steps, buildSteps(site, target.certPath, target.keyPath, target.httpsPort)...)
		}
		s.judgeSite(hooks, &status)
		if status.State != DeployDeployed {
			anyFailed = true
			if !status.Reloaded {
				anyUnconfirmed = true
			}
		}
		statuses = append(statuses, status)
	}
	result.Sites = statuses
	result.Steps = steps
	result.SiteCount = len(statuses)
	for _, status := range statuses {
		if status.State == DeployDeployed {
			result.Deployed++
		} else {
			result.Failed++
		}
	}
	record = settleDeployRecord(record, target.cert, statuses, now, anyFailed)
	if !anyFailed {
		record.State = DeployDeployed
		record.Attempts = 0
		record.NextRetryAt = ""
		record.LastError = ""
		record.AlertRaised = false
		record.AlertReason = ""
		record.LastDeployedAt = now.UTC().Format(time.RFC3339)
		result.State = DeployDeployed
	} else {
		record.State = DeployFailed
		record.Attempts++
		if record.Attempts >= deployMaxAttempts {
			record.NextRetryAt = ""
			record.AlertRaised = true
			record.AlertReason = deployAlertReason(target.cert, record.Attempts, record.LastError)
		} else {
			record.NextRetryAt = now.Add(deployBackoff(record.Attempts)).UTC().Format(time.RFC3339)
		}
		result.State = DeployFailed
	}
	upsertDeployRecord(&state, index, record)
	if err := s.store.saveDeployState(state); err != nil {
		return nil, internalErr("写入部署账本失败: " + err.Error())
	}
	result.Record = record
	result.Retry = retryStatusOf(record)
	result.Hint = deployHint(result, anyUnconfirmed, target)
	s.appendDeployAudit(record, result)
	return result, nil
}

// recordFingerprint 取账本里第一条站点的盘上指纹（幂等判定的比较基准）。
func recordFingerprint(record DeployRecord) string {
	if len(record.Sites) == 0 {
		return ""
	}
	return record.Sites[0].FingerprintSHA256
}

// settleDeployRecord 用本次逐站点结果刷新账本条目（保留历史成功时间与告警状态）。
func settleDeployRecord(record DeployRecord, cert string, statuses []DeploySiteStatus, now time.Time, failed bool) DeployRecord {
	if record.Cert == "" {
		record.Cert = cert
	}
	record.MaxAttempts = deployMaxAttempts
	record.Sites = statuses
	record.LastAttemptAt = now.UTC().Format(time.RFC3339)
	record.UpdatedAt = record.LastAttemptAt
	if failed {
		for _, status := range statuses {
			if status.State != DeployDeployed && status.Reason != "" {
				record.LastError = status.Reason
				break
			}
		}
		if record.LastError == "" {
			record.LastError = "部署未确认生效：站点未报告 reload 完成"
		}
	}
	return record
}

// upsertDeployRecord 写入或替换账本条目（index<0 表示新增），并保持顺序稳定。
func upsertDeployRecord(state *DeployStateFile, index int, record DeployRecord) {
	if index >= 0 && index < len(state.Records) {
		state.Records[index] = record
	} else {
		state.Records = append(state.Records, record)
	}
	sortDeployRecords(state.Records)
}

// deployAlertReason 生成超限告警正文：带上"下一步"，不只报错。
func deployAlertReason(cert string, attempts int, lastError string) string {
	return truncateReason(fmt.Sprintf(
		"证书 %s 部署到站点连续失败 %d 次，已停止自动重试：%s；处置：确认站点已监听 HTTPS 且 vhost 指向正确证书路径后，点击『立即重试』",
		cert, attempts, lastError))
}

// deployHint 生成给人看的结论 + 下一步（避免"成功"字样掩盖未生效）。
func deployHint(result *DeployApplyResult, unconfirmed bool, target *deployTarget) string {
	if result.State == DeployDeployed {
		return fmt.Sprintf("%d 个站点已确认在用盘上这张证书（TLS 握手指纹一致）", result.Deployed)
	}
	parts := []string{fmt.Sprintf("%d/%d 个站点未确认生效", result.Failed, result.SiteCount)}
	if unconfirmed {
		parts = append(parts, "本次未执行 reload：按 steps 经 site 受控通道执行 nginx-reload 后重新 ssl.deploy.apply 回读")
	}
	if result.Record.Attempts > 0 && result.Record.NextRetryAt != "" {
		parts = append(parts, fmt.Sprintf("已试 %d/%d 次，下次自动重试 %s",
			result.Record.Attempts, deployMaxAttempts, result.Record.NextRetryAt))
	}
	if result.Record.AlertRaised {
		parts = append(parts, "已超过重试上限并产生告警，需人工处置后点『立即重试』")
	}
	_ = target
	return strings.Join(parts, "；")
}

// deployAuditEntry 是部署审计记录（续期与部署两步都落审计，便于对账）。
type deployAuditEntry struct {
	At        string `json:"at"`
	Action    string `json:"action"`
	Domain    string `json:"domain"`
	Result    string `json:"result"`
	State     string `json:"state"`
	Driver    string `json:"driver,omitempty"`
	Sites     int    `json:"sites"`
	Deployed  int    `json:"deployed"`
	Failed    int    `json:"failed"`
	Attempts  int    `json:"attempts,omitempty"`
	Reason    string `json:"reason,omitempty"`
	NextRetry string `json:"next_retry_at,omitempty"`
}

// appendDeployAudit 追加一条部署审计（复用 ACME 审计文件，action=deploy 与 renew 可对账）。
func (s *Service) appendDeployAudit(record DeployRecord, result *DeployApplyResult) {
	entry := acmeAuditEntry{
		Action: "deploy",
		Domain: record.Cert,
		Result: "ok",
	}
	if result.State != DeployDeployed {
		entry.Result = "failed"
	}
	reason := record.LastError
	if entry.Result == "ok" {
		reason = fmt.Sprintf("%d 个站点确认生效", result.Deployed)
	}
	entry.Reason = truncateReason(reason)
	s.appendACMEAudit(entry)
}

// DeployStatus 返回部署账本视图（只读：不探测、不下发）。
func (s *Service) DeployStatus() (*DeployStatusResult, *CertError) {
	if perr := faultError(s.fault); perr != nil {
		return nil, perr
	}
	state, err := s.store.loadDeployState()
	if err != nil {
		return nil, internalErr("读取部署账本失败: " + err.Error())
	}
	out := &DeployStatusResult{
		Records: state.Records, Count: len(state.Records),
		Retry:   RetryStatus{MaxAttempts: deployMaxAttempts},
		Storage: s.storageInfo(),
		RecommendedTask: DeployRetryTask{
			Name:     deployRetryTaskName,
			Plugin:   RenewTaskPlugin,
			Method:   "ssl.deploy.retry",
			Params:   DeployRetryParams{},
			Schedule: deployRetrySchedule,
		},
	}
	earliest := ""
	for _, rec := range state.Records {
		switch rec.State {
		case DeployDeployed:
			out.Deployed++
		case DeployFailed:
			out.Failed++
		default:
			out.Issued++
		}
		if rec.State == DeployFailed && rec.NextRetryAt != "" {
			if earliest == "" || rec.NextRetryAt < earliest {
				earliest = rec.NextRetryAt
				out.Retry.LastError = rec.LastError
			}
		}
		if rec.AlertRaised {
			out.Retry.Exhausted = true
			if out.Retry.Alert == "" {
				out.Retry.Alert = rec.AlertReason
			}
		}
	}
	out.Retry.NextRetryAt = earliest
	switch {
	case out.Count == 0:
		out.Hint = "还没有部署记录：证书续期后调 ssl.deploy.apply，或先登记证书→站点归属（ssl.bind.set）"
	case out.Failed > 0 && out.Retry.Exhausted:
		out.Hint = "有证书部署已超重试上限：按 last_error 处置后点『立即重试』（force=true）"
	case out.Failed > 0:
		out.Hint = "有站点未生效：执行 steps 里的 nginx-reload 后重新 apply；下次自动重试时间见 retry.next_retry_at"
	case out.Issued > 0:
		out.Hint = "有证书已签发但还没部署到站点：调 ssl.deploy.apply 让站点加载新证书"
	default:
		out.Hint = "全部证书已确认在站点生效（TLS 握手指纹与盘上一致）"
	}
	return out, nil
}

// deployRetryTaskName / deployRetrySchedule 是"小时级重试"的推荐任务口径。
//
// 为什么不再等次日 24h：ACME 续期任务每天 03:00 一次，失败后要等下一个 24h；
// 部署失败多半是瞬时（nginx 未 reload、端口刚起），15 分钟一轮能在证书过期前
// 拿到多次重试机会，且与 scheduler 的 interval 型任务兼容（>=30s）。
const (
	deployRetryTaskName = "ssl-deploy-retry"
	deployRetrySchedule = "*/15 * * * *"
)

// DeployRetry 处理所有到点的 deploy_failed 条目（或指定一张），按退避窗口决定是否真发。
func (s *Service) DeployRetry(req DeployRetryRequest) (*DeployRetryResult, *CertError) {
	return s.deployRetryWith(req, deployHooks{reload: s.deployReloader})
}

// deployRetryWith 是带注入面的重试实现。
func (s *Service) deployRetryWith(req DeployRetryRequest, hooks deployHooks) (*DeployRetryResult, *CertError) {
	if perr := faultError(s.fault); perr != nil {
		return nil, perr
	}
	now := nowOr(s.now)
	state, err := s.store.loadDeployState()
	if err != nil {
		return nil, internalErr("读取部署账本失败: " + err.Error())
	}
	out := &DeployRetryResult{
		Entries:   []DeployRetryEntry{},
		NextRunAt: nextDailyRun(now, acmeAutoTaskHour).UTC().Format(time.RFC3339),
	}
	name := strings.TrimSpace(req.Name)
	if name != "" {
		if perr := validateDomain(name); perr != nil {
			return nil, perr
		}
	}
	for _, rec := range state.Records {
		if name != "" && rec.Cert != name {
			continue
		}
		if rec.State != DeployFailed {
			continue
		}
		out.Checked++
		// 未到退避窗口且未强制：跳过（这是"按策略重试"，不是"永远不重试"）。
		if !req.Force && rec.NextRetryAt != "" {
			if next, parseErr := time.Parse(time.RFC3339, rec.NextRetryAt); parseErr == nil && now.Before(next) {
				out.Skipped++
				out.Entries = append(out.Entries, DeployRetryEntry{
					Cert: rec.Cert, Action: "skipped", State: rec.State,
					Reason: "未到重试时间（" + rec.NextRetryAt + "）",
				})
				continue
			}
		}
		// 已超上限：不再自动重试，保留告警让用户处置。
		if rec.AlertRaised {
			out.Skipped++
			out.Entries = append(out.Entries, DeployRetryEntry{
				Cert: rec.Cert, Action: "skipped", State: rec.State,
				Reason: "已超过重试上限（" + fmt.Sprintf("%d", rec.Attempts) + "/" +
					fmt.Sprintf("%d", deployMaxAttempts) + "），需人工处置后 force 重试",
			})
			continue
		}
		out.Attempted++
		applied, perr := s.deployApplyWith(DeployApplyRequest{
			Name: rec.Cert, HTTPSPort: req.HTTPSPort, Force: true,
		}, hooks)
		entry := DeployRetryEntry{Cert: rec.Cert, Action: "retried", State: DeployFailed}
		if perr != nil {
			entry.Reason = perr.Message
		} else {
			entry.State = applied.State
			if applied.State == DeployDeployed {
				out.Deployed++
			} else {
				out.Failed++
				entry.Reason = applied.Record.LastError
			}
		}
		out.Entries = append(out.Entries, entry)
	}
	out.Hint = fmt.Sprintf("检查 %d 张失败证书：重试 %d、成功 %d、仍失败 %d、跳过 %d（跳过的在退避窗口内或已超上限）",
		out.Checked, out.Attempted, out.Deployed, out.Failed, out.Skipped)
	return out, nil
}
