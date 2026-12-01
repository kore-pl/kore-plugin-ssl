package certs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// 续期后部署编排（0.9.0）。
//
// 为什么需要它（shape-audit-2 §5.4 / P0-1）：续期只覆盖证书文件，nginx 仍持有旧
// 证书；`site.bindSSL` 在 vhost 字节未变时短路（`reload_skipped=true`），所以
// "重新绑一次"并不会让新证书生效。用户看到「续期成功」而浏览器还是旧证书——这是
// 假成功，本轮把它改成三态裁决：
//
//	issued        证书已落盘，但部署未完成（无绑定站点 / 等待受控通道执行 reload）
//	deployed      TLS 握手取到的叶子证书 serial + SHA-256 指纹与盘上叶子一致
//	deploy_failed 尝试过部署但未生效（站点不可达 / 握手仍是旧证书 / 通道不可用）
//
// 边界（G-13 不越界）：
//   - 本仓不写任何 web 服务器配置，也不在插件进程里 exec nginx；
//   - reload 只能经 site 插件的受控通道（`nginx-reload` root_action / `site.bindSSL`
//     的 test→reload 编排）；
//   - 所以本仓产出**可执行的受控通道载荷**（site.bindSSL + site root-action
//     nginx-reload），并在驱动可用时直接执行、执行后一律以真实握手回读裁决，
//     绝不以"已下发"代替"已生效"。
//
// 状态与退避记录落在 <元数据目录>/deploy-state.json（0600）：元数据可迁，证书目录
// 不动。失败不再等次日 24h——按 1h/2h/4h/8h/16h 指数退避，最多 5 次，超限写告警。
const (
	// deployStateFileName 是部署账本文件名。
	deployStateFileName = "deploy-state.json"
	// deployStateSchema 是账本 schema 版本。
	deployStateSchema = 1
	// deployStateFileMode 是账本权限：只含域名/时间/指纹，仍按 0600 收紧。
	deployStateFileMode = 0o600
	// maxDeployRecords 是账本条数上限，避免无界增长。
	maxDeployRecords = 512
	// deployMaxAttempts 是单张证书的部署重试上限（含首次）。
	deployMaxAttempts = 5
	// deployBackoffBase 是首次退避间隔；之后按 2 的幂递增。
	deployBackoffBase = time.Hour
	// deployBackoffCap 是退避上限（24h），避免第 5 次退避到"下周"。
	deployBackoffCap = 24 * time.Hour
	// deployProbeTimeout 是单站点 TLS 回读的预算；站点未监听时必须快速失败。
	deployProbeTimeout = 5 * time.Second
	// deployReasonMaxLen 是失败原因长度上限（审计与账本共用）。
	deployReasonMaxLen = 400
)

// 部署三态：唯一裁决口径。除这三个值外的字符串一律不被承认。
const (
	// DeployIssued 表示证书已签发/续期落盘，部署尚未完成。
	DeployIssued = "issued"
	// DeployDeployed 表示回读证明站点已在用盘上这张证书。
	DeployDeployed = "deployed"
	// DeployFailed 表示部署已尝试但未生效。
	DeployFailed = "deploy_failed"
)

// site 插件受控通道的固定标识（本仓只生成载荷，不直连、不写配置）。
const (
	// siteReloadActionID 是 site 声明的 nginx reload root 动作 id。
	siteReloadActionID = "nginx-reload"
	// siteReloadMethodKind / siteBindMethodKind 是载荷步骤的类型标签。
	siteBindStepKind   = "site_bind_ssl"
	siteReloadStepKind = "site_root_action"
	// deployDriverAdmin 表示本仓进程无权执行 reload，由管理会话经受控通道执行。
	deployDriverAdmin = "admin-session"
	// deployDriverPlugin 表示注入了站点通道驱动（测试 / 内核装配后可用）。
	deployDriverPlugin = "plugin-channel"
)

// DeploySiteStatus 是单个站点的部署判定（显式字段，不使用 map/any）。
type DeploySiteStatus struct {
	Site string `json:"site"`
	// State 是本站点独立的三态裁决，便于"部分站点成功"时逐条呈现。
	State string `json:"state"`
	// HTTPSPort 是回读用的 TLS 端口（默认 443；自定义端口站点需显式给）。
	HTTPSPort int `json:"https_port"`
	// CertPath / KeyPath 是本次部署应生效的落盘路径。
	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
	// Serial / FingerprintSHA256 是**盘上**叶子证书的标识（期望值）。
	Serial            string `json:"serial,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	// ObservedSerial / ObservedFingerprint 是握手取到的实际标识（观测值）。
	ObservedSerial            string `json:"observed_serial,omitempty"`
	ObservedFingerprintSHA256 string `json:"observed_fingerprint,omitempty"`
	// Reachable 表示完成了 TLS 握手；Matched 表示与盘上证书一致。
	Reachable bool `json:"reachable"`
	Matched   bool `json:"matched"`
	// Reloaded 表示本次真的触发了站点 reload（false 且 Matched=false 时要看原因）。
	Reloaded bool `json:"reloaded"`
	// Reason 是失败原因（人话），NextStep 是下一步动作。
	Reason   string `json:"reason,omitempty"`
	NextStep string `json:"next_step,omitempty"`
	// CheckedAt 是本次回读时间（RFC3339）。
	CheckedAt string `json:"checked_at"`
}

// DeployStep 是一条受控通道载荷：前端 / 管理会话可原样执行。
type DeployStep struct {
	// Kind 是步骤类型：site_bind_ssl（幂等对齐 vhost）或 site_root_action（真 reload）。
	Kind string `json:"kind"`
	// Plugin 恒为 site（唯一有权写站点配置并 reload 的一方）。
	Plugin string `json:"plugin"`
	// Method 是 invoke 方法名（kind=site_bind_ssl 时有效）。
	Method string `json:"method,omitempty"`
	// Params 是 site.bindSSL 的入参（显式结构，不用 any）。
	Params SiteActionParams `json:"params,omitempty"`
	// ActionID 是 site 的 root 动作 id（kind=site_root_action 时有效）。
	ActionID string `json:"action_id,omitempty"`
	// Reason 说明为什么要执行这一步。
	Reason string `json:"reason"`
}

// DeployRecord 是单张证书的部署账本条目。
type DeployRecord struct {
	Cert string `json:"cert"`
	// State 是整张证书的三态裁决（任一站点失败即 deploy_failed）。
	State string `json:"state"`
	// Attempts 是已尝试部署次数（成功时归零）。
	Attempts int `json:"attempts"`
	// MaxAttempts 是重试上限（便于前端直接展示 N/M）。
	MaxAttempts int `json:"max_attempts"`
	// NextRetryAt 是下次可重试时间（空表示无需重试：已成功或已超限）。
	NextRetryAt string `json:"next_retry_at,omitempty"`
	// LastAttemptAt / LastDeployedAt 是最近一次尝试与最近一次成功时间。
	LastAttemptAt  string `json:"last_attempt_at,omitempty"`
	LastDeployedAt string `json:"last_deployed_at,omitempty"`
	// LastError 是最近一次失败原因（成功时清空）。
	LastError string `json:"last_error,omitempty"`
	// AlertRaised 表示重试超限已产生告警事件；AlertReason 是告警正文。
	AlertRaised bool   `json:"alert_raised"`
	AlertReason string `json:"alert_reason,omitempty"`
	// Sites 是逐站点判定（部分成功时可定位到具体站点）。
	Sites []DeploySiteStatus `json:"sites"`
	// UpdatedAt 是账本条目最近更新时间。
	UpdatedAt string `json:"updated_at"`
}

// DeployStateFile 是账本落盘形状（显式 schema）。
type DeployStateFile struct {
	Schema  int            `json:"schema"`
	Records []DeployRecord `json:"records"`
}

// RetryStatus 是退避状态：前端直接展示"已试 N/M、下次重试时间、最后错误"。
type RetryStatus struct {
	Attempts    int    `json:"attempts"`
	MaxAttempts int    `json:"max_attempts"`
	NextRetryAt string `json:"next_retry_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	// Exhausted 表示已超上限：不再自动重试，需要人工处置。
	Exhausted bool `json:"exhausted"`
	// BackoffSeconds 是下一次的退避间隔（0 表示不再退避）。
	BackoffSeconds int `json:"backoff_seconds"`
	// Alert 是超限告警（未超限时不出现内容）。
	Alert string `json:"alert,omitempty"`
}

// DeployApplyRequest 是 ssl.deploy.apply 的入参。
type DeployApplyRequest struct {
	// Name 是证书主域名（必填）。
	Name string
	// Sites 为空时按站点归属登记自动展开（推荐的默认用法）。
	Sites []string
	// HTTPSPort 是回读端口（默认 443；自定义 TLS 端口站点必须显式给）。
	HTTPSPort int
	// Force 为 true 时忽略退避窗口立即重试（人工点"立即重试"）。
	Force bool
}

// DeployApplyResult 是 ssl.deploy.apply 的结果。
type DeployApplyResult struct {
	Cert string `json:"cert"`
	// State 是三态裁决：调用方据此判断"续期是否真的生效"。
	State string `json:"state"`
	// Driver 说明本次由谁执行 reload：plugin-channel（已执行）或 admin-session（待执行）。
	Driver string `json:"driver"`
	// Sites 是逐站点判定。
	Sites []DeploySiteStatus `json:"sites"`
	// Steps 是待执行的受控通道载荷（driver=admin-session 时非空）。
	Steps []DeployStep `json:"steps"`
	// Retry 是退避状态（成功时 attempts=0 且无 next_retry_at）。
	Retry RetryStatus `json:"retry"`
	// SiteCount / Deployed / Failed 是聚合计数。
	SiteCount int `json:"site_count"`
	Deployed  int `json:"deployed"`
	Failed    int `json:"failed"`
	// Record 是落盘后的账本条目（回读即可核对，不必猜）。
	Record DeployRecord `json:"record"`
	// Hint 是给人看的结论 + 下一步。
	Hint string `json:"hint"`
}

// DeployStatusResult 是 ssl.deploy.status 的结果。
type DeployStatusResult struct {
	Records []DeployRecord `json:"records"`
	Count   int            `json:"count"`
	// Issued / Deployed / Failed 是三态分布，前端顶部直接展示。
	Issued   int `json:"issued"`
	Deployed int `json:"deployed"`
	Failed   int `json:"failed"`
	// Retry 是聚合退避状态（有待重试时给出最早时间）。
	Retry RetryStatus `json:"retry"`
	// RecommendedTask 是"用小时级重试替代等次日 24h"的推荐内核任务。
	RecommendedTask DeployRetryTask `json:"recommended_task"`
	Storage         StorageInfo     `json:"storage"`
	Hint            string          `json:"hint"`
}

// DeployRetryTask 是推荐的内核调度任务描述（插件无权创建，如实返回）。
type DeployRetryTask struct {
	Name     string            `json:"name"`
	Plugin   string            `json:"plugin"`
	Method   string            `json:"method"`
	Params   DeployRetryParams `json:"params"`
	Schedule string            `json:"schedule"`
}

// DeployRetryParams 是重试任务的参数（无筛选即处理全部到点的证书）。
type DeployRetryParams struct {
	HTTPSPort int `json:"https_port,omitempty"`
}

// DeployRetryRequest 是 ssl.deploy.retry 的入参。
type DeployRetryRequest struct {
	// Name 为空时处理全部到点的 deploy_failed 条目。
	Name string
	// HTTPSPort 是回读端口（默认 443）。
	HTTPSPort int
	// Force 为 true 时忽略退避窗口（人工"立即重试"）。
	Force bool
}

// DeployRetryEntry 是单张证书的重试结果。
type DeployRetryEntry struct {
	Cert   string `json:"cert"`
	Action string `json:"action"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// DeployRetryResult 是 ssl.deploy.retry 的结果。
type DeployRetryResult struct {
	Checked   int                `json:"checked"`
	Attempted int                `json:"attempted"`
	Deployed  int                `json:"deployed"`
	Failed    int                `json:"failed"`
	Skipped   int                `json:"skipped"`
	Entries   []DeployRetryEntry `json:"entries"`
	NextRunAt string             `json:"next_run_at"`
	Hint      string             `json:"hint"`
}

// SiteReloadRequest 是一次"经 site 受控通道 reload"的请求（驱动接口的入参）。
type SiteReloadRequest struct {
	Site     string
	CertPath string
	KeyPath  string
	TLSPort  int
}

// SiteReloadResult 是驱动的执行结果：只有 Reloaded=true 才代表站点真的重载了。
type SiteReloadResult struct {
	Plugin       string `json:"plugin"`
	BindMethod   string `json:"bind_method"`
	ReloadAction string `json:"reload_action"`
	Reloaded     bool   `json:"reloaded"`
	Detail       string `json:"detail,omitempty"`
}

// SiteReloaderFunc 是站点受控通道驱动。nil 表示本进程无权执行（生产默认）：
// 编排退化为"产出载荷 + 等待管理会话执行 + 回读裁决"，绝不假装已 reload。
type SiteReloaderFunc func(req SiteReloadRequest) (SiteReloadResult, *CertError)

// deployStatePath 返回账本路径（落在元数据目录）。
func (s *certStore) deployStatePath() string {
	return filepath.Join(s.metaDir, deployStateFileName)
}

// loadDeployState 读取账本；文件不存在等价于空账本（首次部署不报错）。
func (s *certStore) loadDeployState() (DeployStateFile, error) {
	file := DeployStateFile{Schema: deployStateSchema, Records: []DeployRecord{}}
	raw, err := os.ReadFile(s.deployStatePath())
	if errors.Is(err, os.ErrNotExist) {
		return file, nil
	}
	if err != nil {
		return DeployStateFile{}, err
	}
	if len(string(raw)) == 0 {
		return file, nil
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return DeployStateFile{}, err
	}
	if file.Records == nil {
		file.Records = []DeployRecord{}
	}
	if file.Schema == 0 {
		file.Schema = deployStateSchema
	}
	return file, nil
}

// saveDeployState 原子写入账本（0600，路径必须在证书目录或元数据目录内）。
func (s *certStore) saveDeployState(file DeployStateFile) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	path := s.deployStatePath()
	if err := s.withinWritable(path); err != nil {
		return err
	}
	file.Schema = deployStateSchema
	if file.Records == nil {
		file.Records = []DeployRecord{}
	}
	if len(file.Records) > maxDeployRecords {
		file.Records = file.Records[len(file.Records)-maxDeployRecords:]
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(raw, '\n'), deployStateFileMode)
}

// findDeployRecord 返回指定证书的账本条目副本与下标（-1 表示不存在）。
func findDeployRecord(records []DeployRecord, cert string) (DeployRecord, int) {
	for index, rec := range records {
		if rec.Cert == cert {
			return rec, index
		}
	}
	return DeployRecord{Cert: cert, MaxAttempts: deployMaxAttempts, Sites: []DeploySiteStatus{}}, -1
}

// sortDeployRecords 让账本顺序稳定（前端列表不会因为写入顺序跳动）。
func sortDeployRecords(records []DeployRecord) {
	sort.Slice(records, func(i, j int) bool { return records[i].Cert < records[j].Cert })
}

// deployBackoff 返回第 attempts 次失败后的退避间隔（1h 起、2 的幂、封顶 24h）。
//
// attempts 从 1 开始（第一次失败给 1h，而不是 0）；>= deployMaxAttempts 时返回 0，
// 表示不再自动重试（转告警 + 人工处置）。
func deployBackoff(attempts int) time.Duration {
	if attempts <= 0 {
		return deployBackoffBase
	}
	if attempts >= deployMaxAttempts {
		return 0
	}
	backoff := deployBackoffBase
	for i := 1; i < attempts; i++ {
		backoff *= 2
		if backoff >= deployBackoffCap {
			return deployBackoffCap
		}
	}
	if backoff > deployBackoffCap {
		backoff = deployBackoffCap
	}
	return backoff
}

// retryStatusOf 把账本条目折算成前端直接可读的退避状态。
func retryStatusOf(rec DeployRecord) RetryStatus {
	status := RetryStatus{
		Attempts:    rec.Attempts,
		MaxAttempts: deployMaxAttempts,
		NextRetryAt: rec.NextRetryAt,
		LastError:   rec.LastError,
	}
	if rec.AlertRaised {
		status.Exhausted = true
		status.Alert = rec.AlertReason
	}
	if rec.State == DeployFailed && rec.NextRetryAt != "" {
		status.BackoffSeconds = int(deployBackoff(rec.Attempts) / time.Second)
	}
	return status
}

// truncateReason 收敛失败原因长度：审计与账本都不接受无界字符串。
func truncateReason(reason string) string {
	if len(reason) <= deployReasonMaxLen {
		return reason
	}
	return reason[:deployReasonMaxLen] + "..."
}
