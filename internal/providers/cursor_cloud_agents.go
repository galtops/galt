package providers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

const (
	defaultCursorCloudBaseURL      = "https://api.cursor.com"
	defaultCursorCloudModel        = "composer-2"
	defaultCursorCloudPollInterval = 1500 * time.Millisecond
	defaultCursorCloudTimeout      = 600 * time.Second
)

// CursorCloudAgentsConfig configures Cursor's official commercial Cloud Agents
// REST API (`https://api.cursor.com/v0/agents`) as a hard-capped TaskDelegator.
type CursorCloudAgentsConfig struct {
	ID                 string
	BYOK               bool
	TOSClass           provenance.TOSClass
	RequireZDR         bool
	Enabled            bool
	BaseURL            string
	APIKey             string
	APIKeyEnv          string
	DefaultModel       string
	Repository         string
	RepositoryRef      string
	MonthlyCapUSD      float64
	InitialSpentUSD    float64
	InputCostPer1MUSD  float64
	OutputCostPer1MUSD float64
	DefaultTimeout     time.Duration
	PollInterval       time.Duration
	Headers            map[string]string
	HTTPClient         *http.Client
	SpendState         SpendStateFunc
	ReserveSpend       SpendReserveFunc
	ReconcileSpend     SpendReconcileFunc
	NowFunc            func() time.Time
}

// CursorCloudAgentsClient implements TaskDelegator and ModelLister over Cursor's
// official commercial REST API (`POST /v0/agents`, `GET /v0/agents/{id}`,
// `GET /v0/agents/{id}/conversation`, `POST /v0/agents/{id}/stop`) with atomic
// SQLite monthly_cap_usd pre-flight reservation and post-run reconciliation.
type CursorCloudAgentsClient struct {
	cfg          CursorCloudAgentsConfig
	baseURL      string
	isLocal      bool
	httpClient   *http.Client
	pollInterval time.Duration

	mu              sync.Mutex
	trackedMonth    string
	baselineDBSpent float64
	sessionDeltaUSD float64
	inFlightByMonth map[string]float64
}

// NewCursorCloudAgentsClient constructs a metered Cursor Cloud Agents client.
func NewCursorCloudAgentsClient(cfg CursorCloudAgentsConfig) (*CursorCloudAgentsClient, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		cfg.ID = "cursor_cloud_api"
	}
	if cfg.TOSClass == "" {
		cfg.TOSClass = provenance.TOSProprietary
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	base = strings.TrimSuffix(base, "/v0")
	base = strings.TrimSuffix(base, "/v1")
	if base == "" {
		base = defaultCursorCloudBaseURL
	}
	if strings.TrimSpace(cfg.DefaultModel) == "" {
		cfg.DefaultModel = defaultCursorCloudModel
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = defaultCursorCloudTimeout
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = defaultCursorCloudPollInterval
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = func() time.Time { return time.Now().UTC() }
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}

	curMonth := cfg.NowFunc().UTC().Format("2006-01")
	return &CursorCloudAgentsClient{
		cfg:             cfg,
		baseURL:         base,
		isLocal:         isLoopbackHTTPURL(base),
		httpClient:      hc,
		pollInterval:    poll,
		trackedMonth:    curMonth,
		baselineDBSpent: math.Max(0, cfg.InitialSpentUSD),
		inFlightByMonth: make(map[string]float64),
	}, nil
}

func (c *CursorCloudAgentsClient) ID() string                    { return c.cfg.ID }
func (c *CursorCloudAgentsClient) Kind() provenance.ProviderKind { return provenance.KindMeteredAPI }
func (c *CursorCloudAgentsClient) TOSClass() provenance.TOSClass { return c.cfg.TOSClass }
func (c *CursorCloudAgentsClient) DefaultModel() string          { return c.cfg.DefaultModel }

type cursorCreateAgentReq struct {
	Prompt struct {
		Text string `json:"text"`
	} `json:"prompt"`
	Model  string             `json:"model,omitempty"`
	Source *cursorAgentSource `json:"source,omitempty"`
}

type cursorAgentSource struct {
	Repository string `json:"repository"`
	Ref        string `json:"ref,omitempty"`
}

type cursorAgentStatusResp struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	State   string `json:"state"`
	Model   string `json:"model"`
	Summary string `json:"summary"`
	Output  string `json:"output"`
	Error   string `json:"error"`
	Usage   struct {
		InputTokens  int      `json:"input_tokens"`
		OutputTokens int      `json:"output_tokens"`
		PromptTokens int      `json:"prompt_tokens"`
		CachedTokens int      `json:"cached_tokens"`
		CostUSD      *float64 `json:"cost_usd"`
		Cost         *float64 `json:"cost"`
	} `json:"usage"`
}

type cursorConversationResp struct {
	ID       string `json:"id"`
	Messages []struct {
		Type string `json:"type"`
		Role string `json:"role"`
		Text string `json:"text"`
	} `json:"messages"`
}

// DelegateTask launches a bounded remote Cursor Cloud Agent (`POST /v0/agents`),
// polls until completion, fetches the final conversation output, stops the
// remote VM automatically on context cancellation, and reconciles SQLite spend.
func (c *CursorCloudAgentsClient) DelegateTask(ctx context.Context, brief TaskBrief) (DelegationResult, error) {
	if strings.TrimSpace(brief.TaskPrompt) == "" {
		return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s): task prompt is required", c.cfg.ID)
	}
	if c.cfg.RequireZDR {
		return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s): %w (remote repository VMs and /v0/agents/{id}/conversation are stateful)", c.cfg.ID, ErrZDRRequiredUnsupported)
	}

	renderedPrompt := RenderTaskBrief(brief)
	inRate, outRate := c.rates()
	worstPromptToks := len(renderedPrompt) + 256
	worstCaseUSD := (float64(worstPromptToks)*inRate + float64(DefaultMeteredMaxOutputTokens)*outRate) / 1_000_000.0
	if worstCaseUSD <= 0 && (inRate > 0 || outRate > 0) {
		worstCaseUSD = 0.000001
	}

	now := c.cfg.NowFunc().UTC()
	reservedMonth := now.Format("2006-01")
	capUSD, preSpent, dbCommitted, uncappedBYOK, err := c.reserveBudget(ctx, now, reservedMonth, worstCaseUSD)
	if err != nil {
		return DelegationResult{}, err
	}

	settled := false
	defer func() {
		if !settled && !uncappedBYOK {
			_ = c.reconcileBudget(context.WithoutCancel(ctx), reservedMonth, worstCaseUSD, 0, dbCommitted)
		}
	}()

	effKey := ResolveBYOKKey(ctx, c.cfg.ID, c.cfg.APIKeyEnv, APIFormatCursorCloudAgents, c.baseURL, c.cfg.APIKey)
	if effKey == "" && (!c.isLocal || c.cfg.BYOK) {
		envHint := strings.TrimSpace(c.cfg.APIKeyEnv)
		if envHint == "" {
			envHint = "CURSOR_API_KEY"
		}
		return DelegationResult{}, fmt.Errorf("%w (%s: set %s in .env or via `galt auth set`)", ErrMeteredAPIKeyMissing, c.cfg.ID, envHint)
	}

	repoURL, repoRef := resolveCursorRepository(c.cfg.Repository, c.cfg.RepositoryRef, brief.WorkDir)
	if repoURL == "" {
		return DelegationResult{}, fmt.Errorf(
			"cursor_cloud_agents (%s): repository URL is required (set repository in providers.yaml or run inside a git clone with origin remote)",
			c.cfg.ID,
		)
	}

	timeout := brief.Timeout
	if timeout <= 0 {
		timeout = c.cfg.DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var createPayload cursorCreateAgentReq
	createPayload.Prompt.Text = renderedPrompt
	createPayload.Model = c.cfg.DefaultModel
	createPayload.Source = &cursorAgentSource{
		Repository: repoURL,
		Ref:        repoRef,
	}
	reqBytes, err := json.Marshal(createPayload)
	if err != nil {
		return DelegationResult{}, err
	}

	start := time.Now()
	createHTTP, err := http.NewRequestWithContext(runCtx, http.MethodPost, c.baseURL+"/v0/agents", bytes.NewReader(reqBytes))
	if err != nil {
		return DelegationResult{}, err
	}
	c.applyHeaders(createHTTP)

	createResp, err := c.httpClient.Do(createHTTP)
	if err != nil {
		return DelegationResult{}, fmt.Errorf("post %s/v0/agents: %w", c.baseURL, err)
	}
	createBody, readErr := io.ReadAll(io.LimitReader(createResp.Body, maxHTTPResponseBytes))
	_ = createResp.Body.Close()
	if readErr != nil {
		return DelegationResult{}, readErr
	}
	if createResp.StatusCode < 200 || createResp.StatusCode >= 300 {
		return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) launch HTTP %d: %s", c.cfg.ID, createResp.StatusCode, trimExcerpt(string(createBody), 400))
	}

	var status cursorAgentStatusResp
	if err := json.Unmarshal(createBody, &status); err != nil {
		return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) decode launch json: %w", c.cfg.ID, err)
	}
	agentID := strings.TrimSpace(status.ID)
	if agentID == "" {
		return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s): POST /v0/agents returned empty agent id", c.cfg.ID)
	}

	// Poll GET /v0/agents/{id} until terminal state.
	for !isCursorAgentTerminalSuccess(status) && !isCursorAgentTerminalFailure(status) {
		timer := time.NewTimer(c.pollInterval)
		select {
		case <-runCtx.Done():
			timer.Stop()
			c.bestEffortStopAgent(ctx, agentID)
			return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) agent %s cancelled: %w", c.cfg.ID, agentID, runCtx.Err())
		case <-timer.C:
		}

		pollReq, pErr := http.NewRequestWithContext(runCtx, http.MethodGet, c.baseURL+"/v0/agents/"+url.PathEscape(agentID), nil)
		if pErr != nil {
			c.bestEffortStopAgent(ctx, agentID)
			return DelegationResult{}, pErr
		}
		c.applyHeaders(pollReq)
		pollResp, pErr := c.httpClient.Do(pollReq)
		if pErr != nil {
			if runCtx.Err() != nil {
				c.bestEffortStopAgent(ctx, agentID)
				return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) agent %s cancelled: %w", c.cfg.ID, agentID, runCtx.Err())
			}
			c.bestEffortStopAgent(ctx, agentID)
			return DelegationResult{}, fmt.Errorf("poll %s/v0/agents/%s: %w", c.baseURL, agentID, pErr)
		}
		pollBody, _ := io.ReadAll(io.LimitReader(pollResp.Body, maxHTTPResponseBytes))
		_ = pollResp.Body.Close()
		if pollResp.StatusCode < 200 || pollResp.StatusCode >= 300 {
			c.bestEffortStopAgent(ctx, agentID)
			return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) poll HTTP %d: %s", c.cfg.ID, pollResp.StatusCode, trimExcerpt(string(pollBody), 400))
		}
		status = cursorAgentStatusResp{}
		if err := json.Unmarshal(pollBody, &status); err != nil {
			c.bestEffortStopAgent(ctx, agentID)
			return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) decode poll json: %w", c.cfg.ID, err)
		}
		if strings.TrimSpace(status.ID) == "" {
			status.ID = agentID
		}
	}

	if isCursorAgentTerminalFailure(status) {
		errMsg := strings.TrimSpace(status.Error)
		if errMsg == "" {
			errMsg = strings.TrimSpace(status.Summary)
		}
		if errMsg == "" {
			errMsg = cursorAgentState(status)
		}
		return DelegationResult{}, fmt.Errorf("cursor_cloud_agents (%s) agent %s failed: %s", c.cfg.ID, agentID, errMsg)
	}

	finalText := strings.TrimSpace(c.fetchConversationAssistantText(runCtx, agentID))
	if finalText == "" {
		finalText = strings.TrimSpace(status.Output)
	}
	if finalText == "" {
		finalText = strings.TrimSpace(status.Summary)
	}
	latencyMS := time.Since(start).Milliseconds()

	inToks := status.Usage.InputTokens
	if inToks == 0 {
		inToks = status.Usage.PromptTokens
	}
	outToks := status.Usage.OutputTokens
	estimated := false
	if inToks == 0 && outToks == 0 {
		inToks = max(1, (len(renderedPrompt)+3)/4)
		outToks = max(1, (len(finalText)+3)/4)
		estimated = true
	}

	var reportedCost float64
	hasReported := false
	if status.Usage.CostUSD != nil && *status.Usage.CostUSD >= 0 && !math.IsNaN(*status.Usage.CostUSD) && !math.IsInf(*status.Usage.CostUSD, 0) {
		reportedCost = *status.Usage.CostUSD
		hasReported = true
	} else if status.Usage.Cost != nil && *status.Usage.Cost >= 0 && !math.IsNaN(*status.Usage.Cost) && !math.IsInf(*status.Usage.Cost, 0) {
		reportedCost = *status.Usage.Cost
		hasReported = true
	}

	turnCost := (float64(inToks)*inRate + float64(outToks)*outRate) / 1_000_000.0
	if hasReported && reportedCost > 0 {
		turnCost = reportedCost
	}
	if turnCost <= 0 {
		turnCost = worstCaseUSD
		estimated = true
	}

	settled = true
	var reconcileErr error
	if !uncappedBYOK {
		reconcileErr = c.reconcileBudget(context.WithoutCancel(ctx), reservedMonth, worstCaseUSD, turnCost, dbCommitted)
	}
	resolvedModel := strings.TrimSpace(status.Model)
	if resolvedModel == "" {
		resolvedModel = c.cfg.DefaultModel
	}
	res := DelegationResult{
		Text:               finalText,
		Model:              resolvedModel,
		DownstreamModel:    resolvedModel,
		OriginClass:        provenance.OriginPaidAPIFirstParty,
		BillingPrivacyTier: provenance.PrivacyStatefulNonZDR,
		ExitCode:           0,
		LatencyMS:          latencyMS,
		Usage: TokenUsage{
			PromptTokens:    inToks,
			OutputTokens:    outToks,
			CachedTokens:    status.Usage.CachedTokens,
			EstCostUSD:      turnCost,
			HasReportedCost: hasReported,
			SpendCommitted:  !uncappedBYOK && dbCommitted && reconcileErr == nil,
			Estimated:       estimated,
		},
	}
	if reconcileErr != nil {
		return res, fmt.Errorf("cursor_cloud_agents (%s) reconcile SQLite spend: %w", c.cfg.ID, reconcileErr)
	}
	if !uncappedBYOK && preSpent+turnCost > capUSD+1e-9 {
		return res, fmt.Errorf("%w: %s post-turn billed spend $%.4f exceeded $%.2f monthly cap", ErrBudgetCapReached, c.cfg.ID, preSpent+turnCost, capUSD)
	}
	return res, nil
}

// ListModels queries GET /v0/models on Cursor's Cloud Agents REST API.
func (c *CursorCloudAgentsClient) ListModels(ctx context.Context) ([]string, error) {
	if !c.cfg.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v0/models", nil)
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get %s/v0/models: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cursor_cloud_agents (%s) models HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(raw), 300))
	}

	var asObj struct {
		Models []any `json:"models"`
		Data   []any `json:"data"`
	}
	var out []string
	seen := make(map[string]struct{})
	addModel := func(v any) {
		switch item := v.(type) {
		case string:
			id := strings.TrimSpace(item)
			if id != "" {
				if _, dup := seen[id]; !dup {
					seen[id] = struct{}{}
					out = append(out, id)
				}
			}
		case map[string]any:
			for _, k := range []string{"id", "name", "model"} {
				if s, ok := item[k].(string); ok && strings.TrimSpace(s) != "" {
					id := strings.TrimSpace(s)
					if _, dup := seen[id]; !dup {
						seen[id] = struct{}{}
						out = append(out, id)
					}
					return
				}
			}
		}
	}
	if json.Unmarshal(raw, &asObj) == nil {
		for _, m := range asObj.Models {
			addModel(m)
		}
		for _, m := range asObj.Data {
			addModel(m)
		}
	}
	return out, nil
}

func (c *CursorCloudAgentsClient) fetchConversationAssistantText(ctx context.Context, agentID string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v0/agents/"+url.PathEscape(agentID)+"/conversation", nil)
	if err != nil {
		return ""
	}
	c.applyHeaders(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
	if err != nil {
		return ""
	}
	var conv cursorConversationResp
	if json.Unmarshal(raw, &conv) != nil {
		return ""
	}
	for i := len(conv.Messages) - 1; i >= 0; i-- {
		m := conv.Messages[i]
		role := strings.ToLower(strings.TrimSpace(m.Role))
		msgType := strings.ToLower(strings.TrimSpace(m.Type))
		if (role == "assistant" || strings.Contains(msgType, "assistant")) && strings.TrimSpace(m.Text) != "" {
			return strings.TrimSpace(m.Text)
		}
	}
	return ""
}

func (c *CursorCloudAgentsClient) bestEffortStopAgent(ctx context.Context, agentID string) {
	if ctx == nil {
		ctx = context.Background()
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(stopCtx, http.MethodPost, c.baseURL+"/v0/agents/"+url.PathEscape(agentID)+"/stop", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		return
	}
	c.applyHeaders(req)
	if resp, doErr := c.httpClient.Do(req); doErr == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

func cursorAgentState(s cursorAgentStatusResp) string {
	st := strings.ToUpper(strings.TrimSpace(s.Status))
	if st == "" {
		st = strings.ToUpper(strings.TrimSpace(s.State))
	}
	return st
}

func isCursorAgentTerminalSuccess(s cursorAgentStatusResp) bool {
	switch cursorAgentState(s) {
	case "IDLE", "FINISHED", "COMPLETED", "SUCCEEDED", "DONE":
		return true
	default:
		return false
	}
}

func isCursorAgentTerminalFailure(s cursorAgentStatusResp) bool {
	switch cursorAgentState(s) {
	case "FAILED", "ERROR", "STOPPED", "CANCELLED", "CANCELED", "EXPIRED":
		return true
	default:
		return false
	}
}

func (c *CursorCloudAgentsClient) rates() (float64, float64) {
	inR := c.cfg.InputCostPer1MUSD
	outR := c.cfg.OutputCostPer1MUSD
	if inR <= 0 {
		inR = DefaultMeteredInputCostPer1MUSD
	}
	if outR <= 0 {
		outR = DefaultMeteredOutputCostPer1MUSD
	}
	return inR, outR
}

func (c *CursorCloudAgentsClient) reserveBudget(
	ctx context.Context,
	now time.Time,
	nowMonth string,
	worstCaseUSD float64,
) (capUSD float64, preSpent float64, dbCommitted bool, uncappedBYOK bool, err error) {
	if c.cfg.BYOK {
		enabled := c.cfg.Enabled
		effectiveCap := c.cfg.MonthlyCapUSD
		if c.cfg.SpendState != nil {
			st, sErr := c.cfg.SpendState(ctx, c.cfg.ID)
			if sErr != nil {
				return 0, 0, false, false, fmt.Errorf("cursor_cloud_agents (%s) read spend state: %w", c.cfg.ID, sErr)
			}
			enabled = st.Enabled
			effectiveCap = st.MonthlyCapUSD
		}
		if !enabled {
			return 0, 0, false, false, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
		}
		if effectiveCap <= 0 {
			return 0, 0, false, true, nil
		}
	}

	if c.cfg.ReserveSpend != nil && c.cfg.ReconcileSpend != nil {
		st, rErr := c.cfg.ReserveSpend(ctx, c.cfg.ID, now, worstCaseUSD)
		if rErr != nil {
			if errors.Is(rErr, store.ErrProviderDisabledInStore) {
				return 0, 0, false, false, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
			}
			if errors.Is(rErr, store.ErrProviderExpiredInStore) {
				return 0, 0, false, false, fmt.Errorf("%w: %v", ErrProviderExpired, rErr)
			}
			if errors.Is(rErr, store.ErrProviderBudgetExceeded) {
				return 0, 0, false, false, fmt.Errorf("%w: %v", ErrBudgetCapReached, rErr)
			}
			return 0, 0, false, false, fmt.Errorf("cursor_cloud_agents (%s) reserve SQLite spend: %w", c.cfg.ID, rErr)
		}
		pre := math.Max(0, st.EffectiveSpentUSD-worstCaseUSD)
		return st.MonthlyCapUSD, pre, true, false, nil
	}

	enabled := c.cfg.Enabled
	capUSD = c.cfg.MonthlyCapUSD
	var liveDBSpent float64
	hasLiveDB := false
	if c.cfg.SpendState != nil {
		st, sErr := c.cfg.SpendState(ctx, c.cfg.ID)
		if sErr != nil {
			return 0, 0, false, false, fmt.Errorf("cursor_cloud_agents (%s) read spend state: %w", c.cfg.ID, sErr)
		}
		enabled = st.Enabled
		capUSD = st.MonthlyCapUSD
		liveDBSpent = math.Max(0, st.EffectiveSpentUSD)
		hasLiveDB = true
	}
	if !enabled {
		return 0, 0, false, false, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if nowMonth != c.trackedMonth {
		c.trackedMonth = nowMonth
		c.baselineDBSpent = 0
		c.sessionDeltaUSD = 0
	}
	settled := c.baselineDBSpent + c.sessionDeltaUSD
	if hasLiveDB && liveDBSpent > settled {
		settled = liveDBSpent
	}
	effective := settled + c.inFlightByMonth[nowMonth]
	if capUSD <= 0 || effective >= capUSD || effective+worstCaseUSD > capUSD {
		return capUSD, effective, false, false, fmt.Errorf(
			"%w: %s projected spend $%.4f exceeds $%.2f monthly cap",
			ErrBudgetCapReached, c.cfg.ID, effective+worstCaseUSD, capUSD,
		)
	}
	c.inFlightByMonth[nowMonth] += worstCaseUSD
	return capUSD, effective, false, false, nil
}

func (c *CursorCloudAgentsClient) reconcileBudget(
	ctx context.Context,
	reservedMonth string,
	worstCaseUSD float64,
	actualUSD float64,
	dbCommitted bool,
) error {
	now := c.cfg.NowFunc().UTC()
	c.mu.Lock()
	curMonth := now.Format("2006-01")
	if rem := c.inFlightByMonth[reservedMonth] - worstCaseUSD; rem > 1e-12 {
		c.inFlightByMonth[reservedMonth] = rem
	} else {
		delete(c.inFlightByMonth, reservedMonth)
	}
	if curMonth != c.trackedMonth {
		c.trackedMonth = curMonth
		c.baselineDBSpent = 0
		c.sessionDeltaUSD = 0
	}
	if actualUSD > 0 {
		c.sessionDeltaUSD += actualUSD
	}
	c.mu.Unlock()

	if dbCommitted && c.cfg.ReconcileSpend != nil {
		return c.cfg.ReconcileSpend(ctx, c.cfg.ID, reservedMonth, now, worstCaseUSD, actualUSD)
	}
	return nil
}

func (c *CursorCloudAgentsClient) applyHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	if key := ResolveBYOKKey(req.Context(), c.cfg.ID, c.cfg.APIKeyEnv, APIFormatCursorCloudAgents, c.baseURL, c.cfg.APIKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
}

// resolveCursorRepository discovers the target Git repository HTTPS URL and
// branch ref without spawning a git subprocess (reading .git/config and .git/HEAD).
func resolveCursorRepository(cfgRepo, cfgRef, workDir string) (repoURL string, ref string) {
	repoURL = normalizeGitRepoHTTPS(cfgRepo)
	ref = strings.TrimSpace(cfgRef)
	if strings.TrimSpace(workDir) == "" || (repoURL != "" && ref != "") {
		return repoURL, ref
	}

	gitDir := findGitDir(workDir)
	if gitDir == "" {
		return repoURL, ref
	}

	if repoURL == "" {
		if rawOrigin := readGitOriginURL(filepath.Join(gitDir, "config")); rawOrigin != "" {
			repoURL = normalizeGitRepoHTTPS(rawOrigin)
		}
	}
	if ref == "" {
		if headBytes, err := os.ReadFile(filepath.Join(gitDir, "HEAD")); err == nil {
			headLine := strings.TrimSpace(string(headBytes))
			if strings.HasPrefix(headLine, "ref: refs/heads/") {
				ref = strings.TrimSpace(strings.TrimPrefix(headLine, "ref: refs/heads/"))
			}
		}
	}
	return repoURL, ref
}

func findGitDir(startDir string) string {
	cur, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	for {
		dotGit := filepath.Join(cur, ".git")
		fi, statErr := os.Stat(dotGit)
		if statErr == nil {
			if fi.IsDir() {
				return dotGit
			}
			// Git worktrees/submodules store `gitdir: <path>` in a `.git` file.
			if raw, rErr := os.ReadFile(dotGit); rErr == nil {
				line := strings.TrimSpace(string(raw))
				if strings.HasPrefix(line, "gitdir:") {
					target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
					if !filepath.IsAbs(target) {
						target = filepath.Join(cur, target)
					}
					return filepath.Clean(target)
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func readGitOriginURL(gitConfigPath string) string {
	f, err := os.Open(gitConfigPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	inOrigin := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			inOrigin = sec == `remote "origin"`
			continue
		}
		if inOrigin {
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "url") {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func normalizeGitRepoHTTPS(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "git@") {
		rest := strings.TrimPrefix(s, "git@")
		host, pathPart, ok := strings.Cut(rest, ":")
		if ok && host != "" && pathPart != "" {
			s = "https://" + host + "/" + strings.TrimLeft(pathPart, "/")
		}
	} else if strings.HasPrefix(s, "ssh://git@") {
		s = "https://" + strings.TrimPrefix(s, "ssh://git@")
	}
	s = strings.TrimSuffix(s, ".git")
	return s
}
