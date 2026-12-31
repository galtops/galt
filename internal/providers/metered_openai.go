package providers

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

const (
	// Conservative per-1M-token USD fallback rates when a metered provider does
	// not declare input_cost_per_1m_usd / output_cost_per_1m_usd in providers.yaml
	// and the upstream JSON response omits usage.cost. Overestimating slightly on
	// unrecognized models ensures monthly_cap_usd always fails safe.
	DefaultMeteredInputCostPer1MUSD  = 3.00
	DefaultMeteredOutputCostPer1MUSD = 15.00
	DefaultMeteredMaxOutputTokens    = 4096
	defaultOpenRouterBaseURL         = "https://openrouter.ai/api/v1"
	defaultOpenRouterModel           = "deepseek/deepseek-chat"
)

// ErrMeteredAPIKeyMissing is returned when a non-loopback metered_api provider
// passes enabled & budget checks without an API key configured in env / .env.
var ErrMeteredAPIKeyMissing = errors.New("providers: metered_api requires an API key in environment or .env")

// MeteredSpendState reflects the live enabled and monthly USD spend snapshot
// stored in SQLite for a metered_api provider.
type MeteredSpendState struct {
	Enabled           bool
	MonthlyCapUSD     float64
	EffectiveSpentUSD float64
	SpendMonth        string
}

// SpendStateFunc reads live monthly spend from SQLite prior to each metered turn.
type SpendStateFunc func(ctx context.Context, providerID string) (MeteredSpendState, error)

// SpendReserveFunc atomically checks monthly_cap_usd headroom inside SQLite's
// writer transaction and reserves reserveUSD in providers.spent_month_usd
// BEFORE any outbound HTTP request leaves the host (closing cross-process races).
type SpendReserveFunc func(ctx context.Context, providerID string, now time.Time, reserveUSD float64) (MeteredSpendState, error)

// SpendReconcileFunc atomically converts a pre-flight SQLite reservation
// (reservedUSD in reservedMonth) into the actual billed turn cost (actualUSD,
// or 0 on transport failure).
type SpendReconcileFunc func(ctx context.Context, providerID string, reservedMonth string, now time.Time, reservedUSD float64, actualUSD float64) error

// MeteredOpenAIConfig configures a commercial metered_api TurnCompleter client
// (OpenAI/Grok/DeepSeek/OpenRouter, native Anthropic Claude Messages API, or
// native Google Gemini API) with hard monthly USD caps.
type MeteredOpenAIConfig struct {
	ID                     string
	BYOK                   bool // True when user supplies their own vendor API key (monthly_cap_usd=0 means uncapped BYOK; >0 means optional user safety cap)
	APIFormat              string
	TOSClass               provenance.TOSClass
	OriginClass            provenance.OriginClass
	BillingTier            string
	PrivacyTier            provenance.BillingPrivacyTier
	CommercialMode         bool
	RequirePaidBilling     bool
	RequireZDR             bool
	OpenRouterTrainingLane bool
	OpenRouterPrefs        *OpenRouterProviderPrefs
	ProvenancePolicy       provenance.Policy
	Enabled                bool
	BaseURL                string
	APIKey             string
	APIKeyEnv          string
	DefaultModel       string
	MonthlyCapUSD      float64
	InitialSpentUSD    float64
	InputCostPer1MUSD  float64
	OutputCostPer1MUSD float64
	MaxOutputTokens    int // Wire-enforced worst-case output token cap reserved pre-flight (defaults to 4096)
	Headers            map[string]string
	HTTPClient         *http.Client
	SpendState         SpendStateFunc
	ReserveSpend       SpendReserveFunc
	ReconcileSpend     SpendReconcileFunc
	NowFunc            func() time.Time
}

// MeteredOpenAIClient wraps OpenAICompatClient with atomic pre-flight worst-case
// reservation and post-turn reconciliation against monthly_cap_usd.
//
// Why two reservation layers work together:
//  1. Cross-Process SQLite Reservation (ReserveSpend + ReconcileSpend):
//     Acquires SQLite's BEGIN IMMEDIATE writer transaction before opening the
//     HTTP socket, reserving the strict worst-case turn cost (1 BPE token per
//     UTF-8 prompt byte + message/tool framing + wire-enforced max_tokens) so
//     overlapping `galt` CLI processes can never double-spend a tight cap.
//  2. In-Process Reservation & Session Ledger (reservedInFlightUSD + sessionDeltaUSD):
//     Protects standalone or SpendState-only callers across concurrent goroutines
//     and multi-turn agent loops even when no SQLite reserver callback is wired.
type MeteredOpenAIClient struct {
	cfg             MeteredOpenAIConfig
	apiFormat       string
	baseURL         string
	isLocal         bool
	maxOutputTokens int
	upstream        TurnCompleter

	mu              sync.Mutex
	trackedMonth    string
	baselineDBSpent float64
	sessionDeltaUSD float64
	inFlightByMonth map[string]float64
}

// NewMeteredOpenAIClient constructs a hard-capped commercial TurnCompleter client
// supporting openai_compat, anthropic_messages, and google_gemini wire formats.
func NewMeteredOpenAIClient(cfg MeteredOpenAIConfig) (*MeteredOpenAIClient, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		cfg.ID = "openrouter"
	}
	if cfg.TOSClass == "" {
		cfg.TOSClass = provenance.TOSProprietary
	}
	apiFormat := strings.ToLower(strings.TrimSpace(cfg.APIFormat))
	switch apiFormat {
	case "", "openai", APIFormatOpenAICompat:
		apiFormat = APIFormatOpenAICompat
	case "anthropic", "claude", APIFormatAnthropicMessages:
		apiFormat = APIFormatAnthropicMessages
	case "gemini", "google", APIFormatGoogleGemini:
		apiFormat = APIFormatGoogleGemini
	default:
		return nil, fmt.Errorf("metered_api (%s): unsupported TurnCompleter api_format %q", cfg.ID, cfg.APIFormat)
	}

	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	defModel := strings.TrimSpace(cfg.DefaultModel)
	switch apiFormat {
	case APIFormatAnthropicMessages:
		if base == "" {
			base = defaultAnthropicBaseURL
		}
		if defModel == "" {
			defModel = defaultAnthropicModel
		}
	case APIFormatGoogleGemini:
		if base == "" {
			base = defaultGeminiBaseURL
		}
		if defModel == "" {
			defModel = defaultGeminiModel
		}
	default:
		if base == "" {
			base = defaultOpenRouterBaseURL
		}
		if defModel == "" {
			defModel = defaultOpenRouterModel
		}
	}
	cfg.DefaultModel = defModel
	if cfg.NowFunc == nil {
		cfg.NowFunc = func() time.Time { return time.Now().UTC() }
	}
	maxOut := cfg.MaxOutputTokens
	if maxOut <= 0 {
		maxOut = DefaultMeteredMaxOutputTokens
	}

	var up TurnCompleter
	var err error
	switch apiFormat {
	case APIFormatAnthropicMessages:
		up, err = NewAnthropicMessagesClient(AnthropicMessagesConfig{
			ID:                 cfg.ID,
			Kind:               provenance.KindMeteredAPI,
			TOSClass:           cfg.TOSClass,
			BillingTier:        cfg.BillingTier,
			PrivacyTier:        cfg.PrivacyTier,
			CommercialMode:     cfg.CommercialMode,
			RequirePaidBilling: cfg.RequirePaidBilling,
			RequireZDR:         cfg.RequireZDR,
			Enabled:            true,
			BaseURL:            base,
			APIKey:             cfg.APIKey,
			APIKeyEnv:          cfg.APIKeyEnv,
			DefaultModel:       defModel,
			Headers:            cfg.Headers,
			HTTPClient:         cfg.HTTPClient,
		})
	case APIFormatGoogleGemini:
		up, err = NewGoogleGeminiClient(GoogleGeminiConfig{
			ID:                 cfg.ID,
			Kind:               provenance.KindMeteredAPI,
			TOSClass:           cfg.TOSClass,
			BillingTier:        cfg.BillingTier,
			PrivacyTier:        cfg.PrivacyTier,
			CommercialMode:     cfg.CommercialMode,
			RequirePaidBilling: cfg.RequirePaidBilling,
			RequireZDR:         cfg.RequireZDR,
			Enabled:            true,
			BaseURL:            base,
			APIKey:             cfg.APIKey,
			APIKeyEnv:          cfg.APIKeyEnv,
			DefaultModel:       defModel,
			Headers:            cfg.Headers,
			HTTPClient:         cfg.HTTPClient,
		})
	default:
		up, err = NewOpenAICompatClient(OpenAICompatConfig{
			ID:                     cfg.ID,
			Kind:                   provenance.KindMeteredAPI,
			TOSClass:               cfg.TOSClass,
			OriginClass:            cfg.OriginClass,
			PrivacyTier:            cfg.PrivacyTier,
			RequireZDR:             cfg.RequireZDR,
			OpenRouterTrainingLane: cfg.OpenRouterTrainingLane,
			OpenRouterPrefs:        cfg.OpenRouterPrefs,
			ProvenancePolicy:       cfg.ProvenancePolicy,
			Enabled:                true, // Dynamic enabled state is enforced by MeteredOpenAIClient before delegating
			BaseURL:                base,
			APIKey:                 cfg.APIKey,
			APIKeyEnv:              cfg.APIKeyEnv,
			DefaultModel:           defModel,
			Headers:                cfg.Headers,
			HTTPClient:             cfg.HTTPClient,
		})
	}
	if err != nil {
		return nil, err
	}

	curMonth := cfg.NowFunc().UTC().Format("2006-01")
	return &MeteredOpenAIClient{
		cfg:             cfg,
		apiFormat:       apiFormat,
		baseURL:         base,
		isLocal:         isLoopbackHTTPURL(base),
		maxOutputTokens: maxOut,
		upstream:        up,
		trackedMonth:    curMonth,
		baselineDBSpent: math.Max(0, cfg.InitialSpentUSD),
		inFlightByMonth: make(map[string]float64),
	}, nil
}

func (m *MeteredOpenAIClient) ID() string                    { return m.cfg.ID }
func (m *MeteredOpenAIClient) Kind() provenance.ProviderKind { return provenance.KindMeteredAPI }
func (m *MeteredOpenAIClient) TOSClass() provenance.TOSClass { return m.cfg.TOSClass }
func (m *MeteredOpenAIClient) DefaultModel() string          { return m.cfg.DefaultModel }

// DetectModelContext queries the upstream commercial endpoint (/v1/models or
// /v1beta/models/{model}) to discover context_length for automatic compaction tuning.
func (m *MeteredOpenAIClient) DetectModelContext(ctx context.Context, model string) (ModelContextInfo, error) {
	cd, ok := m.upstream.(ContextDetector)
	if !ok || cd == nil {
		return ModelContextInfo{}, errors.New("metered_api: upstream client does not support context detection")
	}
	targetModel := strings.TrimSpace(model)
	if targetModel == "" {
		targetModel = m.cfg.DefaultModel
	}
	return cd.DetectModelContext(ctx, targetModel)
}

// ListModels queries the upstream commercial endpoint for available chat models.
func (m *MeteredOpenAIClient) ListModels(ctx context.Context) ([]string, error) {
	ml, ok := m.upstream.(ModelLister)
	if !ok || ml == nil {
		return nil, errors.New("metered_api: upstream client does not support model listing")
	}
	return ml.ListModels(ctx)
}

// CountTurnTokens queries native 0-generation vendor token-counting endpoints
// (Anthropic POST /v1/messages/count_tokens or Gemini POST :countTokens) when available.
func (m *MeteredOpenAIClient) CountTurnTokens(ctx context.Context, req TurnRequest) (int, error) {
	type turnCounter interface {
		CountTurnTokens(context.Context, TurnRequest) (int, error)
	}
	tc, ok := m.upstream.(turnCounter)
	if !ok || tc == nil {
		return 0, errors.New("metered_api: upstream client does not expose a native count_tokens endpoint")
	}
	return tc.CountTurnTokens(ctx, req)
}

// CompleteTurn atomically reserves a strict worst-case turn USD bound before
// opening any HTTP request, enforces max_tokens on the wire so generation
// cannot exceed the output token bound, and reconciles actual billed cost
// immediately upon completion (or releases the reservation on transport error).
func (m *MeteredOpenAIClient) CompleteTurn(ctx context.Context, req TurnRequest) (TurnResponse, error) {
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = m.cfg.DefaultModel
	}
	inRate, outRate := m.ratesForModel(model)

	// Enforce an explicit max_tokens ceiling on the HTTP request whenever the
	// caller leaves MaxTokens unset so the upstream model cannot generate more
	// output tokens than we reserve pre-flight.
	upstreamReq := req
	if upstreamReq.MaxTokens <= 0 {
		upstreamReq.MaxTokens = m.maxOutputTokens
	}

	worstInRate := inRate
	if m.apiFormat == APIFormatAnthropicMessages {
		// Anthropic ephemeral cache writes bill at 1.25x base input rate; reserve 1.25x
		// pre-flight so cache-creation turns never exceed their pre-flight reservation.
		worstInRate = inRate * 1.25
	}
	worstCaseUSD := estimateWorstCaseTurnUSD(upstreamReq, worstInRate, outRate)
	now := m.cfg.NowFunc().UTC()
	reservedMonth := now.Format("2006-01")

	capUSD, preSpent, dbCommitted, uncappedBYOK, err := m.reserveBudgetPreFlight(ctx, now, reservedMonth, worstCaseUSD)
	if err != nil {
		return TurnResponse{}, err
	}

	settled := false
	defer func() {
		if !settled && !uncappedBYOK {
			_ = m.reconcileTurnBudget(context.WithoutCancel(ctx), reservedMonth, worstCaseUSD, 0, dbCommitted)
		}
	}()

	effKey := ResolveBYOKKey(ctx, m.cfg.ID, m.cfg.APIKeyEnv, m.apiFormat, m.baseURL, m.cfg.APIKey)
	if effKey == "" && (!m.isLocal || m.cfg.BYOK) {
		if envName := strings.TrimSpace(m.cfg.APIKeyEnv); envName != "" {
			return TurnResponse{}, fmt.Errorf("%w (%s: set %s in .env or via `galt auth set`)", ErrMeteredAPIKeyMissing, m.cfg.ID, envName)
		}
		return TurnResponse{}, fmt.Errorf("%w (%s)", ErrMeteredAPIKeyMissing, m.cfg.ID)
	}

	resp, err := m.upstream.CompleteTurn(ctx, upstreamReq)
	if err != nil {
		return TurnResponse{}, err
	}

	rateCost := computeBilledRateCost(resp.Usage, inRate, outRate)
	hasExplicitRateOverride := m.cfg.InputCostPer1MUSD > 0 || m.cfg.OutputCostPer1MUSD > 0
	isFreeRoute := !hasExplicitRateOverride && (isOpenRouterFreeModel(model) || isOpenRouterFreeModel(resp.Model))
	hasReportedTokens := resp.Usage.PromptTokens > 0 || resp.Usage.OutputTokens > 0

	turnCost := resp.Usage.EstCostUSD
	switch {
	case isFreeRoute && resp.Usage.HasReportedCost && turnCost == 0 && hasReportedTokens:
		turnCost = 0
	case resp.Usage.HasReportedCost && turnCost > 0:
		if hasExplicitRateOverride && rateCost > turnCost {
			turnCost = rateCost
		}
	case hasReportedTokens && rateCost > 0:
		turnCost = rateCost
	default:
		turnCost = worstCaseUSD
		resp.Usage.Estimated = true
	}
	resp.Usage.EstCostUSD = turnCost

	if uncappedBYOK {
		settled = true
		m.mu.Lock()
		if reservedMonth != m.trackedMonth {
			m.trackedMonth = reservedMonth
			m.baselineDBSpent = 0
			m.sessionDeltaUSD = 0
		}
		m.sessionDeltaUSD += turnCost
		m.mu.Unlock()
		return resp, nil
	}

	settled = true
	reconcileErr := m.reconcileTurnBudget(context.WithoutCancel(ctx), reservedMonth, worstCaseUSD, turnCost, dbCommitted)
	if reconcileErr != nil {
		return resp, fmt.Errorf("metered_api (%s) reconcile SQLite spend: %w", m.cfg.ID, reconcileErr)
	}
	if dbCommitted {
		resp.Usage.SpendCommitted = true
	}

	if preSpent+turnCost > capUSD+1e-9 {
		return resp, fmt.Errorf(
			"%w: %s post-turn billed spend $%.4f exceeded $%.2f monthly cap",
			ErrBudgetCapReached, m.cfg.ID, preSpent+turnCost, capUSD,
		)
	}

	return resp, nil
}

func (m *MeteredOpenAIClient) reserveBudgetPreFlight(
	ctx context.Context,
	now time.Time,
	nowMonth string,
	worstCaseUSD float64,
) (capUSD float64, preSpent float64, dbCommitted bool, uncappedBYOK bool, err error) {
	// Check live enabled + cap state first when BYOK is active: in BYOK mode,
	// monthly_cap_usd == 0 means the user did NOT set an optional local spend cap
	// (their own vendor account bills directly).
	if m.cfg.BYOK {
		enabled := m.cfg.Enabled
		effectiveCap := m.cfg.MonthlyCapUSD
		if m.cfg.SpendState != nil {
			st, sErr := m.cfg.SpendState(ctx, m.cfg.ID)
			if sErr != nil {
				return 0, 0, false, false, fmt.Errorf("metered_api (%s) read spend state: %w", m.cfg.ID, sErr)
			}
			enabled = st.Enabled
			effectiveCap = st.MonthlyCapUSD
		}
		if !enabled {
			return 0, 0, false, false, fmt.Errorf("%w: %s", ErrProviderDisabled, m.cfg.ID)
		}
		if effectiveCap <= 0 {
			return 0, 0, false, true, nil
		}
	}

	// Path A: Atomic cross-process SQLite BEGIN IMMEDIATE reservation when wired.
	if m.cfg.ReserveSpend != nil && m.cfg.ReconcileSpend != nil {
		st, rErr := m.cfg.ReserveSpend(ctx, m.cfg.ID, now, worstCaseUSD)
		if rErr != nil {
			if errors.Is(rErr, store.ErrProviderDisabledInStore) {
				return 0, 0, false, false, fmt.Errorf("%w: %s", ErrProviderDisabled, m.cfg.ID)
			}
			if errors.Is(rErr, store.ErrProviderExpiredInStore) {
				return 0, 0, false, false, fmt.Errorf("%w: %v", ErrProviderExpired, rErr)
			}
			if errors.Is(rErr, store.ErrProviderBudgetExceeded) {
				return 0, 0, false, false, fmt.Errorf("%w: %v", ErrBudgetCapReached, rErr)
			}
			return 0, 0, false, false, fmt.Errorf("metered_api (%s) reserve SQLite spend: %w", m.cfg.ID, rErr)
		}
		pre := math.Max(0, st.EffectiveSpentUSD-worstCaseUSD)
		return st.MonthlyCapUSD, pre, true, false, nil
	}

	// Path B: In-process mutex-protected reservation (standalone or SpendState-only callers).
	enabled := m.cfg.Enabled
	capUSD = m.cfg.MonthlyCapUSD
	var liveDBSpent float64
	hasLiveDB := false

	if m.cfg.SpendState != nil {
		st, sErr := m.cfg.SpendState(ctx, m.cfg.ID)
		if sErr != nil {
			return 0, 0, false, false, fmt.Errorf("metered_api (%s) read spend state: %w", m.cfg.ID, sErr)
		}
		enabled = st.Enabled
		capUSD = st.MonthlyCapUSD
		liveDBSpent = math.Max(0, st.EffectiveSpentUSD)
		hasLiveDB = true
	}

	if !enabled {
		return 0, 0, false, false, fmt.Errorf("%w: %s", ErrProviderDisabled, m.cfg.ID)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if nowMonth != m.trackedMonth {
		m.trackedMonth = nowMonth
		m.baselineDBSpent = 0
		m.sessionDeltaUSD = 0
	}

	settled := m.baselineDBSpent + m.sessionDeltaUSD
	if hasLiveDB && liveDBSpent > settled {
		settled = liveDBSpent
	}
	effectiveWithInFlight := settled + m.inFlightByMonth[nowMonth]

	if capUSD <= 0 || effectiveWithInFlight >= capUSD {
		return capUSD, effectiveWithInFlight, false, false, fmt.Errorf(
			"%w: %s spent $%.4f of $%.2f monthly cap",
			ErrBudgetCapReached, m.cfg.ID, effectiveWithInFlight, capUSD,
		)
	}
	if effectiveWithInFlight+worstCaseUSD > capUSD {
		return capUSD, effectiveWithInFlight, false, false, fmt.Errorf(
			"%w: %s worst-case projected spend $%.4f ($%.4f spent + $%.4f reserved) exceeds $%.2f monthly cap",
			ErrBudgetCapReached, m.cfg.ID, effectiveWithInFlight+worstCaseUSD, effectiveWithInFlight, worstCaseUSD, capUSD,
		)
	}

	m.inFlightByMonth[nowMonth] += worstCaseUSD
	return capUSD, effectiveWithInFlight, false, false, nil
}

func (m *MeteredOpenAIClient) reconcileTurnBudget(
	ctx context.Context,
	reservedMonth string,
	worstCaseUSD float64,
	actualUSD float64,
	dbCommitted bool,
) error {
	now := m.cfg.NowFunc().UTC()

	m.mu.Lock()
	curMonth := now.Format("2006-01")
	if rem := m.inFlightByMonth[reservedMonth] - worstCaseUSD; rem > 1e-12 {
		m.inFlightByMonth[reservedMonth] = rem
	} else {
		delete(m.inFlightByMonth, reservedMonth)
	}
	if curMonth != m.trackedMonth {
		m.trackedMonth = curMonth
		m.baselineDBSpent = 0
		m.sessionDeltaUSD = 0
	}
	if actualUSD > 0 {
		m.sessionDeltaUSD += actualUSD
	}
	m.mu.Unlock()

	if dbCommitted && m.cfg.ReconcileSpend != nil {
		return m.cfg.ReconcileSpend(ctx, m.cfg.ID, reservedMonth, now, worstCaseUSD, actualUSD)
	}
	return nil
}

func computeBilledRateCost(u TokenUsage, inRate, outRate float64) float64 {
	cachedRead := max(0, min(u.CachedTokens, u.PromptTokens))
	cacheCreate := max(0, min(u.CacheCreationTokens, u.PromptTokens-cachedRead))
	uncachedPrompt := max(0, u.PromptTokens-cachedRead-cacheCreate)

	// Standard commercial prompt-cache pricing (Anthropic Claude, Google Gemini,
	// OpenAI, DeepSeek): cache hits bill at ~10-25% of base input rate (we use
	// 0.10x when cache creation is tracked on Anthropic, otherwise 0.25x conservative),
	// and Anthropic ephemeral cache writes bill at 1.25x input rate.
	readMultiplier := 0.25
	if u.CacheCreationTokens > 0 {
		readMultiplier = 0.10
	}
	effInputToks := float64(uncachedPrompt) + float64(cachedRead)*readMultiplier + float64(cacheCreate)*1.25
	return (effInputToks*inRate + float64(u.OutputTokens)*outRate) / 1_000_000.0
}

func (m *MeteredOpenAIClient) ratesForModel(model string) (inPer1M, outPer1M float64) {
	inPer1M = m.cfg.InputCostPer1MUSD
	outPer1M = m.cfg.OutputCostPer1MUSD
	if inPer1M > 0 && outPer1M > 0 {
		return inPer1M, outPer1M
	}

	lower := strings.ToLower(strings.TrimSpace(model))
	if inPer1M <= 0 && outPer1M <= 0 && isOpenRouterFreeModel(lower) {
		return 0, 0
	}
	setRates := func(defIn, defOut float64) (float64, float64) {
		if inPer1M <= 0 {
			inPer1M = defIn
		}
		if outPer1M <= 0 {
			outPer1M = defOut
		}
		return inPer1M, outPer1M
	}

	switch {
	case strings.Contains(lower, "claude") && strings.Contains(lower, "opus"):
		return setRates(15.00, 75.00)
	case strings.Contains(lower, "claude") && strings.Contains(lower, "haiku"):
		return setRates(0.80, 4.00)
	case strings.Contains(lower, "claude"):
		return setRates(3.00, 15.00)
	case strings.Contains(lower, "gemini") && (strings.Contains(lower, "flash-lite") || strings.Contains(lower, "8b")):
		return setRates(0.075, 0.30)
	case strings.Contains(lower, "gemini") && strings.Contains(lower, "flash"):
		return setRates(0.15, 0.60)
	case strings.Contains(lower, "gemini"):
		return setRates(1.25, 10.00)
	case strings.Contains(lower, "gpt-4o-mini") || strings.Contains(lower, "gpt-4.1-mini") || strings.Contains(lower, "gpt-5-mini"):
		return setRates(0.40, 1.60)
	case strings.Contains(lower, "o4-mini") || strings.Contains(lower, "o3-mini") || strings.Contains(lower, "o1-mini"):
		return setRates(1.10, 4.40)
	case strings.HasPrefix(lower, "gpt-4") || strings.HasPrefix(lower, "gpt-5") || strings.HasPrefix(lower, "o1") || strings.HasPrefix(lower, "o3"):
		return setRates(2.00, 8.00)
	case strings.Contains(lower, "grok") && strings.Contains(lower, "mini"):
		return setRates(0.30, 0.50)
	case strings.Contains(lower, "grok"):
		return setRates(3.00, 15.00)
	case strings.Contains(lower, "deepseek"):
		return setRates(0.55, 2.19)
	case strings.Contains(lower, "qwen"):
		return setRates(0.40, 1.20)
	case strings.Contains(lower, "kimi") || strings.Contains(lower, "moonshot"):
		return setRates(0.60, 2.50)
	default:
		return setRates(DefaultMeteredInputCostPer1MUSD, DefaultMeteredOutputCostPer1MUSD)
	}
}

// estimateWorstCaseTurnUSD computes a strict token-rate upper bound for req:
//   - Byte-Level BPE tokenizers map at most 1 base token per UTF-8 input byte
//     before BPE merges (which only reduce token count), so promptBytes +
//     per-message/tool framing + 2048 tokens/image is a guaranteed upper bound
//     on prompt_tokens.
//   - req.MaxTokens is enforced on the HTTP wire, bounding completion_tokens.
func estimateWorstCaseTurnUSD(req TurnRequest, inRatePer1M, outRatePer1M float64) float64 {
	promptBytes := 0
	images := 0
	for _, msg := range req.Messages {
		if len(msg.Parts) > 0 {
			for _, p := range msg.Parts {
				if p.Type == "image_url" || p.ImageURL != nil {
					images++
					continue
				}
				promptBytes += len(p.Text)
			}
		} else {
			promptBytes += len(msg.Content)
		}
		for _, tc := range msg.ToolCalls {
			promptBytes += len(tc.Function.Name) + len(tc.Function.Arguments) + 16
		}
	}
	for _, td := range req.Tools {
		promptBytes += len(td.Function.Name) + len(td.Function.Description) + len(td.Function.Parameters)
	}
	worstPromptToks := promptBytes + len(req.Messages)*16 + len(req.Tools)*32 + images*2048
	worstOutToks := req.MaxTokens
	if worstOutToks <= 0 {
		worstOutToks = DefaultMeteredMaxOutputTokens
	}
	cost := (float64(worstPromptToks)*inRatePer1M + float64(worstOutToks)*outRatePer1M) / 1_000_000.0
	if cost <= 0 && (inRatePer1M > 0 || outRatePer1M > 0) {
		cost = 0.000001
	}
	return cost
}

func isOpenRouterFreeModel(model string) bool {
	lower := strings.ToLower(strings.TrimSpace(model))
	return lower == "openrouter/free" || strings.HasSuffix(lower, ":free")
}

func isLoopbackHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
