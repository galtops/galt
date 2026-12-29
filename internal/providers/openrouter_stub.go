package providers

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/galtops/galt/internal/provenance"
)

// ErrOpenRouterStubUnconfigured is returned when OpenRouter passes enabled and
// budget checks in Phase 1 without an active upstream delegate configured.
var ErrOpenRouterStubUnconfigured = errors.New("providers: openrouter burst client is stubbed in Phase 1")

// OpenRouterStubConfig configures the Phase 1 budget-guarded OpenRouter stub.
type OpenRouterStubConfig struct {
	ID            string
	TOSClass      provenance.TOSClass
	Enabled       bool
	DefaultModel  string
	MonthlyCapUSD float64
	SpentMonthUSD float64
	Upstream      TurnCompleter // Optional delegate for unit testing pass-through under cap
}

// OpenRouterStub enforces hard disabled and monthly USD budget cap checks before
// any metered API call can occur.
type OpenRouterStub struct {
	cfg OpenRouterStubConfig
}

// NewOpenRouterStub constructs a budget-guarded metered API stub.
func NewOpenRouterStub(cfg OpenRouterStubConfig) *OpenRouterStub {
	if strings.TrimSpace(cfg.ID) == "" {
		cfg.ID = "openrouter"
	}
	if cfg.TOSClass == "" {
		cfg.TOSClass = provenance.TOSProprietary
	}
	return &OpenRouterStub{cfg: cfg}
}

func (o *OpenRouterStub) ID() string                    { return o.cfg.ID }
func (o *OpenRouterStub) Kind() provenance.ProviderKind { return provenance.KindMeteredAPI }
func (o *OpenRouterStub) TOSClass() provenance.TOSClass { return o.cfg.TOSClass }
func (o *OpenRouterStub) DefaultModel() string          { return o.cfg.DefaultModel }

// CompleteTurn refuses execution immediately when disabled or at/over monthly_cap_usd.
func (o *OpenRouterStub) CompleteTurn(ctx context.Context, req TurnRequest) (TurnResponse, error) {
	if !o.cfg.Enabled {
		return TurnResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, o.cfg.ID)
	}
	if o.cfg.MonthlyCapUSD <= 0 || o.cfg.SpentMonthUSD >= o.cfg.MonthlyCapUSD {
		return TurnResponse{}, fmt.Errorf(
			"%w: %s spent $%.2f of $%.2f monthly cap",
			ErrBudgetCapReached, o.cfg.ID, o.cfg.SpentMonthUSD, o.cfg.MonthlyCapUSD,
		)
	}
	if o.cfg.Upstream != nil {
		return o.cfg.Upstream.CompleteTurn(ctx, req)
	}
	return TurnResponse{}, ErrOpenRouterStubUnconfigured
}
