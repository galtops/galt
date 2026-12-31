package store

import (
	"time"

	"github.com/galtops/galt/internal/provenance"
)

// Config controls how the SQLite hybrid store is opened and validated.
type Config struct {
	Path          string
	EmbedModel    string
	EmbedDim      int
	LicensePolicy provenance.Policy
}

// Meta reflects the single-row metadata table locking the store's embedding space.
type Meta struct {
	SchemaVersion int
	EmbedModel    string
	EmbedDim      int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ProviderRecord represents a configured execution backend in SQLite.
type ProviderRecord struct {
	ID            string
	Kind          provenance.ProviderKind
	TOSClass      provenance.TOSClass
	Enabled       bool
	ExpiresAt     *time.Time
	MonthlyCapUSD float64
	SpentMonthUSD float64
	SpendMonth    string // UTC YYYY-MM corresponding to SpentMonthUSD
	ColdStartToks int
	UpdatedAt     time.Time
}

// EffectiveSpendUSD returns the provider's spend for the UTC month of now,
// automatically rolling over to 0 when a new calendar month begins.
func (p ProviderRecord) EffectiveSpendUSD(now time.Time) float64 {
	if p.SpendMonth != now.UTC().Format("2006-01") {
		return 0.0
	}
	return p.SpentMonthUSD
}

// RecipeStatus represents the lifecycle state of a cached recipe.
type RecipeStatus string

const (
	RecipeStatusActive     RecipeStatus = "active"
	RecipeStatusFlagged    RecipeStatus = "flagged"
	RecipeStatusSuperseded RecipeStatus = "superseded"
	RecipeStatusArchived   RecipeStatus = "archived"
)

// Recipe represents a reusable solution pattern in the local hybrid cache.
type Recipe struct {
	RowIDSeq                   int64
	ID                         string
	SigHash                    string
	Title                      string
	Intent                     string
	CapabilityTag              string
	LangStack                  string
	SolutionPattern            string
	OriginProvider             string
	OriginModel                string
	RequestedModel             string
	ServedModelVersion         string
	OriginExecutionID          string // Optional execution ID whose lineage/judge status propagates to this recipe
	OriginClass                provenance.OriginClass
	BillingPrivacyTier         provenance.BillingPrivacyTier
	OpenRouterTrainingVerified bool
	TOSClass                   provenance.TOSClass
	ProprietaryLineage         bool
	JudgeTainted               bool
	VerifyStatus               provenance.VerifyStatus
	VerifiedPass               bool
	SourceLicense              string
	LicenseRef                 string
	Trainable                  bool
	TrainingEligible           bool
	TrainingJudgeEligible      bool
	CommercialCartridgeRef     string // Optional GaltOps-Commercial Cartridge `name@version` provenance audit stamp
	CommercialBundleSerial     string // Optional `.cartridge.enc` `bundle_serial` audit stamp
	InMemoryOnly               bool   // True for decrypted in-RAM `.cartridge.enc` seed hits (never persisted or linked in execution_recipes)
	Version                    int
	SupersededBy               string
	Status                     RecipeStatus
	UseCount                   int
	PassCount                  int
	FailCount                  int
	FlaggedFailBaseline        int
	AvgAdaptTokens             float64
	LastVerifiedAt             *time.Time
	CreatedAt                  time.Time
	UpdatedAt                  time.Time
}

// SearchQuery specifies parameters for hybrid FTS5 + sqlite-vec RRF retrieval.
type SearchQuery struct {
	Text           string
	Embedding      []float32
	CapabilityTag  string // Optional exact capability_tag filter
	IncludeFlagged bool   // When false (default), restricts to status = 'active'
	Limit          int    // Defaults to 5 when <= 0
}

// ScoredRecipe pairs a retrieved Recipe with its Reciprocal Rank Fusion telemetry.
type ScoredRecipe struct {
	Recipe         Recipe
	RRFScore       float64
	FTSRank        int     // 1-based rank in FTS5 results, or 0 if not matched by FTS5
	VecRank        int     // 1-based rank in sqlite-vec results, or 0 if not matched by vector
	CosineDistance float64 // Populated when VecRank > 0
}

// ExecutionRecord captures telemetry and provenance for one routed task run.
type ExecutionRecord struct {
	ID                         string
	ParentExecutionID          string
	ProjectName                string
	TaskTier                   string
	CapabilityTag              string
	ProviderID                 string
	ModelName                  string
	RequestedModel             string
	ServedModelVersion         string
	OriginClass                provenance.OriginClass
	BillingPrivacyTier         provenance.BillingPrivacyTier
	OpenRouterTrainingVerified bool
	RecipeID                   string   // Primary recipe hint (first element of RecipeIDs if empty)
	RecipeIDs                  []string // All recipe hints injected into this turn/delegation
	PromptTokens               int
	OutputTokens               int
	CachedTokens               int
	CalibratedPromptBytes      int // Optional single-turn full-wire UTF-8 byte count paired with CalibratedPromptTokens for EWMA calibration
	CalibratedPromptTokens     int // Optional single-turn non-multimodal prompt token count paired with CalibratedPromptBytes
	EstCostUSD                 float64
	SpendAlreadyCommitted      bool // True when MeteredOpenAIClient already reserved & reconciled EstCostUSD atomically in providers.spent_month_usd
	TOSClass                   provenance.TOSClass
	ProprietaryLineage         bool
	JudgeTainted               bool
	VerifyStatus               provenance.VerifyStatus
	VerifiedPass               bool
	SourceLicense              string
	LicenseRef                 string
	Trainable                  bool
	TrainingEligible           bool
	TrainingJudgeEligible      bool
	CommercialCartridgeRef     string // Optional GaltOps-Commercial Cartridge `name@version` provenance audit stamp
	CommercialBundleSerial     string // Optional `.cartridge.enc` `bundle_serial` audit stamp
	LatencyMS                  int64
	PromptText                 string
	OutputText                 string
	FailureExcerpt             string
	CreatedAt                  time.Time
}

// ReviewStatus tracks items enqueued for Phase 3 Idle-Time Critic inspection.
type ReviewStatus string

const (
	ReviewPending   ReviewStatus = "pending"
	ReviewInReview  ReviewStatus = "in_review"
	ReviewResolved  ReviewStatus = "resolved"
	ReviewDismissed ReviewStatus = "dismissed"
)

// ReviewItem represents a brittle recipe flagged when fail_count >= 2 and pass rate < 80%.
type ReviewItem struct {
	ID        string
	RecipeID  string
	Reason    string
	Status    ReviewStatus
	Notes     string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TokenCalibration stores the rolling EWMA bytes-per-token ratio observed from
// ground-truth usage.prompt_tokens for a specific (provider_id, model_name).
type TokenCalibration struct {
	ProviderID        string
	ModelName         string
	EWMABytesPerToken float64
	SampleCount       int
	UpdatedAt         time.Time
}

// EvalRunRecord persists an `galt eval` benchmark / A-B ablation run in SQLite.
type EvalRunRecord struct {
	ID                string
	CartridgeName     string
	CapabilityTag     string
	ModelName         string
	SandboxMode       string
	CompareBaseline   bool
	TotalCases        int
	BaselinePassed    int
	CartridgePassed   int
	BaselinePassRate  float64
	CartridgePassRate float64
	BaselineTokens    int
	CartridgeTokens   int
	AvgTokensSavedPct float64
	ReportJSON        string
	CreatedAt         time.Time
}

// CriticOutcome classifies the result of an Idle-Time Critic refinement attempt.
type CriticOutcome string

const (
	CriticOutcomePromoted       CriticOutcome = "promoted"
	CriticOutcomeRejectedVerify CriticOutcome = "rejected_verify"
	CriticOutcomeError          CriticOutcome = "error"
)

// CriticRunRecord captures the immutable audit trail for one Idle-Time Critic pass.
type CriticRunRecord struct {
	ID                 string
	ReviewID           string
	OldRecipeID        string
	NewRecipeID        string
	TeacherProvider    string
	TeacherModel       string
	Outcome            CriticOutcome
	VerifyStatus       provenance.VerifyStatus
	ProprietaryLineage bool
	Trainable          bool
	Notes              string
	CreatedAt          time.Time
}

// RecipeFailureContext supplies a failed execution trace linked to a flagged
// recipe along with its clean-room / proprietary taint metadata so the Critic
// never launders proprietary failure traces into trainable=1 recipes.
type RecipeFailureContext struct {
	ExecutionID        string
	PromptText         string
	FailureExcerpt     string
	TOSClass           provenance.TOSClass
	ProprietaryLineage bool
	CreatedAt          time.Time
}

// CriticSupersedeRequest specifies the verified v+1 candidate recipe produced
// by the Idle-Time Critic to atomically supersede a flagged recipe.
type CriticSupersedeRequest struct {
	ReviewID               string
	OldRecipeID            string
	TeacherProvider        string
	TeacherModel           string
	NewTitle               string
	NewIntent              string
	NewSolutionPattern     string
	Embedding              []float32
	VerifyStatus           provenance.VerifyStatus
	TaintedByFailureTraces bool
	Notes                  string
	CreatedAt              time.Time
}

// CleanRoomDPOPair pairs a clean-room failed local attempt (Rejected) with a
// clean-room verified local solution (Chosen) sharing the same task lineage.
// Both sides are guaranteed to have ProprietaryLineage == false.
type CleanRoomDPOPair struct {
	CapabilityTag       string
	PromptText          string
	ChosenOutput        string
	ChosenExecutionID   string
	ChosenModel         string
	ChosenLicense       string
	RejectedOutput      string
	RejectedExecutionID string
	RejectedModel       string
	FailureExcerpt      string
}
