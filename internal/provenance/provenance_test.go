package provenance_test

import (
	"testing"

	"github.com/galtops/galt/internal/provenance"
)

func TestEvaluateCleanRoomInvariants(t *testing.T) {
	tests := []struct {
		name        string
		in          provenance.Input
		wantLic     string
		wantTrain   bool
		wantLineage bool
		wantPass    bool
	}{
		{
			name: "proprietary provider ignores caller MIT and trainable override",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSProprietary,
				ModelName:          "claude-sonnet",
				DeclaredLicense:    provenance.LicenseApache2,
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseProprietaryNoTrain,
			wantTrain:   false,
			wantLineage: true,
			wantPass:    true,
		},
		{
			name: "local Apache-2.0 model tainted by proprietary recipe hint stays non-trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "qwen3.8:27b",
				DeclaredLicense:    provenance.LicenseApache2,
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
				ProprietaryTainted: true,
			},
			wantLic:     provenance.LicenseProprietaryNoTrain,
			wantTrain:   false,
			wantLineage: true,
			wantPass:    true,
		},
		{
			name: "local gemma3 model on open_permissive server is blocked from trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "gemma3:27b",
				DeclaredLicense:    provenance.LicenseApache2,
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseRestrictedModel,
			wantTrain:   false,
			wantLineage: false,
			wantPass:    true,
		},
		{
			name: "unresolved role slot alias coder-deep without resolved_model is conservative non-trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "coder-deep",
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseUnverifiedModel,
			wantTrain:   false,
			wantLineage: false,
			wantPass:    true,
		},
		{
			name: "unverified qwen3.5:9b run is non-trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "qwen3.5:9b",
				VerifyStatus:       provenance.VerifyNotRun,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseApache2,
			wantTrain:   false,
			wantLineage: false,
			wantPass:    false,
		},
		{
			name: "verified qwen3.6:35b clean-room run is trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "qwen3.6:35b",
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseApache2,
			wantTrain:   true,
			wantLineage: false,
			wantPass:    true,
		},
		{
			name: "verified gpt-oss:20b clean-room run is trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "gpt-oss:20b",
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseApache2,
			wantTrain:   true,
			wantLineage: false,
			wantPass:    true,
		},
		{
			name: "verified gemma4:26b clean-room run is trainable Apache-2.0",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSOpenPermissive,
				ModelName:          "gemma4:26b",
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseApache2,
			wantTrain:   true,
			wantLineage: false,
			wantPass:    true,
		},
		{
			name: "verified user_local run defaults to User-Authored and trainable",
			in: provenance.Input{
				ProviderTOS:        provenance.TOSUserLocal,
				VerifyStatus:       provenance.VerifyPassed,
				RequestedTrainable: true,
			},
			wantLic:     provenance.LicenseUserAuthored,
			wantTrain:   true,
			wantLineage: false,
			wantPass:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := provenance.Evaluate(tc.in)
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			if got.SourceLicense != tc.wantLic {
				t.Errorf("SourceLicense = %q, want %q", got.SourceLicense, tc.wantLic)
			}
			if got.Trainable != tc.wantTrain {
				t.Errorf("Trainable = %v, want %v", got.Trainable, tc.wantTrain)
			}
			if got.ProprietaryLineage != tc.wantLineage {
				t.Errorf("ProprietaryLineage = %v, want %v", got.ProprietaryLineage, tc.wantLineage)
			}
			if got.VerifiedPass != tc.wantPass {
				t.Errorf("VerifiedPass = %v, want %v", got.VerifiedPass, tc.wantPass)
			}
		})
	}
}

func TestClassifyOpenWeightModelRestrictedVariants(t *testing.T) {
	cases := []struct {
		model   string
		wantLic string
		wantOK  bool
	}{
		// Llama & Llama-distilled models are always restricted (even under deepseek-r1 prefix).
		{"llama3.3:70b", provenance.LicenseRestrictedModel, false},
		{"deepseek-r1-distill-llama-8b", provenance.LicenseRestrictedModel, false},
		{"deepseek-ai/DeepSeek-R1-Distill-Llama-70B", provenance.LicenseRestrictedModel, false},
		{"deepseek-r1:70b-llama-distill-q4_K_M", provenance.LicenseRestrictedModel, false},
		{"deepseek-r1:14b", provenance.LicenseMIT, true},
		{"deepseek-r1-distill-qwen-32b", provenance.LicenseMIT, true},

		// Qwen 2.5: 3B and 72B are non-Apache Qwen Research/Custom; 0.5B/1.5B/7B/14B/32B are Apache-2.0.
		{"qwen2.5:3b", provenance.LicenseRestrictedModel, false},
		{"qwen2.5:3b-instruct-q4_K_M", provenance.LicenseRestrictedModel, false},
		{"qwen2.5-coder-3b-instruct", provenance.LicenseRestrictedModel, false},
		{"qwen-2.5-3b", provenance.LicenseRestrictedModel, false},
		{"qwen2.5:72b", provenance.LicenseRestrictedModel, false},
		{"Qwen/Qwen2.5-72B-Instruct", provenance.LicenseRestrictedModel, false},
		{"qwen-2.5:72b-instruct", provenance.LicenseRestrictedModel, false},
		{"qwen2.5:0.5b", provenance.LicenseApache2, true},
		{"qwen2.5:1.5b", provenance.LicenseApache2, true},
		{"qwen2.5:7b", provenance.LicenseApache2, true},
		{"qwen2.5:14b", provenance.LicenseApache2, true},
		{"qwen2.5:32b", provenance.LicenseApache2, true},
		{"Qwen/Qwen2.5-Coder-32B-Instruct", provenance.LicenseApache2, true},

		// Mistral Small: 22B / 2409 are MRL; 24B / 2501+ / 3.1 are Apache-2.0.
		{"mistral-small:22b", provenance.LicenseRestrictedModel, false},
		{"mistral-small:22b-instruct-2409-q4_K_M", provenance.LicenseRestrictedModel, false},
		{"mistral-small-instruct-2409", provenance.LicenseRestrictedModel, false},
		{"mistralai/Mistral-Small-Instruct-2409", provenance.LicenseRestrictedModel, false},
		{"mistral-small:24b", provenance.LicenseApache2, true},
		{"mistral-small-24b-instruct-2501", provenance.LicenseApache2, true},
		{"mistral-small3.1:24b", provenance.LicenseApache2, true},
		{"mistral-small-3.1-24b-instruct-2503", provenance.LicenseApache2, true},
	}

	for _, tc := range cases {
		lic, ok := provenance.ClassifyOpenWeightModel(tc.model)
		if lic != tc.wantLic || ok != tc.wantOK {
			t.Errorf("ClassifyOpenWeightModel(%q) = (%q, %v), want (%q, %v)",
				tc.model, lic, ok, tc.wantLic, tc.wantOK)
		}
	}
}

func TestPinnedOpenRouterLicenseAndCommunityVariants(t *testing.T) {
	pol := provenance.Policy{}

	approved := []struct {
		model   string
		wantLic string
	}{
		{"qwen/qwen3.8-27b", provenance.LicenseApache2},
		{"Qwen/Qwen3.8-27B-Instruct", provenance.LicenseApache2},
		{"deepseek-ai/deepseek-v4.1-flash", provenance.LicenseMIT},
		{"deepseek/deepseek-v4.1-flash-0324", provenance.LicenseMIT},
		{"zai-org/glm-5.3-flash", provenance.LicenseMIT},
	}
	for _, tc := range approved {
		lic, licRef, ok := provenance.ClassifyPinnedOpenRouterTrainingModel(tc.model, pol)
		if !ok || lic != tc.wantLic || licRef == "" {
			t.Errorf("ClassifyPinnedOpenRouterTrainingModel(%q) = (%q, %q, %v), want ok=true lic=%q",
				tc.model, lic, licRef, ok, tc.wantLic)
		}
	}

	rejected := []struct {
		model   string
		wantLic string
	}{
		{"qwen/qwen3.8-flash-next", provenance.LicenseQwenCommunity},
		{"Qwen/Qwen3.8-Flash-Next-Instruct", provenance.LicenseQwenCommunity},
		{"minimax/minimax-m3.1-flash", provenance.LicenseMiniMaxCommunity},
		{"MiniMaxAI/MiniMax-M3-Instruct", provenance.LicenseMiniMaxCommunity},
		{"muse/muse-spark-open", provenance.LicenseMuseModel},
		{"deepseek/deepseek-chat", provenance.LicenseUnpinnedAlias},
		{"deepseek/deepseek-reasoner", provenance.LicenseUnpinnedAlias},
		{"qwen/qwen3.8-27b:free", provenance.LicenseUnpinnedAlias},
		{"qwen/qwen3.8-27b:latest", provenance.LicenseUnpinnedAlias},
		{"openrouter/auto", provenance.LicenseUnpinnedAlias},
		{"coder-deep", provenance.LicenseUnpinnedAlias},
	}
	for _, tc := range rejected {
		lic, _, ok := provenance.ClassifyPinnedOpenRouterTrainingModel(tc.model, pol)
		if ok || lic != tc.wantLic {
			t.Errorf("ClassifyPinnedOpenRouterTrainingModel(%q) = (%q, %v), want ok=false lic=%q",
				tc.model, lic, ok, tc.wantLic)
		}
	}
}

func TestEvaluatePreservesModelSPDXAndEnforcesOriginAndJudgeGates(t *testing.T) {
	// 1. MIT model running under an Apache-2.0 Cartridge must retain MIT (never overwritten).
	mitDec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        provenance.TOSOpenPermissive,
		OriginClass:        provenance.OriginLocalOllama,
		BillingPrivacyTier: provenance.PrivacyLocal,
		ModelName:          "deepseek-r1:14b",
		DeclaredLicense:    provenance.LicenseApache2,
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: true,
	})
	if err != nil {
		t.Fatalf("Evaluate MIT local: %v", err)
	}
	if mitDec.SourceLicense != provenance.LicenseMIT || !mitDec.TrainingEligible || !mitDec.TrainingJudgeEligible {
		t.Fatalf("expected MIT preserved with training_eligible=true, got %+v", mitDec)
	}

	// 2. Non-trainable origins & unpaid tiers always fail closed even if caller passes TOSOpenPermissive.
	nonTrainOrigins := []provenance.OriginClass{
		provenance.OriginPaidAPIFirstParty,
		provenance.OriginOpenRouterClosed,
		provenance.OriginAgySubagent,
		provenance.OriginCLISubagent,
		provenance.OriginUnknown,
	}
	for _, oc := range nonTrainOrigins {
		dec, err := provenance.Evaluate(provenance.Input{
			ProviderTOS:        provenance.TOSOpenPermissive,
			OriginClass:        oc,
			BillingPrivacyTier: provenance.PrivacyPaidZDR,
			ModelName:          "qwen3.8:27b",
			VerifyStatus:       provenance.VerifyPassed,
			RequestedTrainable: true,
		})
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", oc, err)
		}
		if dec.Trainable || dec.TrainingEligible || dec.TrainingJudgeEligible {
			t.Errorf("origin %q must fail closed, got %+v", oc, dec)
		}
	}

	// 3. Opt-in OpenRouter open-weight lane succeeds ONLY when kill switch is enabled,
	// 4-flag pre/post-flight verification succeeded, privacy is paid_zdr, and model is pinned.
	orBlockedByKillSwitch, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                provenance.TOSOpenPermissive,
		OriginClass:                provenance.OriginOpenRouterOpenWeight,
		BillingPrivacyTier:         provenance.PrivacyPaidZDR,
		ModelName:                  "qwen/qwen3.8-27b",
		ServedModelVersion:         "qwen/qwen3.8-27b-202611",
		VerifyStatus:               provenance.VerifyPassed,
		RequestedTrainable:         true,
		OpenRouterTrainingVerified: true,
		LicensePolicy:              provenance.Policy{}, // default AllowOpenRouterTraining = false
	})
	if err != nil {
		t.Fatalf("Evaluate OR kill-switch: %v", err)
	}
	if orBlockedByKillSwitch.TrainingEligible || orBlockedByKillSwitch.TrainingJudgeEligible {
		t.Fatalf("expected default ALLOW_OPENROUTER_TRAINING=false to block training eligibility, got %+v", orBlockedByKillSwitch)
	}

	orCleared, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                provenance.TOSOpenPermissive,
		OriginClass:                provenance.OriginOpenRouterOpenWeight,
		BillingPrivacyTier:         provenance.PrivacyPaidZDR,
		ModelName:                  "qwen/qwen3.8-27b",
		ServedModelVersion:         "qwen/qwen3.8-27b-202611",
		VerifyStatus:               provenance.VerifyPassed,
		RequestedTrainable:         true,
		OpenRouterTrainingVerified: true,
		LicensePolicy:              provenance.Policy{AllowOpenRouterTraining: true},
	})
	if err != nil {
		t.Fatalf("Evaluate OR cleared: %v", err)
	}
	if !orCleared.TrainingEligible || !orCleared.TrainingJudgeEligible || orCleared.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("expected cleared pinned OpenRouter run to pass, got %+v", orCleared)
	}

	// 4. JudgeTainted blocks training without setting ProprietaryLineage (keeping local RAG clean).
	judgeDec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        provenance.TOSOpenPermissive,
		OriginClass:        provenance.OriginLocalOllama,
		BillingPrivacyTier: provenance.PrivacyLocal,
		ModelName:          "qwen3.8:27b",
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: true,
		JudgeTainted:       true,
	})
	if err != nil {
		t.Fatalf("Evaluate JudgeTainted: %v", err)
	}
	if judgeDec.TrainingEligible || judgeDec.Trainable || judgeDec.ProprietaryLineage {
		t.Fatalf("expected JudgeTainted to block training while keeping ProprietaryLineage=false, got %+v", judgeDec)
	}
}
