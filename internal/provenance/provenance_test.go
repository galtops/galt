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
