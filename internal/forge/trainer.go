package forge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/eval"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

const (
	// DefaultForgeImage is the local clean-host QLoRA Docker/Podman image built
	// from hack/galt-qlora/Dockerfile.
	DefaultForgeImage = brand.AppName + "-qlora:local"

	// DefaultForgeRuntime is the default OCI container CLI used for GPU training.
	DefaultForgeRuntime = "docker"

	// DefaultMinTrainingRecords is the minimum verified clean-room record count
	// required when TrainOptions.MinRecords is omitted (<= 0).
	DefaultMinTrainingRecords = 1

	// DefaultForgeEpochs is the default QLoRA epoch count when TrainOptions.Epochs <= 0.
	DefaultForgeEpochs = 3

	// DefaultForgeLearningRate is the default QLoRA learning rate passed to train_qlora.py.
	DefaultForgeLearningRate = 2e-4

	defaultForgePIDsLimit      = 512
	defaultForgeMaxOutputBytes = 256 << 10
	defaultForgeMaxExcerptLen  = 1200
	defaultForgeWaitDelay      = 2 * time.Second
	maxAttestationBytes        = 4 << 20
	maxGGUFAdapterBytes        = 2 << 30 // 2 GiB safety ceiling for LoRA GGUF artifacts
)

var (
	// DefaultAllowedForgeImages restricts which container images galt forge train
	// will execute unless extended via comma-separated GALT_TRAIN_ALLOWED_IMAGES.
	DefaultAllowedForgeImages = []string{
		DefaultForgeImage,
	}

	// ErrInsufficientTrainingData is returned when the clean-room exported dataset
	// contains fewer records than TrainOptions.MinRecords.
	ErrInsufficientTrainingData = errors.New("forge: insufficient clean-room training data")

	// ErrForgeImageNotAllowed is returned when TrainOptions.ForgeImage is malformed
	// or outside the permitted forge image allowlist.
	ErrForgeImageNotAllowed = errors.New("forge: container image is not in forge allowlist")

	// ErrPromotionRejected is returned when a newly trained GGUF LoRA adapter fails
	// the automated Evaluator.RunSuite benchmark promotion gate.
	ErrPromotionRejected = errors.New("forge: adapter failed promotion benchmark gate")

	safeAdapterStemRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// ContainerTrainRequest carries the validated OCI invocation parameters and
// structured QLoRA hyperparameters passed to ContainerBackend.RunForgeContainer.
type ContainerTrainRequest struct {
	Runtime             string
	ContainerName       string
	Image               string
	Args                []string
	DatasetDir          string
	OutputDir           string
	OfflineBaseModelDir string
	AdapterFileName     string
	AdapterStem         string
	BaseModel           string
	LoRARank            int
	LoRAAlpha           int
	MaxSeqLen           int
	Epochs              int
	LearningRate        float64
	TargetModules       []string
}

// ContainerBackend abstracts GPU container execution so deterministic unit tests
// can synthesize GGUF artifacts without requiring a live CUDA daemon on CI.
type ContainerBackend interface {
	RunForgeContainer(ctx context.Context, req ContainerTrainRequest) error
}

// OCIGPUTrainerConfig configures the default hardened Docker / Podman GPU backend.
type OCIGPUTrainerConfig struct {
	AllowedImages  []string
	AllowImagePull bool
	RuntimePaths   map[string]string
	PIDsLimit      int
	LearningRate   float64
	MaxOutputBytes int
	WaitDelay      time.Duration
}

// OCIGPUTrainer executes QLoRA training inside a capability-dropped (`--cap-drop=ALL`),
// `--security-opt=no-new-privileges`, `--rm` Docker or Podman GPU container.
//
// Workstation safety invariant: OCIGPUTrainer cleans up strictly via `--rm` and,
// on timeout or cancellation, single-container `rm -f <ContainerName>`. It NEVER
// invokes `docker system prune` or touches unrelated containers or volumes.
type OCIGPUTrainer struct {
	cfg     OCIGPUTrainerConfig
	allowed map[string]struct{}
}

var _ ContainerBackend = (*OCIGPUTrainer)(nil)

// NewOCIGPUTrainer constructs a hardened Docker/Podman GPU container runner.
func NewOCIGPUTrainer(cfg OCIGPUTrainerConfig) *OCIGPUTrainer {
	allowed := buildForgeImageAllowlist(cfg.AllowedImages)
	if cfg.PIDsLimit <= 0 {
		cfg.PIDsLimit = defaultForgePIDsLimit
	}
	if cfg.LearningRate <= 0 {
		cfg.LearningRate = DefaultForgeLearningRate
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultForgeMaxOutputBytes
	}
	if cfg.WaitDelay <= 0 {
		cfg.WaitDelay = defaultForgeWaitDelay
	}
	return &OCIGPUTrainer{
		cfg:     cfg,
		allowed: allowed,
	}
}

func buildForgeImageAllowlist(base []string) map[string]struct{} {
	allowed := make(map[string]struct{})
	list := base
	if len(list) == 0 {
		list = DefaultAllowedForgeImages
	}
	for _, img := range list {
		if trimmed := strings.TrimSpace(img); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	if extra := strings.TrimSpace(os.Getenv(brand.TrainAllowedImagesEnvVar)); extra != "" {
		for _, part := range strings.Split(extra, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				allowed[trimmed] = struct{}{}
			}
		}
	}
	return allowed
}

func (t *OCIGPUTrainer) validateImage(image string) error {
	if err := validateImageRefSyntax(image); err != nil {
		return err
	}
	if _, ok := t.allowed[image]; !ok {
		return fmt.Errorf("%w: %q", ErrForgeImageNotAllowed, image)
	}
	return nil
}

// RunForgeContainer validates the OCI runtime, image allowlist, and bind-mount
// paths, executes the GPU container in its own process group, and removes only
// req.ContainerName if interrupted.
func (t *OCIGPUTrainer) RunForgeContainer(ctx context.Context, req ContainerTrainRequest) error {
	if t == nil {
		t = NewOCIGPUTrainer(OCIGPUTrainerConfig{})
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	runtimeName, err := normalizeForgeRuntime(req.Runtime)
	if err != nil {
		return err
	}
	if err := t.validateImage(req.Image); err != nil {
		return err
	}
	if _, err := resolveSafeMountDir(req.DatasetDir, "dataset_dir"); err != nil {
		return err
	}
	if _, err := resolveSafeMountDir(req.OutputDir, "output_dir"); err != nil {
		return err
	}
	if strings.TrimSpace(req.OfflineBaseModelDir) != "" {
		if _, err := resolveSafeMountDir(req.OfflineBaseModelDir, "offline_base_model_dir"); err != nil {
			return err
		}
	}
	if len(req.Args) == 0 || req.Args[0] != "run" {
		return errors.New("forge: ContainerTrainRequest.Args must start with \"run\"")
	}
	containerName := strings.TrimSpace(req.ContainerName)
	if containerName == "" || strings.HasPrefix(containerName, "-") || strings.ContainsAny(containerName, " \t\r\n\x00") {
		return fmt.Errorf("forge: invalid container name %q", req.ContainerName)
	}

	runtimeBin, err := t.resolveRuntimeBinary(runtimeName)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, runtimeBin, req.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = t.cfg.WaitDelay

	outBuf := newTailBoundedBuffer(t.cfg.MaxOutputBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	runErr := cmd.Run()
	if runErr != nil && (ctx.Err() != nil || isProcessSignaled(cmd.ProcessState)) {
		forceRemoveSingleForgeContainer(runtimeBin, containerName)
	}
	if runErr == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("forge container %q interrupted: %w", containerName, ctx.Err())
	}

	excerpt := compactLogExcerpt(outBuf.SafeString(), defaultForgeMaxExcerptLen)
	if excerpt != "" {
		return fmt.Errorf("forge container %q failed (%v): %s", containerName, runErr, excerpt)
	}
	return fmt.Errorf("forge container %q failed: %w", containerName, runErr)
}

func (t *OCIGPUTrainer) resolveRuntimeBinary(runtimeName string) (string, error) {
	if t.cfg.RuntimePaths != nil {
		if p := strings.TrimSpace(t.cfg.RuntimePaths[runtimeName]); p != "" {
			return p, nil
		}
	}
	bin, err := exec.LookPath(runtimeName)
	if err != nil {
		return "", fmt.Errorf("forge: %s runtime binary not found in PATH: %w", runtimeName, err)
	}
	return bin, nil
}

// TrainOptions configures a clean-room QLoRA training and optional benchmark
// promotion run for a Cartridge.
type TrainOptions struct {
	Store               *store.SQLite
	Evaluator           *eval.Evaluator
	Sockets             *SocketsConfig
	Backend             ContainerBackend
	CartridgeDir        string
	AdapterName         string
	Runtime             string
	ForgeImage          string
	OfflineBaseModelDir string
	MinRecords          int
	Epochs              int
	LoRARank            int
	LoRAAlpha           int
	MaxSeqLen           int
	Promote             bool
	EvalProviderID      string
	EvalModel           string
	EvalSandbox         string
	DryRun              bool
	NowFunc             func() time.Time
}

// TrainReport summarizes a dry-run or completed QLoRA training & promotion pass.
type TrainReport struct {
	CartridgeName     string               `json:"cartridge_name"`
	CapabilityTag     string               `json:"capability_tag"`
	BaseSocket        string               `json:"base_socket"`
	HFRepo            string               `json:"hf_repo"`
	Attestation       AttestationManifest  `json:"attestation"`
	ContainerRuntime  string               `json:"container_runtime"`
	ForgeImage        string               `json:"forge_image"`
	ContainerArgs     []string             `json:"container_args"`
	AdapterRelPath    string               `json:"adapter_rel_path"`
	AdapterAbsPath    string               `json:"adapter_abs_path"`
	AdapterSHA256     string               `json:"adapter_sha256,omitempty"`
	AdapterGGUFHeader cartridge.GGUFHeader `json:"adapter_gguf_header,omitempty"`
	DryRun            bool                 `json:"dry_run"`
	Promoted          bool                 `json:"promoted"`
	PromotionNotes    string               `json:"promotion_notes,omitempty"`
	EvalReport        *eval.SuiteReport    `json:"eval_report,omitempty"`
}

// TrainCartridgeAdapter orchestrates ADR-001 clean-room Cartridge & socket
// validation, attested ChatML dataset export, hardened OCI GPU QLoRA training,
// O_NOFOLLOW GGUF v2/v3 validation & atomic installation, and optional A/B
// benchmark promotion into cartridge.yaml.
func TrainCartridgeAdapter(ctx context.Context, opts TrainOptions) (TrainReport, error) {
	if err := ctx.Err(); err != nil {
		return TrainReport{}, err
	}
	if opts.Store == nil {
		return TrainReport{}, errors.New("forge: store is required")
	}
	if strings.TrimSpace(opts.CartridgeDir) == "" {
		return TrainReport{}, errors.New("forge: CartridgeDir is required")
	}
	if opts.Promote && !opts.DryRun && opts.Evaluator == nil {
		return TrainReport{}, errors.New("forge: Evaluator is required when Promote is true")
	}
	if opts.MinRecords < 0 || opts.Epochs < 0 || opts.LoRARank < 0 || opts.LoRAAlpha < 0 || opts.MaxSeqLen < 0 {
		return TrainReport{}, errors.New("forge: negative training hyperparameters are not allowed")
	}

	runtimeName, err := normalizeForgeRuntime(opts.Runtime)
	if err != nil {
		return TrainReport{}, err
	}

	forgeImage := strings.TrimSpace(opts.ForgeImage)
	if forgeImage == "" {
		forgeImage = DefaultForgeImage
	}

	var ociTrainer *OCIGPUTrainer
	if existingOCI, ok := opts.Backend.(*OCIGPUTrainer); ok && existingOCI != nil {
		ociTrainer = existingOCI
	} else {
		ociTrainer = NewOCIGPUTrainer(OCIGPUTrainerConfig{})
	}
	if err := ociTrainer.validateImage(forgeImage); err != nil {
		return TrainReport{}, err
	}

	var realOfflineBaseDir string
	if strings.TrimSpace(opts.OfflineBaseModelDir) != "" {
		realOfflineBaseDir, err = resolveSafeMountDir(opts.OfflineBaseModelDir, "offline_base_model_dir")
		if err != nil {
			return TrainReport{}, err
		}
	}

	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	// Step 1: Load Cartridge and enforce strict ADR-001 clean-room eligibility.
	cart, err := cartridge.Load(opts.CartridgeDir)
	if err != nil {
		return TrainReport{}, fmt.Errorf("load cartridge: %w", err)
	}
	if !cart.Manifest.Provenance.CleanRoom ||
		!cart.Manifest.Provenance.Trainable ||
		!provenance.IsPermissiveOpenLicense(cart.Manifest.Provenance.SourceLicense) ||
		!provenance.IsPermissiveOpenLicense(cart.Manifest.Metadata.License) {
		return TrainReport{}, fmt.Errorf(
			"%w: cartridge %q is not clean-room trainable (clean_room=%v trainable=%v source_license=%q metadata_license=%q)",
			ErrCleanRoomViolation,
			cart.Name(),
			cart.Manifest.Provenance.CleanRoom,
			cart.Manifest.Provenance.Trainable,
			cart.Manifest.Provenance.SourceLicense,
			cart.Manifest.Metadata.License,
		)
	}

	adapterStem, adapterFile, err := resolveAdapterName(cart.Name(), opts.AdapterName)
	if err != nil {
		return TrainReport{}, err
	}
	adapterRelPath := "adapters/" + adapterFile
	adapterAbsPath := filepath.Join(cart.Dir, "adapters", adapterFile)

	// Fail fast before launching a GPU container if <cart.Dir>/adapters already
	// exists as a symlink or non-directory file.
	if err := preflightCheckAdaptersDir(cart.Dir, adapterFile); err != nil {
		return TrainReport{}, err
	}

	// Enforce strict indirect-training / evaluator-model isolation when `--promote`
	// is requested: paid first-party APIs, non-cleared OpenRouter models, and CLI
	// subagents can never serve as the A/B promotion gate for a LoRA adapter.
	if opts.Promote {
		if evalProv := strings.TrimSpace(opts.EvalProviderID); evalProv != "" && !strings.EqualFold(evalProv, "auto") {
			if pRec, pErr := opts.Store.GetProvider(ctx, evalProv); pErr == nil {
				if pRec.TOSClass == provenance.TOSProprietary || pRec.Kind != provenance.KindLocal {
					if opts.Evaluator == nil {
						return TrainReport{}, fmt.Errorf(
							"%w: promotion evaluator provider %q (%s / %s) is not training-judge-eligible",
							ErrCleanRoomViolation, evalProv, pRec.Kind, pRec.TOSClass,
						)
					}
				}
			}
		}
		if opts.Evaluator != nil {
			if vErr := opts.Evaluator.ValidateTrainingPromotionTarget(ctx, cart, opts.EvalProviderID, opts.EvalModel); vErr != nil {
				return TrainReport{}, fmt.Errorf("%w: %v", ErrCleanRoomViolation, vErr)
			}
		}
	}

	// Step 2: Resolve base_socket in clean-room sockets registry and verify license.
	sockets := opts.Sockets
	if sockets == nil {
		sockets = DefaultSocketsConfig()
	}
	sock, err := sockets.Lookup(cart.Manifest.Runtime.BaseSocket)
	if err != nil {
		return TrainReport{}, err
	}
	if !provenance.IsPermissiveOpenLicense(strings.TrimSpace(sock.License)) {
		return TrainReport{}, fmt.Errorf(
			"%w: base socket %q declares non-permissive license %q",
			ErrCleanRoomViolation, sock.ID, sock.License,
		)
	}
	if strings.TrimSpace(sock.HFRepo) == "" || len(sock.TargetModules) == 0 {
		return TrainReport{}, fmt.Errorf("forge: base socket %q is missing hf_repo or target_modules", sock.ID)
	}

	minRecords := opts.MinRecords
	if minRecords <= 0 {
		minRecords = DefaultMinTrainingRecords
	}
	epochs := opts.Epochs
	if epochs <= 0 {
		epochs = DefaultForgeEpochs
	}
	loraRank := opts.LoRARank
	if loraRank <= 0 {
		loraRank = sock.DefaultLoRARank
	}
	loraAlpha := opts.LoRAAlpha
	if loraAlpha <= 0 {
		loraAlpha = sock.DefaultLoRAAlpha
	}
	maxSeqLen := opts.MaxSeqLen
	if maxSeqLen <= 0 {
		maxSeqLen = sock.DefaultMaxSeqLen
	}
	if loraRank <= 0 || loraAlpha <= 0 || maxSeqLen < 512 {
		return TrainReport{}, fmt.Errorf(
			"forge: invalid effective hyperparameters (rank=%d alpha=%d max_seq_len=%d)",
			loraRank, loraAlpha, maxSeqLen,
		)
	}

	// Step 3: Export fresh clean-room ChatML training dataset into an isolated
	// 0700 temp workspace and re-verify attestation.json + SHA-256 on disk.
	workRoot, err := os.MkdirTemp("", "galt-train-work-*")
	if err != nil {
		return TrainReport{}, fmt.Errorf("create forge temp workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workRoot) }()

	rootPerm := os.FileMode(0o700)
	if os.Getuid() == 0 {
		rootPerm = 0o755
	}
	if err := os.Chmod(workRoot, rootPerm); err != nil {
		return TrainReport{}, fmt.Errorf("chmod forge temp workspace: %w", err)
	}

	datasetDir := filepath.Join(workRoot, "dataset")
	outputDir := filepath.Join(workRoot, "output")
	subPerm := os.FileMode(0o700)
	if os.Getuid() == 0 {
		subPerm = 0o777
	}
	if err := os.MkdirAll(datasetDir, subPerm); err != nil {
		return TrainReport{}, fmt.Errorf("create temp dataset dir: %w", err)
	}
	if err := os.MkdirAll(outputDir, subPerm); err != nil {
		return TrainReport{}, fmt.Errorf("create temp output dir: %w", err)
	}

	realDatasetDir, err := resolveSafeMountDir(datasetDir, "dataset_dir")
	if err != nil {
		return TrainReport{}, err
	}
	realOutputDir, err := resolveSafeMountDir(outputDir, "output_dir")
	if err != nil {
		return TrainReport{}, err
	}

	exportedAtt, err := ExportTrainingDataset(ctx, ExportOptions{
		Store:          opts.Store,
		OutDir:         realDatasetDir,
		Format:         FormatChatML,
		CapabilityTag:  cart.CapabilityTag(),
		CartridgeDirs:  []string{cart.Dir},
		IncludeRecipes: true,
		NowFunc:        nowFn,
	})
	if err != nil {
		return TrainReport{}, fmt.Errorf("export clean-room dataset: %w", err)
	}

	diskAtt, err := verifyExportedDatasetAttestation(realDatasetDir, exportedAtt.DatasetSHA256)
	if err != nil {
		return TrainReport{}, err
	}
	if diskAtt.RecordCount < minRecords {
		return TrainReport{}, fmt.Errorf(
			"%w: capability %q exported %d clean-room record(s), need at least %d",
			ErrInsufficientTrainingData, cart.CapabilityTag(), diskAtt.RecordCount, minRecords,
		)
	}

	// Step 4: Construct hardened OCI GPU ContainerArgs.
	containerName := newForgeContainerName()
	containerBaseModel := sock.HFRepo
	if realOfflineBaseDir != "" {
		containerBaseModel = "/models/base"
	}

	learningRate := ociTrainer.cfg.LearningRate
	if learningRate <= 0 {
		learningRate = DefaultForgeLearningRate
	}

	containerArgs := buildForgeContainerArgs(forgeArgParams{
		runtimeName:         runtimeName,
		containerName:       containerName,
		image:               forgeImage,
		allowImagePull:      ociTrainer.cfg.AllowImagePull,
		pidsLimit:           ociTrainer.cfg.PIDsLimit,
		datasetDir:          realDatasetDir,
		outputDir:           realOutputDir,
		offlineBaseModelDir: realOfflineBaseDir,
		containerBaseModel:  containerBaseModel,
		adapterStem:         adapterStem,
		loraRank:            loraRank,
		loraAlpha:           loraAlpha,
		maxSeqLen:           maxSeqLen,
		epochs:              epochs,
		learningRate:        learningRate,
		targetModules:       sock.TargetModules,
	})

	report := TrainReport{
		CartridgeName:    cart.Name(),
		CapabilityTag:    cart.CapabilityTag(),
		BaseSocket:       sock.ID,
		HFRepo:           sock.HFRepo,
		Attestation:      diskAtt,
		ContainerRuntime: runtimeName,
		ForgeImage:       forgeImage,
		ContainerArgs:    append([]string(nil), containerArgs...),
		AdapterRelPath:   adapterRelPath,
		AdapterAbsPath:   adapterAbsPath,
		DryRun:           opts.DryRun,
	}

	if opts.DryRun {
		report.PromotionNotes = "dry-run completed; GPU container not invoked and cartridge.yaml unchanged"
		return report, nil
	}

	// Step 5: Execute QLoRA container, validate binary GGUF v2/v3 header with
	// O_NOFOLLOW, compute SHA-256, and atomically install into <cart.Dir>/adapters/.
	backend := opts.Backend
	if backend == nil {
		backend = ociTrainer
	}

	trainReq := ContainerTrainRequest{
		Runtime:             runtimeName,
		ContainerName:       containerName,
		Image:               forgeImage,
		Args:                append([]string(nil), containerArgs...),
		DatasetDir:          realDatasetDir,
		OutputDir:           realOutputDir,
		OfflineBaseModelDir: realOfflineBaseDir,
		AdapterFileName:     adapterFile,
		AdapterStem:         adapterStem,
		BaseModel:           containerBaseModel,
		LoRARank:            loraRank,
		LoRAAlpha:           loraAlpha,
		MaxSeqLen:           maxSeqLen,
		Epochs:              epochs,
		LearningRate:        learningRate,
		TargetModules:       append([]string(nil), sock.TargetModules...),
	}
	if err := backend.RunForgeContainer(ctx, trainReq); err != nil {
		return report, err
	}

	producedGGUF := filepath.Join(realOutputDir, adapterFile)
	installedAbsPath, adapterSHA256, ggufHdr, err := installValidatedAdapterNoFollow(cart.Dir, adapterFile, producedGGUF)
	if err != nil {
		return report, err
	}
	report.AdapterAbsPath = installedAbsPath
	report.AdapterSHA256 = adapterSHA256
	report.AdapterGGUFHeader = ggufHdr

	if !opts.Promote {
		report.Promoted = false
		report.PromotionNotes = "adapter validated and installed; promotion gate not requested"
		return report, nil
	}

	// Step 6: Automated Benchmark Promotion Gate (Verification Over Vibes).
	//
	// Arm A: Run Evaluator.RunSuite on the soft Cartridge (CompareBaseline: true)
	// with runtime.mode="soft" and runtime.adapter_gguf pointing to the installed
	// file so SyncCartridgeLoRA actively zeroes all LoRA slots (scale=0.0) on
	// local llama-server backends during both soft and baseline control runs.
	softCart := cloneCartridge(cart)
	softCart.Manifest.Runtime.Mode = cartridge.ModeSoft
	softCart.Manifest.Runtime.AdapterGGUF = adapterRelPath

	softSuiteReport, err := opts.Evaluator.RunSuite(ctx, eval.RunOptions{
		Cartridge:          softCart,
		ProviderID:         opts.EvalProviderID,
		Model:              opts.EvalModel,
		SandboxOverride:    opts.EvalSandbox,
		CompareBaseline:    true,
		RequireLiveAdapter: true,
		UpdateManifest:     false,
	})
	if err != nil {
		if errors.Is(err, providers.ErrAdaptersUnsupported) || strings.Contains(err.Error(), "/lora-adapters") {
			report.Promoted = false
			report.PromotionNotes = err.Error()
			return report, fmt.Errorf("%w: %w", ErrPromotionRejected, err)
		}
		return report, fmt.Errorf("promotion gate soft/baseline evaluation failed: %w", err)
	}

	// Arm B: Run Evaluator.RunSuite on an in-memory adapter copy of the Cartridge
	// (Mode="adapter", AdapterGGUF="adapters/"+adapterFile, CompareBaseline: false)
	// which activates scale=1.0 on the new LoRA slot.
	adapterCart := cloneCartridge(cart)
	adapterCart.Manifest.Runtime.Mode = cartridge.ModeAdapter
	adapterCart.Manifest.Runtime.AdapterGGUF = adapterRelPath
	if _, hasGGUF, err := adapterCart.AdapterGGUFPath(); err != nil || !hasGGUF {
		return report, fmt.Errorf("verify in-memory adapter cartridge before promotion eval: %w", err)
	}

	adapterSuiteReport, err := opts.Evaluator.RunSuite(ctx, eval.RunOptions{
		Cartridge:          adapterCart,
		ProviderID:         opts.EvalProviderID,
		Model:              opts.EvalModel,
		SandboxOverride:    opts.EvalSandbox,
		CompareBaseline:    false,
		RequireLiveAdapter: true,
		UpdateManifest:     false,
	})
	if err != nil {
		if errors.Is(err, providers.ErrAdaptersUnsupported) || strings.Contains(err.Error(), "/lora-adapters") {
			report.Promoted = false
			report.PromotionNotes = err.Error()
			return report, fmt.Errorf("%w: %w", ErrPromotionRejected, err)
		}
		return report, fmt.Errorf("promotion gate adapter evaluation failed: %w", err)
	}

	combinedReport := mergePromotionEvalReports(softSuiteReport, adapterSuiteReport)
	report.EvalReport = &combinedReport

	gateOK, gateReason := checkPromotionGate(softSuiteReport, adapterSuiteReport)
	if !gateOK {
		report.Promoted = false
		report.PromotionNotes = gateReason
		return report, fmt.Errorf("%w: %s", ErrPromotionRejected, gateReason)
	}

	manifestPath := strings.TrimSpace(cart.ManifestPath)
	if manifestPath == "" {
		manifestPath = filepath.Join(cart.Dir, cartridge.ManifestFileName)
	}
	if err := PromoteManifestToAdapter(manifestPath, adapterRelPath, combinedReport.EvalRun); err != nil {
		return report, fmt.Errorf("promote cartridge manifest: %w", err)
	}

	report.Promoted = true
	report.PromotionNotes = gateReason
	return report, nil
}

type forgeArgParams struct {
	runtimeName         string
	containerName       string
	image               string
	allowImagePull      bool
	pidsLimit           int
	datasetDir          string
	outputDir           string
	offlineBaseModelDir string
	containerBaseModel  string
	adapterStem         string
	loraRank            int
	loraAlpha           int
	maxSeqLen           int
	epochs              int
	learningRate        float64
	targetModules       []string
}

func buildForgeContainerArgs(p forgeArgParams) []string {
	pids := p.pidsLimit
	if pids <= 0 {
		pids = defaultForgePIDsLimit
	}

	args := []string{
		"run",
		"--rm",
		"--name", p.containerName,
	}

	if p.runtimeName == "podman" {
		args = append(args, "--device", "nvidia.com/gpu=all")
	} else {
		args = append(args, "--gpus", "all")
	}

	if p.offlineBaseModelDir != "" {
		args = append(args, "--network=none")
	}

	args = append(args,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		fmt.Sprintf("--pids-limit=%d", pids),
	)
	if !p.allowImagePull {
		args = append(args, "--pull=never")
	}

	uid := os.Getuid()
	gid := os.Getgid()
	if p.runtimeName == "podman" {
		if uid > 0 {
			args = append(args, "--userns=keep-id")
		} else {
			args = append(args, "--user", "1000:1000")
		}
	} else {
		if uid > 0 {
			args = append(args, "--user", strconv.Itoa(uid)+":"+strconv.Itoa(gid))
		} else {
			args = append(args, "--user", "1000:1000")
		}
	}

	args = append(args,
		"--workdir", "/workspace",
		"-v", p.datasetDir+":/input/dataset:ro",
		"-v", p.outputDir+":/output:rw",
	)
	if p.offlineBaseModelDir != "" {
		args = append(args,
			"-v", p.offlineBaseModelDir+":/models/base:ro",
			"-e", "HF_HUB_OFFLINE=1",
			"-e", "TRANSFORMERS_OFFLINE=1",
		)
	}

	args = append(args,
		"--tmpfs", "/tmp:rw,exec,nosuid,size=2g",
		"-e", "HOME=/tmp",
		"-e", "TMPDIR=/tmp",
		"-e", "HF_HOME=/tmp/hf_home",
		"-e", "PYTHONDONTWRITEBYTECODE=1",
		p.image,
		"--dataset-dir", "/input/dataset",
		"--base-model", p.containerBaseModel,
		"--output-dir", "/output",
		"--adapter-name", p.adapterStem,
		"--lora-rank", strconv.Itoa(p.loraRank),
		"--lora-alpha", strconv.Itoa(p.loraAlpha),
		"--max-seq-len", strconv.Itoa(p.maxSeqLen),
		"--epochs", strconv.Itoa(p.epochs),
		"--learning-rate", strconv.FormatFloat(p.learningRate, 'g', -1, 64),
		"--target-modules", strings.Join(p.targetModules, ","),
	)
	return args
}

func normalizeForgeRuntime(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return DefaultForgeRuntime, nil
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("forge: invalid container runtime %q", raw)
	}
	switch trimmed {
	case "docker", "podman":
		return trimmed, nil
	default:
		return "", fmt.Errorf("forge: unsupported container runtime %q (expected \"docker\" or \"podman\")", raw)
	}
}

func validateImageRefSyntax(image string) error {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" || trimmed != image || strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return fmt.Errorf("%w: invalid image reference %q", ErrForgeImageNotAllowed, image)
	}
	return nil
}

func resolveSafeMountDir(rawPath, fieldName string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("forge: %s is required", fieldName)
	}
	if strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, ":,\x00\r\n") {
		return "", fmt.Errorf("forge: %s %q contains unsafe OCI mount characters", fieldName, rawPath)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("forge: resolve %s %q: %w", fieldName, rawPath, err)
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("forge: eval symlinks for %s %q: %w", fieldName, rawPath, err)
	}
	if strings.HasPrefix(realPath, "-") || strings.ContainsAny(realPath, ":,\x00\r\n") {
		return "", fmt.Errorf("forge: resolved %s %q contains unsafe OCI mount characters", fieldName, realPath)
	}
	fi, err := os.Stat(realPath)
	if err != nil {
		return "", fmt.Errorf("forge: stat %s %q: %w", fieldName, realPath, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("forge: %s %q is not a directory", fieldName, realPath)
	}
	return realPath, nil
}

func resolveAdapterName(cartridgeName, rawAdapterName string) (stem string, fileName string, err error) {
	candidate := strings.TrimSpace(rawAdapterName)
	if candidate == "" {
		candidate = strings.TrimSpace(cartridgeName) + "-lora.gguf"
	}
	if strings.ContainsRune(candidate, '\x00') ||
		strings.ContainsAny(candidate, `/\`) ||
		filepath.Base(candidate) != candidate ||
		candidate == "." ||
		candidate == ".." {
		return "", "", fmt.Errorf("%w: invalid adapter name %q", cartridge.ErrPathEscapesCartridge, rawAdapterName)
	}
	if len(candidate) >= 5 && strings.EqualFold(candidate[len(candidate)-5:], ".gguf") {
		stem = candidate[:len(candidate)-5]
	} else {
		stem = candidate
	}
	if !safeAdapterStemRe.MatchString(stem) {
		return "", "", fmt.Errorf("forge: invalid adapter name %q (must match %s)", rawAdapterName, safeAdapterStemRe.String())
	}
	return stem, stem + ".gguf", nil
}

func preflightCheckAdaptersDir(cartDir, adapterFile string) error {
	adaptersDir := filepath.Join(cartDir, "adapters")
	fi, err := os.Lstat(adaptersDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %q: %w", adaptersDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlinked adapters directory %q is not allowed", cartridge.ErrPathEscapesCartridge, adaptersDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("forge: %q exists and is not a directory", adaptersDir)
	}

	targetPath := filepath.Join(adaptersDir, adapterFile)
	if tfi, tErr := os.Lstat(targetPath); tErr == nil {
		if tfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlinked target adapter %q is not allowed", cartridge.ErrPathEscapesCartridge, targetPath)
		}
		if !tfi.Mode().IsRegular() {
			return fmt.Errorf("forge: target adapter %q exists and is not a regular file", targetPath)
		}
	}
	return nil
}

// verifyExportedDatasetAttestation re-reads attestation.json and chatml_train.jsonl
// from disk using O_NOFOLLOW, verifying ADR-001 clean-room flags, licenses, and
// exact SHA-256 byte integrity before any GPU container is constructed or launched.
func verifyExportedDatasetAttestation(datasetDir, expectedSHA256 string) (AttestationManifest, error) {
	attPath := filepath.Join(datasetDir, AttestationFileName)
	attFile, err := os.OpenFile(attPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return AttestationManifest{}, fmt.Errorf("open attestation.json: %w", err)
	}
	rawAtt, readErr := io.ReadAll(io.LimitReader(attFile, maxAttestationBytes+1))
	_ = attFile.Close()
	if readErr != nil {
		return AttestationManifest{}, fmt.Errorf("read attestation.json: %w", readErr)
	}
	if len(rawAtt) > maxAttestationBytes {
		return AttestationManifest{}, errors.New("forge: attestation.json exceeds size cap")
	}

	dec := json.NewDecoder(bytes.NewReader(rawAtt))
	dec.DisallowUnknownFields()
	var att AttestationManifest
	if err := dec.Decode(&att); err != nil {
		return AttestationManifest{}, fmt.Errorf("decode attestation.json: %w", err)
	}
	if !att.CleanRoomVerified {
		return AttestationManifest{}, fmt.Errorf("%w: attestation.json has clean_room_verified=false", ErrCleanRoomViolation)
	}
	if att.Format != FormatChatML {
		return AttestationManifest{}, fmt.Errorf("forge: unexpected attestation format %q (expected %q)", att.Format, FormatChatML)
	}
	for lic, count := range att.LicenseCounts {
		if count < 0 {
			return AttestationManifest{}, fmt.Errorf("%w: negative count for license %q", ErrCleanRoomViolation, lic)
		}
		if !provenance.IsPermissiveOpenLicense(lic) && strings.TrimSpace(lic) != provenance.LicenseUserAuthored {
			return AttestationManifest{}, fmt.Errorf("%w: disallowed license %q in attestation.json", ErrCleanRoomViolation, lic)
		}
	}

	dsName := strings.TrimSpace(att.DatasetFile)
	if dsName == "" || filepath.Base(dsName) != dsName || strings.ContainsAny(dsName, `/\`) || dsName == "." || dsName == ".." {
		return AttestationManifest{}, fmt.Errorf("%w: unsafe dataset_file %q in attestation.json", ErrCleanRoomViolation, att.DatasetFile)
	}

	dsPath := filepath.Join(datasetDir, dsName)
	dsFile, err := os.OpenFile(dsPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return AttestationManifest{}, fmt.Errorf("open attested dataset %q: %w", dsPath, err)
	}
	defer dsFile.Close()

	dsInfo, err := dsFile.Stat()
	if err != nil {
		return AttestationManifest{}, fmt.Errorf("stat attested dataset %q: %w", dsPath, err)
	}
	if !dsInfo.Mode().IsRegular() {
		return AttestationManifest{}, fmt.Errorf("%w: dataset %q is not a regular file", ErrCleanRoomViolation, dsPath)
	}

	h := sha256.New()
	nBytes, err := io.Copy(h, dsFile)
	if err != nil {
		return AttestationManifest{}, fmt.Errorf("hash attested dataset %q: %w", dsPath, err)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))

	if !strings.EqualFold(actualSHA, strings.TrimSpace(att.DatasetSHA256)) ||
		(expectedSHA256 != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(expectedSHA256))) {
		return AttestationManifest{}, fmt.Errorf(
			"%w: dataset SHA-256 mismatch (disk=%s attestation=%s)",
			ErrCleanRoomViolation, actualSHA, att.DatasetSHA256,
		)
	}
	if nBytes != att.DatasetBytes {
		return AttestationManifest{}, fmt.Errorf(
			"%w: dataset byte count mismatch (disk=%d attestation=%d)",
			ErrCleanRoomViolation, nBytes, att.DatasetBytes,
		)
	}

	return att, nil
}

// installValidatedAdapterNoFollow validates srcGGUFPath with cartridge.ValidateGGUFFile
// (O_NOFOLLOW), verifies <cartDir>/adapters is a real non-symlinked directory via
// kernel O_DIRECTORY|O_NOFOLLOW descriptors, copies and hashes the exact file
// bytes into an atomic sibling temp file, re-validates the GGUF v2/v3 header,
// and atomically renames it into <cartDir>/adapters/<adapterFile>.
func installValidatedAdapterNoFollow(
	cartDir string,
	adapterFile string,
	srcGGUFPath string,
) (installedAbsPath string, sha256Hex string, hdr cartridge.GGUFHeader, err error) {
	if _, err := cartridge.ValidateGGUFFile(srcGGUFPath); err != nil {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("validate produced GGUF output: %w", err)
	}

	if err := preflightCheckAdaptersDir(cartDir, adapterFile); err != nil {
		return "", "", cartridge.GGUFHeader{}, err
	}

	cartDirFD, err := syscall.Open(cartDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", "", cartridge.GGUFHeader{}, fmt.Errorf("%w: symlinked cartridge directory %q", cartridge.ErrPathEscapesCartridge, cartDir)
		}
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("open cartridge directory %q: %w", cartDir, err)
	}
	defer func() { _ = syscall.Close(cartDirFD) }()

	adaptersDir := filepath.Join(cartDir, "adapters")
	if _, statErr := os.Lstat(adaptersDir); errors.Is(statErr, os.ErrNotExist) {
		if mkErr := os.Mkdir(adaptersDir, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return "", "", cartridge.GGUFHeader{}, fmt.Errorf("create adapters directory %q: %w", adaptersDir, mkErr)
		}
	}

	// Verify adapters/ is not a raced symlink at the kernel VFS boundary.
	adaptersFD, err := syscall.Openat(cartDirFD, "adapters", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return "", "", cartridge.GGUFHeader{}, fmt.Errorf("%w: symlinked adapters directory %q is not allowed", cartridge.ErrPathEscapesCartridge, adaptersDir)
		}
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("open adapters directory %q: %w", adaptersDir, err)
	}
	defer func() { _ = syscall.Close(adaptersFD) }()

	srcFile, err := os.OpenFile(srcGGUFPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", "", cartridge.GGUFHeader{}, fmt.Errorf("%w: %w: symlinked GGUF output %q", cartridge.ErrInvalidGGUF, cartridge.ErrPathEscapesCartridge, srcGGUFPath)
		}
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("open produced GGUF %q: %w", srcGGUFPath, err)
	}
	defer srcFile.Close()

	srcInfo, err := srcFile.Stat()
	if err != nil {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("stat produced GGUF %q: %w", srcGGUFPath, err)
	}
	if !srcInfo.Mode().IsRegular() {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("%w: %q is not a regular file", cartridge.ErrInvalidGGUF, srcGGUFPath)
	}
	if srcInfo.Size() > maxGGUFAdapterBytes {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("forge: produced GGUF %q (%d bytes) exceeds 2 GiB cap", srcGGUFPath, srcInfo.Size())
	}

	tmpDst, err := os.CreateTemp(adaptersDir, "."+adapterFile+".tmp-*")
	if err != nil {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("create temp adapter in %q: %w", adaptersDir, err)
	}
	tmpDstPath := tmpDst.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpDstPath)
		}
	}()

	hasher := sha256.New()
	copied, copyErr := io.Copy(io.MultiWriter(tmpDst, hasher), io.LimitReader(srcFile, maxGGUFAdapterBytes+1))
	if copyErr != nil {
		_ = tmpDst.Close()
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("copy GGUF adapter: %w", copyErr)
	}
	if copied > maxGGUFAdapterBytes {
		_ = tmpDst.Close()
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("forge: produced GGUF %q exceeded 2 GiB cap during copy", srcGGUFPath)
	}
	if err := tmpDst.Chmod(0o644); err != nil {
		_ = tmpDst.Close()
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("chmod temp GGUF adapter: %w", err)
	}
	if err := tmpDst.Sync(); err != nil {
		_ = tmpDst.Close()
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("fsync temp GGUF adapter: %w", err)
	}
	if err := tmpDst.Close(); err != nil {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("close temp GGUF adapter: %w", err)
	}

	// Re-validate GGUF header on the exact bytes staged inside adapters/ before rename.
	stagedHdr, err := cartridge.ValidateGGUFFile(tmpDstPath)
	if err != nil {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("validate staged GGUF adapter: %w", err)
	}

	finalDstPath := filepath.Join(adaptersDir, adapterFile)
	if tfi, lErr := os.Lstat(finalDstPath); lErr == nil && tfi.Mode()&os.ModeSymlink != 0 {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("%w: refusing to replace symlink %q", cartridge.ErrPathEscapesCartridge, finalDstPath)
	}
	if err := os.Rename(tmpDstPath, finalDstPath); err != nil {
		return "", "", cartridge.GGUFHeader{}, fmt.Errorf("atomic rename GGUF adapter to %q: %w", finalDstPath, err)
	}
	cleanupTmp = false

	finalHdr, err := cartridge.ValidateGGUFFile(finalDstPath)
	if err != nil {
		return "", "", cartridge.GGUFHeader{}, err
	}
	_ = stagedHdr
	return finalDstPath, hex.EncodeToString(hasher.Sum(nil)), finalHdr, nil
}

func cloneCartridge(src *cartridge.Cartridge) *cartridge.Cartridge {
	cp := *src
	cp.Manifest.Metadata.Authors = append([]cartridge.Author(nil), src.Manifest.Metadata.Authors...)
	cp.Manifest.Runtime.PreferredLocalModels = append([]string(nil), src.Manifest.Runtime.PreferredLocalModels...)
	cp.Manifest.Verification.Commands = make([]cartridge.VerificationCommand, len(src.Manifest.Verification.Commands))
	for i, cmd := range src.Manifest.Verification.Commands {
		cmdCopy := cmd
		cmdCopy.Cmd = append([]string(nil), cmd.Cmd...)
		cp.Manifest.Verification.Commands[i] = cmdCopy
	}
	cp.SeedRecipes = append([]cartridge.SeedRecipe(nil), src.SeedRecipes...)
	return &cp
}

func mergePromotionEvalReports(softReport, adapterReport eval.SuiteReport) eval.SuiteReport {
	merged := adapterReport
	merged.BaselineCases = append([]eval.CaseOutcome(nil), softReport.BaselineCases...)
	merged.EvalRun.CompareBaseline = softReport.EvalRun.CompareBaseline
	merged.EvalRun.BaselinePassed = softReport.EvalRun.BaselinePassed
	merged.EvalRun.BaselinePassRate = softReport.EvalRun.BaselinePassRate
	merged.EvalRun.BaselineTokens = softReport.EvalRun.BaselineTokens
	if softReport.EvalRun.CompareBaseline && softReport.EvalRun.BaselineTokens > 0 {
		merged.EvalRun.AvgTokensSavedPct = (float64(softReport.EvalRun.BaselineTokens-adapterReport.EvalRun.CartridgeTokens) /
			float64(softReport.EvalRun.BaselineTokens)) * 100.0
	}
	return merged
}

func checkPromotionGate(softReport, adapterReport eval.SuiteReport) (passed bool, notes string) {
	if adapterReport.EvalRun.TotalCases <= 0 || len(adapterReport.CartridgeCases) == 0 {
		return false, "adapter evaluation suite executed zero cases"
	}

	adapterPassed := make(map[string]bool, len(adapterReport.CartridgeCases))
	for _, c := range adapterReport.CartridgeCases {
		adapterPassed[c.CaseID] = c.Passed
	}

	var regressions []string
	seenRegressed := make(map[string]struct{})
	for _, sc := range softReport.CartridgeCases {
		if sc.Passed && !adapterPassed[sc.CaseID] {
			seenRegressed[sc.CaseID] = struct{}{}
			regressions = append(regressions, fmt.Sprintf("%s (passed in soft mode, failed in adapter mode)", sc.CaseID))
		}
	}
	for _, bc := range softReport.BaselineCases {
		if bc.Passed && !adapterPassed[bc.CaseID] {
			if _, already := seenRegressed[bc.CaseID]; !already {
				seenRegressed[bc.CaseID] = struct{}{}
				regressions = append(regressions, fmt.Sprintf("%s (passed in baseline mode, failed in adapter mode)", bc.CaseID))
			}
		}
	}

	softPassRate := softReport.EvalRun.CartridgePassRate
	basePassRate := softReport.EvalRun.BaselinePassRate
	adapterPassRate := adapterReport.EvalRun.CartridgePassRate

	if len(regressions) > 0 {
		return false, fmt.Sprintf(
			"case regression(s): %s (adapter=%.1f%%, soft=%.1f%%, baseline=%.1f%%)",
			strings.Join(regressions, "; "),
			adapterPassRate*100, softPassRate*100, basePassRate*100,
		)
	}
	if adapterPassRate < softPassRate {
		return false, fmt.Sprintf(
			"adapter pass rate %.1f%% is below soft Cartridge pass rate %.1f%% (baseline=%.1f%%)",
			adapterPassRate*100, softPassRate*100, basePassRate*100,
		)
	}
	if adapterPassRate < basePassRate {
		return false, fmt.Sprintf(
			"adapter pass rate %.1f%% is below unadapted base socket pass rate %.1f%% (soft=%.1f%%)",
			adapterPassRate*100, basePassRate*100, softPassRate*100,
		)
	}

	return true, fmt.Sprintf(
		"promotion gate passed with zero regressions (adapter=%.1f%%, soft=%.1f%%, baseline=%.1f%%)",
		adapterPassRate*100, softPassRate*100, basePassRate*100,
	)
}

func newForgeContainerName() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("galt-train-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	return fmt.Sprintf("galt-train-%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
}

func forceRemoveSingleForgeContainer(runtimeBin, containerName string) {
	if strings.TrimSpace(containerName) == "" {
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(cleanupCtx, runtimeBin, "rm", "-f", containerName)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		err := cmd.Run()
		cancel()
		if err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func isProcessSignaled(ps *os.ProcessState) bool {
	if ps == nil {
		return true
	}
	ws, ok := ps.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled()
}

type tailBoundedBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newTailBoundedBuffer(maxBytes int) *tailBoundedBuffer {
	if maxBytes <= 0 {
		maxBytes = defaultForgeMaxOutputBytes
	}
	return &tailBoundedBuffer{max: maxBytes}
}

func (b *tailBoundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if origLen >= b.max {
		b.buf = append(b.buf[:0], p[origLen-b.max:]...)
		return origLen, nil
	}
	if len(b.buf)+origLen > b.max {
		drop := len(b.buf) + origLen - b.max
		copy(b.buf, b.buf[drop:])
		b.buf = b.buf[:len(b.buf)-drop]
	}
	b.buf = append(b.buf, p...)
	return origLen, nil
}

func (b *tailBoundedBuffer) SafeString() string {
	b.mu.Lock()
	raw := append([]byte(nil), b.buf...)
	b.mu.Unlock()

	for len(raw) > 0 && !utf8.Valid(raw) {
		raw = raw[1:]
	}
	return strings.ToValidUTF8(string(raw), "")
}

func compactLogExcerpt(s string, maxChars int) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || maxChars <= 0 {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= maxChars {
		return trimmed
	}
	return "..." + string(runes[len(runes)-maxChars:])
}
