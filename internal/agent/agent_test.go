package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

type scriptedCompleter struct {
	turns    []func(turn int, req providers.TurnRequest) (providers.TurnResponse, error)
	captured []providers.TurnRequest
}

func (s *scriptedCompleter) ID() string                    { return "insightforge_local" }
func (s *scriptedCompleter) Kind() provenance.ProviderKind { return provenance.KindLocal }
func (s *scriptedCompleter) TOSClass() provenance.TOSClass { return provenance.TOSOpenPermissive }
func (s *scriptedCompleter) DefaultModel() string          { return "qwen3.8:27b" }

func (s *scriptedCompleter) CompleteTurn(_ context.Context, req providers.TurnRequest) (providers.TurnResponse, error) {
	idx := len(s.captured)
	// Deep-copy messages and tools JSON so assertions verify exact wire bytes sent per turn.
	rawReq, _ := json.Marshal(struct {
		Messages []providers.Message `json:"messages"`
		Tools    []providers.ToolDef `json:"tools"`
	}{Messages: req.Messages, Tools: req.Tools})
	var cloned struct {
		Messages []providers.Message `json:"messages"`
		Tools    []providers.ToolDef `json:"tools"`
	}
	_ = json.Unmarshal(rawReq, &cloned)
	reqCopy := req
	reqCopy.Messages = cloned.Messages
	reqCopy.Tools = cloned.Tools
	s.captured = append(s.captured, reqCopy)

	if idx >= len(s.turns) {
		return providers.TurnResponse{}, errors.New("unexpected extra turn")
	}
	return s.turns[idx](idx+1, req)
}

type mockExternalMCP struct {
	called bool
}

func (m *mockExternalMCP) ToolDefs() []providers.ToolDef {
	return []providers.ToolDef{{
		Type: "function",
		Function: providers.ToolFunctionDef{
			Name:        "net_cidr",
			Description: "Calculate subnet mask",
			// Intentionally unsorted keys to verify KV-cache canonicalization!
			Parameters: json.RawMessage(`{"type":"object","properties":{"cidr":{"type":"string"}},"required":["cidr"]}`),
		},
	}}
}

func (m *mockExternalMCP) HasTool(name string) bool { return name == "net_cidr" }

func (m *mockExternalMCP) CallTool(_ context.Context, name string, _ string) (string, error) {
	if name == "net_cidr" {
		m.called = true
		return "10.20.30.0/22 -> 1022 hosts", nil
	}
	return "", errors.New("unknown tool")
}

type mockVisionDigester struct {
	respByMode map[string]providers.VisionDigestResponse
}

func (mv *mockVisionDigester) DigestImage(_ context.Context, req providers.VisionDigestRequest) (providers.VisionDigestResponse, error) {
	if r, ok := mv.respByMode[req.Mode]; ok {
		r.Routing = providers.EnforceVisionRoutingPolicy(r, req.RedactPII)
		return r, nil
	}
	return providers.VisionDigestResponse{}, errors.New("unexpected vision mode")
}

func TestWorkspaceToolsContainmentAndEdits(t *testing.T) {
	workDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outsideFile, []byte("top-secret"), 0o600)
	_ = os.WriteFile(filepath.Join(workDir, "hello.go"), []byte("package demo\n\nfunc Greet() string {\n\treturn \"hi\"\n}\n"), 0o644)
	_ = os.Symlink(outsideFile, filepath.Join(workDir, "escape_link.txt"))

	ws, err := agent.NewWorkspaceTools(workDir, false)
	if err != nil {
		t.Fatalf("NewWorkspaceTools: %v", err)
	}

	// Reject "../" traversal and escaping symlink on both read_file and edit_file.
	for _, badArgs := range []string{
		`{"path":"../secret.txt"}`,
		`{"path":"/etc/passwd"}`,
		`{"path":"escape_link.txt"}`,
	} {
		if _, err := ws.Call(context.Background(), "read_file", badArgs); !errors.Is(err, agent.ErrPathEscape) {
			t.Fatalf("read_file(%s) expected ErrPathEscape, got %v", badArgs, err)
		}
		if _, err := ws.Call(context.Background(), "edit_file", `{"path":"../evil.go","old_text":"","new_text":"x","create_if_missing":true}`); !errors.Is(err, agent.ErrPathEscape) {
			t.Fatalf("edit_file escape expected ErrPathEscape, got %v", err)
		}
	}

	// Search + Read + Unique Edit + Create new file.
	matches, err := ws.Call(context.Background(), "search_text", `{"pattern":"Greet"}`)
	if err != nil || !strings.Contains(matches, "hello.go:3:") {
		t.Fatalf("search_text failed: %q (%v)", matches, err)
	}
	if _, err := ws.Call(context.Background(), "edit_file", `{"path":"hello.go","old_text":"return \"hi\"","new_text":"return \"hello galt\""}`); err != nil {
		t.Fatalf("edit_file replace: %v", err)
	}
	readOut, err := ws.Call(context.Background(), "read_file", `{"path":"hello.go"}`)
	if err != nil || !strings.Contains(readOut, "hello galt") {
		t.Fatalf("read_file after edit: %q (%v)", readOut, err)
	}

	// Creating a brand-new file via edit_file with old_text="" MUST succeed even when
	// optional create_if_missing is omitted (or passed as string "true"), and write_file
	// MUST create nested directories while still rejecting "../" escapes.
	if _, err := ws.Call(context.Background(), "edit_file", `{"path":"roles/common/tasks/main.yml","old_text":"","new_text":"- name: Ping\n  ansible.builtin.ping:\n"}`); err != nil {
		t.Fatalf("edit_file create without create_if_missing failed: %v", err)
	}
	if _, err := ws.Call(context.Background(), "write_file", `{"path":"playbooks/site.yml","content":"- hosts: all\n"}`); err != nil {
		t.Fatalf("write_file create failed: %v", err)
	}
	if _, err := ws.Call(context.Background(), "write_file", `{"path":"../evil_write.yml","content":"nope"}`); !errors.Is(err, agent.ErrPathEscape) {
		t.Fatalf("write_file escape expected ErrPathEscape, got %v", err)
	}
	if _, err := ws.Call(context.Background(), "edit_file", `{"path":"missing_typo.go","old_text":"non-empty","new_text":"x"}`); err == nil {
		t.Fatal("expected edit_file with non-empty old_text on missing file to error")
	}

	// Verify read_file -> edit_file round-trip when a workspace file contains the operator's host homeDir
	// (read_file scrubs /home/<user>/ -> ~/ for privacy; edit_file must seamlessly match ~/ against disk).
	if homeDir, hErr := os.UserHomeDir(); hErr == nil && strings.HasPrefix(homeDir, "/home/") {
		cfgWithHome := "key_file: " + homeDir + "/project/.vagrant/private_key\ntimeout: 10\n"
		_ = os.WriteFile(filepath.Join(workDir, "hosts.yml"), []byte(cfgWithHome), 0o644)
		scrubbedView, rErr := ws.Call(context.Background(), "read_file", `{"path":"hosts.yml"}`)
		if rErr != nil || strings.Contains(scrubbedView, homeDir) || !strings.Contains(scrubbedView, "~/project/.vagrant/private_key") {
			t.Fatalf("expected read_file to scrub host homeDir to ~/, got: %q (err=%v)", scrubbedView, rErr)
		}
		editArgs, _ := json.Marshal(map[string]string{
			"path":     "hosts.yml",
			"old_text": "key_file: ~/project/.vagrant/private_key\ntimeout: 10",
			"new_text": "key_file: ~/project/.vagrant/private_key\ntimeout: 30",
		})
		if _, eErr := ws.Call(context.Background(), "edit_file", string(editArgs)); eErr != nil {
			t.Fatalf("expected edit_file to match ~/ from scrubbed read_file against host homeDir on disk, got: %v", eErr)
		}
		diskAfter, _ := os.ReadFile(filepath.Join(workDir, "hosts.yml"))
		if !strings.Contains(string(diskAfter), homeDir+"/project/.vagrant/private_key") || !strings.Contains(string(diskAfter), "timeout: 30") {
			t.Fatalf("unexpected hosts.yml on disk after ~/ round-trip edit:\n%s", string(diskAfter))
		}
	}
}

func TestAgentLoopKVCachePrefixThinkStrippingAndTurn2VisionEviction(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "handler.go"), []byte("package ui\n\nvar Padding = 4\n"), 0o644)

	extMCP := &mockExternalMCP{}
	digester := &mockVisionDigester{
		respByMode: map[string]providers.VisionDigestResponse{
			"ui_bug": {
				Model:        "qwen3.5:9b",
				Category:     "ui_layout_or_visual",
				ContainsPII:  false,
				ContextBlock: "[Digest] Padding=4 clips navbar at 768px",
			},
			"pii_doc": {
				Model:        "qwen3.5:9b",
				Category:     "document_or_form",
				ContainsPII:  true,
				ContextBlock: "[Digest Redacted] Patient ID: [REDACTED]",
			},
		},
	}

	sc := &scriptedCompleter{
		turns: []func(turn int, req providers.TurnRequest) (providers.TurnResponse, error){
			// Turn 1: sees raw UI screenshot (NOT the PII image!), emits <think> + read_file + edit_file + net_cidr.
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Text:             "",
					ReasoningContent: "Let me inspect handler.go and fix Padding",
					Model:            "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{
						{ID: "c1", Type: "function", Function: providers.ToolCallFunction{Name: "read_file", Arguments: `{"path":"handler.go"}`}},
						{ID: "c2", Type: "function", Function: providers.ToolCallFunction{Name: "edit_file", Arguments: `{"path":"handler.go","old_text":"var Padding = 4","new_text":"var Padding = 16"}`}},
						{ID: "c3", Type: "function", Function: providers.ToolCallFunction{Name: "net_cidr", Arguments: `{"cidr":"10.20.30.0/22"}`}},
					},
					Usage: providers.TokenUsage{PromptTokens: 1600, OutputTokens: 60, CachedTokens: 200},
				}, nil
			},
			// Turn 2: raw UI image MUST be evicted to text digest, <think> stripped, prefix identical!
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Text:  "Updated Padding to 16 and verified subnet.",
					Model: "qwen3.8:27b",
					Usage: providers.TokenUsage{PromptTokens: 420, OutputTokens: 20, CachedTokens: 350},
				}, nil
			},
		},
	}

	res, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:      sc,
		VisionDigester: digester,
		SystemPrompt:   "You are an idiomatic Go UI specialist.",
		InitialUserMsg: "Fix the navbar padding bug.",
		Images: []agent.ImageAttachment{
			{Label: "ui-shot", ImageDataURI: "data:image/png;base64,RAW_UI_PIXELS", Mode: "ui_bug"},
			{Label: "id-card", ImageDataURI: "data:image/png;base64,SECRET_PII_PIXELS", Mode: "pii_doc"},
		},
		WorkDir:       workDir,
		ExternalTools: extMCP,
	})
	if err != nil {
		t.Fatalf("RunLoop failed: %v", err)
	}

	if !extMCP.called || len(res.ModifiedFiles) != 1 || res.ModifiedFiles[0] != "handler.go" {
		t.Fatalf("unexpected tool execution or modified files: %+v", res)
	}
	if res.TotalUsage.PromptTokens != 2020 || res.TotalUsage.CachedTokens != 550 {
		t.Fatalf("unexpected aggregated usage: %+v", res.TotalUsage)
	}

	// Verify Turn 1 vs Turn 2 KV-cache and Vision Containment invariants!
	t1 := sc.captured[0]
	t2 := sc.captured[1]

	// 1. Secret PII raw pixels NEVER appeared even on Turn 1!
	t1Wire, _ := json.Marshal(t1.Messages)
	if strings.Contains(string(t1Wire), "SECRET_PII_PIXELS") {
		t.Fatal("CRITICAL PII LEAK: raw PII pixels entered Turn 1 message!")
	}
	// 2. UI layout raw pixels WERE present on Turn 1, and EVICTED on Turn 2!
	if !strings.Contains(string(t1Wire), "RAW_UI_PIXELS") {
		t.Fatal("expected Turn 1 to receive RAW_UI_PIXELS for visual_fidelity_turn1_then_evict")
	}
	t2Wire, _ := json.Marshal(t2.Messages)
	if strings.Contains(string(t2Wire), "RAW_UI_PIXELS") {
		t.Fatal("Turn-2 eviction failed: RAW_UI_PIXELS still present in Turn 2 history!")
	}
	if !strings.Contains(string(t2Wire), "[Digest] Padding=4 clips navbar at 768px") {
		t.Fatal("expected evicted local vision digest context_block in Turn 2 history")
	}

	// 3. System prompt + canonical sorted tool schema bytes on Turn 1 == Turn 2 bit-for-bit!
	tools1, _ := json.Marshal(t1.Tools)
	tools2, _ := json.Marshal(t2.Tools)
	if string(tools1) != string(tools2) || t1.Messages[0].Content != t2.Messages[0].Content {
		t.Fatal("KV-cache prefix mutated between Turn 1 and Turn 2")
	}

	// 4. ReasoningContent ("Let me inspect handler.go...") was stripped from Turn 2 history!
	if strings.Contains(string(t2Wire), "Let me inspect handler.go") {
		t.Fatal("prior reasoning trace leaked into Turn 2 message history")
	}
}

func TestAgentLoopCompactionBudgetAndResidualThinkStripping(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	bigContent := "package big\n" + strings.Repeat("// verbose line of source context for compaction testing\n", 140)
	_ = os.WriteFile(filepath.Join(workDir, "big.go"), []byte(bigContent), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "small.go"), []byte("package big\n\nconst Version = 1\n"), 0o644)

	sc := &scriptedCompleter{
		turns: []func(turn int, req providers.TurnRequest) (providers.TurnResponse, error){
			// Turn 1: inline <think> inside Text (not pre-split into ReasoningContent!) + read big.go.
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Text:  "<think>inline scratchpad must be stripped</think>Reading big.go first.",
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{
						{ID: "call_big", Type: "function", Function: providers.ToolCallFunction{Name: "read_file", Arguments: `{"path":"big.go"}`}},
					},
					Usage: providers.TokenUsage{PromptTokens: 300, OutputTokens: 30},
				}, nil
			},
			// Turn 2: read small.go (now big.go becomes an older turn tool result eligible for compaction!).
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Text:  "<think>second scratchpad</think>Checking small.go.",
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{
						{ID: "call_small", Type: "function", Function: providers.ToolCallFunction{Name: "read_file", Arguments: `{"path":"small.go"}`}},
					},
					Usage: providers.TokenUsage{PromptTokens: 2500, OutputTokens: 25},
				}, nil
			},
			// Turn 3: final answer (Turn 1's big.go tool output must have been compacted before Turn 3!).
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Text:  "<think>final scratchpad</think>Inspection complete.",
					Model: "qwen3.8:27b",
					Usage: providers.TokenUsage{PromptTokens: 500, OutputTokens: 15},
				}, nil
			},
		},
	}

	res, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:              sc,
		SystemPrompt:           "Static system prefix.",
		InitialUserMsg:         "Inspect big.go and small.go.",
		WorkDir:                workDir,
		CompactionBudgetTokens: 900, // Tight ceiling forcing compaction once big.go + small.go accumulate
	})
	if err != nil {
		t.Fatalf("RunLoop failed: %v", err)
	}
	if res.Compactions == 0 {
		t.Fatalf("expected Compactions >= 1 under 900-token budget, got 0")
	}
	if res.FinalText != "Inspection complete." {
		t.Fatalf("FinalText retained <think> block: %q", res.FinalText)
	}

	t3 := sc.captured[2]
	t3Wire, _ := json.Marshal(t3.Messages)
	if strings.Contains(string(t3Wire), "inline scratchpad") || strings.Contains(string(t3Wire), "second scratchpad") {
		t.Fatalf("residual inline <think> leaked into Turn 3 history:\n%s", string(t3Wire))
	}
	if !strings.Contains(string(t3Wire), "[compacted tool output (read_file,") && len(t3.Messages) > 4 {
		t.Fatalf("expected older big.go tool output to be compacted on Turn 3:\n%s", string(t3Wire))
	}
	if t3.Messages[0].Content != "Static system prefix." {
		t.Fatalf("system prefix mutated during compaction: %q", t3.Messages[0].Content)
	}
}

func TestShadowOverlayDeletionsListSearchReadAndCheckpointUndo(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	otherWorkDir := t.TempDir()
	cpDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(workDir, "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, ".vagrant", "machines", "cp1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".vagrant", "machines", "cp1", "private_key"), []byte("SECRET_KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "keep.go"), []byte("package demo\n\nconst Keep = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "old", "obsolete.go"), []byte("package old\n\nconst OBSOLETE_SENTINEL = true\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// >100 KiB single-line file to verify increased bufio.Scanner buffer in search_text.
	longLine := "prefix_" + strings.Repeat("x", 110*1024) + "_LONG_LINE_TARGET\n"
	if err := os.WriteFile(filepath.Join(workDir, "longline.txt"), []byte(longLine), 0o644); err != nil {
		t.Fatal(err)
	}

	overlay := agent.NewShadowOverlay()
	ws, err := agent.NewWorkspaceTools(workDir, false)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetShadowOverlay(overlay)

	// 1. Block reading .vagrant/machines/... via pruner.IsSensitiveCredentialPath.
	blockedRead, err := ws.Call(ctx, "read_file", `{"path":".vagrant/machines/cp1/private_key"}`)
	if err != nil || !strings.Contains(blockedRead, "REDACTED_CREDENTIAL_FILE") || ws.SensitiveReadsBlocked() != 1 {
		t.Fatalf("expected .vagrant private_key read to be blocked, got out=%q err=%v count=%d", blockedRead, err, ws.SensitiveReadsBlocked())
	}
	blockedSearch, err := ws.Call(ctx, "search_text", `{"pattern":".*","subpath":".env"}`)
	if err != nil || !strings.Contains(blockedSearch, "REDACTED_CREDENTIAL_FILE") || ws.SensitiveReadsBlocked() != 2 {
		t.Fatalf("expected direct search_text on .env to be blocked without existence oracle, got out=%q err=%v count=%d", blockedSearch, err, ws.SensitiveReadsBlocked())
	}

	// 2. Verify >64 KiB line scans cleanly in search_text.
	longMatch, err := ws.Call(ctx, "search_text", `{"pattern":"LONG_LINE_TARGET"}`)
	if err != nil || !strings.Contains(longMatch, "longline.txt:1:") {
		t.Fatalf("expected search_text to scan >100 KiB line, got %q (err=%v)", longMatch, err)
	}

	// 3. Stage unformatted .go file directly via overlay.Stage, stage executable 0755 script, and stage deletion!
	overlay.Stage("newpkg/sub/feature.go", nil, false, []byte("package sub\nfunc Feature()int{return 7}\n"), 0o644)
	overlay.Stage("scripts/deploy.sh", nil, false, []byte("#!/bin/sh\necho deploy\n"), 0o755)
	if _, err := ws.DeleteContainedFile("old/obsolete.go"); err != nil {
		t.Fatalf("DeleteContainedFile in shadow mode: %v", err)
	}
	if _, ok := overlay.Lookup("old/obsolete.go"); ok {
		t.Fatal("expected Lookup on staged-deleted file to return ok=false")
	}

	// Verify list_dir, search_text, and read_file reflect shadow creations AND deletions before Apply!
	listRoot, err := ws.Call(ctx, "list_dir", `{"path":".","max_depth":3}`)
	if err != nil {
		t.Fatalf("list_dir root: %v", err)
	}
	if strings.Contains(listRoot, "old/obsolete.go") {
		t.Fatalf("list_dir leaked staged-deleted file old/obsolete.go:\n%s", listRoot)
	}
	for _, want := range []string{"newpkg/", "newpkg/sub/", "newpkg/sub/feature.go", "scripts/deploy.sh"} {
		if !strings.Contains(listRoot, want) {
			t.Fatalf("list_dir missing shadow entry %q:\n%s", want, listRoot)
		}
	}
	listVirtual, err := ws.Call(ctx, "list_dir", `{"path":"newpkg","max_depth":2}`)
	if err != nil || !strings.Contains(listVirtual, "newpkg/sub/feature.go") {
		t.Fatalf("list_dir on virtual shadow directory failed: %q (%v)", listVirtual, err)
	}

	if _, err := ws.Call(ctx, "read_file", `{"path":"old/obsolete.go"}`); err == nil {
		t.Fatal("expected read_file on staged-deleted file to fail with not-exist")
	}
	readFeat, err := ws.Call(ctx, "read_file", `{"path":"newpkg/sub/feature.go"}`)
	if err != nil || !strings.Contains(readFeat, "func Feature() int") {
		t.Fatalf("expected gofmt-formatted shadow read_file, got %q (%v)", readFeat, err)
	}

	if deadSearch, err := ws.Call(ctx, "search_text", `{"pattern":"OBSOLETE_SENTINEL"}`); err != nil || deadSearch != "(no matches)" {
		t.Fatalf("search_text matched staged-deleted file: %q (%v)", deadSearch, err)
	}
	featSearch, err := ws.Call(ctx, "search_text", `{"pattern":"Feature","subpath":"newpkg"}`)
	if err != nil || !strings.Contains(featSearch, "newpkg/sub/feature.go:") {
		t.Fatalf("search_text missed staged shadow file under virtual subpath: %q (%v)", featSearch, err)
	}

	diff := overlay.RenderDiffPreview(40)
	if !strings.Contains(diff, "--- a/old/obsolete.go\n+++ /dev/null") {
		t.Fatalf("expected deletion unified diff header, got:\n%s", diff)
	}

	// 4. ApplyWithCheckpoint with multi-byte UTF-8 prompt crossing byte 120!
	utf8Prompt := strings.Repeat("日", 41) + " — multi-byte prompt summary boundary test"
	_, cp, err := overlay.ApplyWithCheckpoint(cpDir, workDir, "lang:go", utf8Prompt, time.Now())
	if err != nil {
		t.Fatalf("ApplyWithCheckpoint: %v", err)
	}
	if !utf8.ValidString(cp.PromptSummary) {
		t.Fatalf("PromptSummary contains invalid UTF-8 after truncation: %q", cp.PromptSummary)
	}
	if _, err := os.Stat(filepath.Join(workDir, "old", "obsolete.go")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected old/obsolete.go to be removed on disk, err=%v", err)
	}
	scriptInfo, err := os.Stat(filepath.Join(workDir, "scripts", "deploy.sh"))
	if err != nil || scriptInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected scripts/deploy.sh perm 0755, got mode=%v err=%v", scriptInfo.Mode(), err)
	}

	// 5. UndoCheckpoint must reject mismatched workDirFilter EVEN when explicit targetID is passed!
	if _, _, err := agent.UndoCheckpoint(cpDir, otherWorkDir, cp.ID, false, time.Now()); err == nil {
		t.Fatal("expected UndoCheckpoint to reject targetID belonging to a different workDir")
	}

	// 6. UndoCheckpoint must Lstat lexical target BEFORE EvalSymlinks and refuse in-workspace symlinks!
	featDisk := filepath.Join(workDir, "newpkg", "sub", "feature.go")
	savedFeatBytes, _ := os.ReadFile(featDisk)
	_ = os.Remove(featDisk)
	if err := os.Symlink(filepath.Join(workDir, "keep.go"), featDisk); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.UndoCheckpoint(cpDir, workDir, cp.ID, true, time.Now()); !errors.Is(err, agent.ErrPathEscape) {
		t.Fatalf("expected UndoCheckpoint to refuse in-workspace symlink with ErrPathEscape, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "keep.go")); err != nil {
		t.Fatalf("CRITICAL: symlink target keep.go was deleted by UndoCheckpoint: %v", err)
	}
	_ = os.Remove(featDisk)
	_ = os.WriteFile(featDisk, savedFeatBytes, 0o644)

	// 7. Real UndoCheckpoint: no false gofmt drift, restores deleted file + 0755 perm, cleans empty newpkg/sub & newpkg!
	if _, _, err := agent.UndoCheckpoint(cpDir, workDir, cp.ID, false, time.Now()); err != nil {
		t.Fatalf("UndoCheckpoint failed (check gofmt drift): %v", err)
	}
	restoredInfo, err := os.Stat(filepath.Join(workDir, "old", "obsolete.go"))
	if err != nil || restoredInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected deleted old/obsolete.go restored with 0755 perm, got info=%v err=%v", restoredInfo, err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "newpkg")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected empty newly-created parent dir newpkg to be cleaned up, got err=%v", err)
	}

	// 8. Second UndoCheckpoint with explicit cp.ID and force=false must reject already-reverted checkpoint!
	if _, _, err := agent.UndoCheckpoint(cpDir, workDir, cp.ID, false, time.Now()); err == nil {
		t.Fatal("expected second UndoCheckpoint(force=false) with explicit ID to reject already-reverted checkpoint")
	}
}

func TestPass2CompactionRoleAlternationAutoVerifyAndVisualSubagentLedger(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	bigPad := strings.Repeat("# padding for compaction budget trigger\n", 80)

	verifyCalls := 0
	verifyFn := func(_ context.Context) (bool, string, error) {
		verifyCalls++
		if verifyCalls == 1 {
			return false, "lint error on turn 2", nil
		}
		return true, "ok", nil
	}

	subRunner := func(_ context.Context, task agent.SubagentTask) agent.SubagentOutcome {
		return agent.SubagentOutcome{
			ID:            task.ID,
			Mode:          task.Mode,
			ProviderID:    "local",
			Model:         "qwen3.8:27b",
			OutputText:    "wrote " + strings.Join(task.TargetFiles, ","),
			ModifiedFiles: task.TargetFiles,
		}
	}

	sc := &scriptedCompleter{
		turns: []func(turn int, req providers.TurnRequest) (providers.TurnResponse, error){
			// Turn 1: render_diagram + run_subagents(execute) + write_file (large)
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				wArgs, _ := json.Marshal(map[string]string{"path": "cmd/app/main.go", "content": "package main\n" + bigPad})
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{
						{
							ID:   "t1_diag",
							Type: "function",
							Function: providers.ToolCallFunction{
								Name:      "render_diagram",
								Arguments: `{"output_path":"docs/flow.svg","save_source":false,"source":"flowchart LR\n  A --> B"}`,
							},
						},
						{
							ID:   "t1_sub",
							Type: "function",
							Function: providers.ToolCallFunction{
								Name:      "run_subagents",
								Arguments: `{"tasks":[{"id":"s1","mode":"execute","prompt":"Write worker","target_files":["internal/worker/run.go"]}]}`,
							},
						},
						{
							ID:   "t1_write",
							Type: "function",
							Function: providers.ToolCallFunction{
								Name:      "write_file",
								Arguments: string(wArgs),
							},
						},
					},
				}, nil
			},
			// Turn 2: premature stop triggers [auto-verify gate] (appends assistant(no tool calls) + user("[auto-verify gate]...")).
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					Text:  "Stopping too early.",
				}, nil
			},
			// Turn 3: another large write_file so both Turn 1 AND Turn 2's auto-verify pair are dropped in Pass-2 before Turn 4!
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				wArgs2, _ := json.Marshal(map[string]string{"path": "cmd/app/helper.go", "content": "package main\n" + bigPad})
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID:   "t3_write",
						Type: "function",
						Function: providers.ToolCallFunction{
							Name:      "write_file",
							Arguments: string(wArgs2),
						},
					}},
				}, nil
			},
			// Turn 4: inspect compacted message roles and ledger contents!
			func(_ int, req providers.TurnRequest) (providers.TurnResponse, error) {
				// Enforce strict role alternation: never user->user or assistant->assistant!
				for i := 1; i < len(req.Messages); i++ {
					prevRole := req.Messages[i-1].Role
					curRole := req.Messages[i].Role
					if (prevRole == "user" && curRole == "user") || (prevRole == "assistant" && curRole == "assistant") {
						raw, _ := json.MarshalIndent(req.Messages, "", "  ")
						t.Fatalf("Pass-2 compaction broke role alternation at index %d (%s -> %s):\n%s", i, prevRole, curRole, string(raw))
					}
				}
				wire, _ := json.Marshal(req.Messages)
				wireStr := string(wire)
				for _, want := range []string{"docs/flow.svg", "internal/worker/run.go", "cmd/app/main.go"} {
					if !strings.Contains(wireStr, want) {
						t.Fatalf("expected Pass-2 workspace ledger to record %q, got:\n%s", want, wireStr)
					}
				}
				return providers.TurnResponse{Model: "qwen3.8:27b", Text: "All verified."}, nil
			},
		},
	}

	if _, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:              sc,
		WorkDir:                workDir,
		SystemPrompt:           "You are lang:go.",
		InitialUserMsg:         "Build app and diagram",
		EnableVisualTools:      true,
		SubagentRunner:         subRunner,
		VerificationTool:       verifyFn,
		VerifyBeforeStop:       true,
		CompactionBudgetTokens: 280,
	}); err != nil {
		t.Fatalf("RunLoop failed: %v", err)
	}
}

func TestFinalTurnNoticeAndVerificationRescueOnMaxTurns(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	verifyCalls := 0
	verifyFn := func(_ context.Context) (bool, string, error) {
		verifyCalls++
		return true, "all checks green", nil
	}

	sc := &scriptedCompleter{
		turns: []func(turn int, req providers.TurnRequest) (providers.TurnResponse, error){
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "t1", Type: "function",
						Function: providers.ToolCallFunction{Name: "write_file", Arguments: `{"path":"ok.go","content":"package ok\n"}`},
					}},
				}, nil
			},
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "t2", Type: "function",
						Function: providers.ToolCallFunction{Name: "run_verification", Arguments: `{}`},
					}},
				}, nil
			},
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "t3", Type: "function",
						Function: providers.ToolCallFunction{Name: "list_dir", Arguments: `{}`},
					}},
				}, nil
			},
			// Turn 4 (final turn, maxTurns=4): receives final-turn notice and runs a read-only shell echo;
			// final-turn verification rescue re-verifies and preserves the clean workspace!
			func(_ int, req providers.TurnRequest) (providers.TurnResponse, error) {
				lastTool := req.Messages[len(req.Messages)-1].Content
				if !strings.Contains(lastTool, "final turn (4/4)") {
					t.Fatalf("expected final-turn budget notice on turn 4, got: %q", lastTool)
				}
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "t4", Type: "function",
						Function: providers.ToolCallFunction{Name: "run_command", Arguments: `{"command":"echo","args":["done"]}`},
					}},
				}, nil
			},
		},
	}

	res, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:        sc,
		WorkDir:          workDir,
		SystemPrompt:     "You are lang:go.",
		InitialUserMsg:   "Write ok.go",
		MaxTurns:         4,
		Shell:            agent.ShellConfig{Mode: agent.ShellModeAuto},
		VerificationTool: verifyFn,
		VerifyBeforeStop: true,
	})
	if err != nil {
		t.Fatalf("expected final-turn verification rescue to succeed, got: %v", err)
	}
	if !res.LastCleanVerifyPassed || verifyCalls != 2 {
		t.Fatalf("LastCleanVerifyPassed=%v verifyCalls=%d, want true and 2", res.LastCleanVerifyPassed, verifyCalls)
	}
}

func TestReadThrashNoticeAndPrematureProceedGate(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n"), 0o644)

	sc := &scriptedCompleter{
		turns: []func(turn int, req providers.TurnRequest) (providers.TurnResponse, error){
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "r1", Type: "function",
						Function: providers.ToolCallFunction{Name: "read_file", Arguments: `{"path":"app.go"}`},
					}},
				}, nil
			},
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "r2", Type: "function",
						Function: providers.ToolCallFunction{Name: "read_file", Arguments: `{"path":"app.go"}`},
					}},
				}, nil
			},
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "r3", Type: "function",
						Function: providers.ToolCallFunction{Name: "read_file", Arguments: `{"path":"app.go"}`},
					}},
				}, nil
			},
			// Turn 4 sees anti-thrash notice, then tries to bail out asking "Would you like me to proceed?"
			func(_ int, req providers.TurnRequest) (providers.TurnResponse, error) {
				lastTool := req.Messages[len(req.Messages)-1].Content
				if !strings.Contains(lastTool, "anti-thrash notice") {
					t.Fatalf("expected anti-thrash notice on 3rd consecutive unmodified read_file, got: %q", lastTool)
				}
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					Text:  "I found issues. Would you like me to proceed with fixing them?",
				}, nil
			},
			// Turn 5 receives [autonomous loop gate], writes fix, and finishes!
			func(_ int, req providers.TurnRequest) (providers.TurnResponse, error) {
				lastUser := req.Messages[len(req.Messages)-1].Content
				if !strings.Contains(lastUser, "[autonomous loop gate]") {
					t.Fatalf("expected [autonomous loop gate] after premature proceed question, got: %q", lastUser)
				}
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID: "w1", Type: "function",
						Function: providers.ToolCallFunction{Name: "write_file", Arguments: `{"path":"app.go","content":"package app\nvar Fixed = true\n"}`},
					}},
				}, nil
			},
			func(_ int, _ providers.TurnRequest) (providers.TurnResponse, error) {
				return providers.TurnResponse{Model: "qwen3.8:27b", Text: "Completed fix."}, nil
			},
		},
	}

	res, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:      sc,
		WorkDir:        workDir,
		SystemPrompt:   "You are lang:go.",
		InitialUserMsg: "Fix app.go",
		MaxTurns:       8,
	})
	if err != nil {
		t.Fatalf("RunLoop failed: %v", err)
	}
	if len(res.ModifiedFiles) != 1 || res.ModifiedFiles[0] != "app.go" {
		t.Fatalf("ModifiedFiles = %v, want [app.go]", res.ModifiedFiles)
	}
}

func TestWorkspaceToolsAutoFormatsJsonnetWithoutBannerHeader(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	overlay := agent.NewShadowOverlay()
	ws, err := agent.NewWorkspaceTools(workDir, false)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetShadowOverlay(overlay)

	if _, err := ws.Call(ctx, "write_file", `{"path":"lib/app.libsonnet","content":"{  replicas:   1,   name: \"demo\" }\n"}`); err != nil {
		t.Fatalf("write_file jsonnet failed: %v", err)
	}
	staged, ok := overlay.Lookup("lib/app.libsonnet")
	if !ok {
		t.Fatal("expected lib/app.libsonnet in ShadowOverlay")
	}
	if strings.Contains(string(staged), "// /tmp/") {
		t.Fatalf("tk fmt leaked temporary filename banner into staged Jsonnet:\n%s", string(staged))
	}
	if strings.Contains(string(staged), `"demo"`) && os.Getenv("CI") == "" {
		// When tk/jsonnetfmt is installed locally, double quotes are normalized to canonical single quotes.
		if _, lookErr := exec.LookPath("tk"); lookErr == nil {
			t.Fatalf("expected canonical single-quoted jsonnetfmt output, got:\n%s", string(staged))
		}
	}
}
