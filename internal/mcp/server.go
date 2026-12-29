package mcp

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/galtops/galt/internal/brand"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// ToolCacheSearch queries Galt's local clean-room hybrid FTS5 + sqlite-vec recipe store.
	ToolCacheSearch = brand.AppName + "_cache_search"

	// ToolPruneContext skeletonizes and slices workspace files to fit a hard token budget.
	ToolPruneContext = brand.AppName + "_prune_context"

	// ToolRunSpecialist routes a bounded specialist task through a Cartridge and optional verification gates.
	ToolRunSpecialist = brand.AppName + "_run_specialist"

	// ToolProvidersStatus reports configured local, subscription CLI, and metered provider status.
	ToolProvidersStatus = brand.AppName + "_providers_status"
)

// ServerHandlers decouples Galt's MCP server surface from internal/router,
// internal/pruner, and internal/cli so leaf packages remain cycle-free.
type ServerHandlers struct {
	CacheSearch     func(ctx context.Context, query string, capabilityTag string, limit int) (string, error)
	PruneContext    func(ctx context.Context, workDir string, prompt string, budgetTokens int) (string, error)
	RunSpecialist   func(ctx context.Context, capabilityTag string, prompt string, workDir string, verify bool, tier string) (string, error)
	ProvidersStatus func(ctx context.Context) (string, error)
}

// CacheSearchInput defines the typed MCP arguments for galt_cache_search.
type CacheSearchInput struct {
	Query         string `json:"query" jsonschema:"Natural-language or keyword query for clean-room recipe search"`
	CapabilityTag string `json:"capability_tag,omitempty" jsonschema:"Optional capability tag filter (e.g. lang:go or k8s:tanka)"`
	Limit         int    `json:"limit,omitempty" jsonschema:"Optional maximum number of ranked recipe hits to return"`
}

// PruneContextInput defines the typed MCP arguments for galt_prune_context.
type PruneContextInput struct {
	WorkDir      string `json:"work_dir" jsonschema:"Workspace directory path to skeletonize and slice"`
	Prompt       string `json:"prompt" jsonschema:"Task prompt guiding symbol relevance and diff prioritization"`
	BudgetTokens int    `json:"budget_tokens,omitempty" jsonschema:"Optional hard token budget cap for the packed context output"`
}

// RunSpecialistInput defines the typed MCP arguments for galt_run_specialist.
type RunSpecialistInput struct {
	CapabilityTag string `json:"capability_tag" jsonschema:"Target Cartridge capability tag (e.g. lang:go, iac:opentofu)"`
	Prompt        string `json:"prompt" jsonschema:"Bounded specialist task prompt"`
	WorkDir       string `json:"work_dir,omitempty" jsonschema:"Optional target workspace directory for file edits and verification"`
	Verify        bool   `json:"verify,omitempty" jsonschema:"Execute Cartridge deterministic verification commands after completion"`
	Tier          string `json:"tier,omitempty" jsonschema:"Optional routing tier override (auto, local, metered, or architect)"`
}

// ProvidersStatusInput defines the empty typed MCP argument object for galt_providers_status.
type ProvidersStatusInput struct{}

// Server exposes Galt's 4 clean-room orchestration primitives to external MCP
// agents (Hermes, OpenCode, Goose, Neovim) over stdio or loopback Streamable HTTP.
type Server struct {
	sdk      *mcpsdk.Server
	handlers ServerHandlers

	httpOnce    sync.Once
	httpHandler http.Handler
}

// ProtocolVersion returns the latest MCP protocol version supported by the embedded Go SDK.
func ProtocolVersion() string {
	vers := mcpsdk.SupportedProtocolVersions()
	if len(vers) == 0 {
		return "unknown"
	}
	return vers[0]
}

// NewServer constructs a Galt MCP server with all 4 typed tools registered.
func NewServer(handlers ServerHandlers) *Server {
	sdk := mcpsdk.NewServer(&mcpsdk.Implementation{
		Name:    brand.AppName + "-mcp",
		Version: brand.EffectiveVersion(),
	}, nil)

	srv := &Server{
		sdk:      sdk,
		handlers: handlers,
	}
	srv.registerTools()
	return srv
}

// SDKServer returns the underlying official go-sdk *mcp.Server instance.
func (s *Server) SDKServer() *mcpsdk.Server {
	return s.sdk
}

// ServeStdio serves MCP requests over stdin/stdout until ctx is cancelled or EOF.
func (s *Server) ServeStdio(ctx context.Context) error {
	return s.sdk.Run(ctx, &mcpsdk.StdioTransport{})
}

// HTTPHandler returns an http.Handler serving MCP Streamable HTTP sessions.
func (s *Server) HTTPHandler() http.Handler {
	s.httpOnce.Do(func() {
		s.httpHandler = mcpsdk.NewStreamableHTTPHandler(func(*http.Request) *mcpsdk.Server {
			return s.sdk
		}, &mcpsdk.StreamableHTTPOptions{
			JSONResponse:                 true,
			PropagateRequestCancellation: true,
		})
	})
	return s.httpHandler
}

func (s *Server) registerTools() {
	mcpsdk.AddTool[CacheSearchInput, any](s.sdk, &mcpsdk.Tool{
		Name:        ToolCacheSearch,
		Description: "Search Galt's clean-room hybrid FTS5 + sqlite-vec recipe store by query and optional capability tag.",
	}, func(ctx context.Context, _ *mcpsdk.CallToolRequest, in CacheSearchInput) (*mcpsdk.CallToolResult, any, error) {
		if s.handlers.CacheSearch == nil {
			return nil, nil, errors.New(ToolCacheSearch + " handler is not configured")
		}
		query := strings.TrimSpace(in.Query)
		if query == "" {
			return nil, nil, errors.New("query is required")
		}
		out, err := s.handlers.CacheSearch(ctx, query, strings.TrimSpace(in.CapabilityTag), in.Limit)
		if err != nil {
			return nil, nil, err
		}
		return textToolResult(out), nil, nil
	})

	mcpsdk.AddTool[PruneContextInput, any](s.sdk, &mcpsdk.Tool{
		Name:        ToolPruneContext,
		Description: "Deterministically skeletonize and pack relevant workspace code and git diffs within a hard token budget.",
	}, func(ctx context.Context, _ *mcpsdk.CallToolRequest, in PruneContextInput) (*mcpsdk.CallToolResult, any, error) {
		if s.handlers.PruneContext == nil {
			return nil, nil, errors.New(ToolPruneContext + " handler is not configured")
		}
		workDir := strings.TrimSpace(in.WorkDir)
		if workDir == "" {
			return nil, nil, errors.New("work_dir is required")
		}
		prompt := strings.TrimSpace(in.Prompt)
		if prompt == "" {
			return nil, nil, errors.New("prompt is required")
		}
		out, err := s.handlers.PruneContext(ctx, workDir, prompt, in.BudgetTokens)
		if err != nil {
			return nil, nil, err
		}
		return textToolResult(out), nil, nil
	})

	mcpsdk.AddTool[RunSpecialistInput, any](s.sdk, &mcpsdk.Tool{
		Name:        ToolRunSpecialist,
		Description: "Execute a bounded specialist task via a Galt Cartridge with optional verification gates and clean-room provenance tracking.",
	}, func(ctx context.Context, _ *mcpsdk.CallToolRequest, in RunSpecialistInput) (*mcpsdk.CallToolResult, any, error) {
		if s.handlers.RunSpecialist == nil {
			return nil, nil, errors.New(ToolRunSpecialist + " handler is not configured")
		}
		tag := strings.TrimSpace(in.CapabilityTag)
		if tag == "" {
			return nil, nil, errors.New("capability_tag is required")
		}
		prompt := strings.TrimSpace(in.Prompt)
		if prompt == "" {
			return nil, nil, errors.New("prompt is required")
		}
		out, err := s.handlers.RunSpecialist(ctx, tag, prompt, strings.TrimSpace(in.WorkDir), in.Verify, strings.TrimSpace(in.Tier))
		if err != nil {
			return nil, nil, err
		}
		return textToolResult(out), nil, nil
	})

	mcpsdk.AddTool[ProvidersStatusInput, any](s.sdk, &mcpsdk.Tool{
		Name:        ToolProvidersStatus,
		Description: "List configured local, subscription CLI, and metered inference providers with active/expired/budget status.",
	}, func(ctx context.Context, _ *mcpsdk.CallToolRequest, _ ProvidersStatusInput) (*mcpsdk.CallToolResult, any, error) {
		if s.handlers.ProvidersStatus == nil {
			return nil, nil, errors.New(ToolProvidersStatus + " handler is not configured")
		}
		out, err := s.handlers.ProvidersStatus(ctx)
		if err != nil {
			return nil, nil, err
		}
		return textToolResult(out), nil, nil
	})
}

func textToolResult(text string) *mcpsdk.CallToolResult {
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{
			&mcpsdk.TextContent{Text: text},
		},
	}
}
