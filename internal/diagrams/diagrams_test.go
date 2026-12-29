package diagrams_test

import (
	"bytes"
	"encoding/xml"
	"image/png"
	"io"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/diagrams"
)

func assertValidXML(t *testing.T, svg string) {
	t.Helper()
	if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "</svg>") {
		t.Fatalf("expected <svg>...</svg> document, got:\n%s", svg)
	}
	dec := xml.NewDecoder(strings.NewReader(svg))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("rendered SVG failed strict XML validation: %v\nSVG:\n%s", err, svg)
		}
	}
}

func assertValidPNG(t *testing.T, pngBytes []byte, minW, minH int) {
	t.Helper()
	if len(pngBytes) < 64 {
		t.Fatalf("expected non-empty PNG payload, got %d bytes", len(pngBytes))
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("png.Decode failed: %v", err)
	}
	b := img.Bounds()
	if b.Dx() < minW || b.Dy() < minH {
		t.Fatalf("PNG dimensions = %dx%d, want at least %dx%d", b.Dx(), b.Dy(), minW, minH)
	}
	// Verify the rasterizer painted actual non-uniform foreground pixels (lines/boxes/glyphs).
	r0, g0, b0, _ := img.At(0, 0).RGBA()
	diffPixels := 0
	for y := b.Min.Y; y < b.Max.Y; y += 3 {
		for x := b.Min.X; x < b.Max.X; x += 3 {
			r, g, bl, _ := img.At(x, y).RGBA()
			if r != r0 || g != g0 || bl != b0 {
				diffPixels++
			}
		}
	}
	if diffPixels < 50 {
		t.Fatalf("expected rendered PNG to contain foreground shapes/text, found only %d non-background sampled pixels", diffPixels)
	}
}

func TestEngineeringAPISequenceDiagramMermaid(t *testing.T) {
	src := `sequenceDiagram
    autonumber
    actor User as Mobile Client
    participant GW as Envoy API Gateway
    participant Auth as Keycloak OIDC
    participant Orders as Order Service (Go)
    participant Inv as Inventory gRPC
    participant DB as Patroni PostgreSQL

    User->>+GW: POST /v1/orders (Bearer JWT, Idempotency-Key)
    GW->>+Auth: Introspect JWT / JWKS verify
    alt JWT Valid & Scope orders:write
        Auth-->>-GW: 200 Active (sub=usr_42, tenant=acme)
        GW->>+Orders: Forward POST /v1/orders
        Note over Orders,DB: Serializable tx + outbox pattern
        Orders->>+Inv: ReserveStock(sku="RTX-5070TI", qty=1)
        Inv-->>-Orders: ReservationConfirmed(hold_id="h_99")
        Orders->>+DB: INSERT orders, outbox_events
        DB-->>-Orders: COMMIT OK
        Orders-->>-GW: 201 Created (order_id="ord_771")
        GW-->>User: 201 Created
    else JWT Expired or Revoked
        Auth-->>GW: 401 Unauthorized (token_expired)
        GW-->>-User: 401 WWW-Authenticate: Bearer
    end`

	for _, theme := range []string{diagrams.ThemeLight, diagrams.ThemeDark, diagrams.ThemeNeutral} {
		res, err := diagrams.Render(diagrams.RenderRequest{
			Engine:       diagrams.EngineAuto,
			Source:       src,
			OutputFormat: diagrams.FormatBoth,
			Theme:        theme,
			Title:        "Order Checkout OIDC + gRPC Sequence",
			Scale:        2.0,
		})
		if err != nil {
			t.Fatalf("Render(theme=%s) error: %v", theme, err)
		}
		if !res.Valid {
			t.Fatalf("Render(theme=%s) unexpected syntax error at line %d: %s", theme, res.Line, res.Error)
		}
		if res.Engine != diagrams.EngineMermaid {
			t.Fatalf("Engine = %q, want mermaid", res.Engine)
		}
		assertValidXML(t, res.SVG)
		assertValidPNG(t, res.PNGBytes, 500, 350)

		for _, mustContain := range []string{
			"Mobile Client",
			"Envoy API Gateway",
			"Keycloak OIDC",
			"Order Service (Go)",
			"Inventory gRPC",
			"Patroni PostgreSQL",
			"POST /v1/orders",
			"ReserveStock",
			"401 Unauthorized",
		} {
			if !strings.Contains(res.SVG, mustContain) {
				t.Errorf("theme=%s SVG missing expected API sequence label %q", theme, mustContain)
			}
		}
	}
}

func TestEngineeringNetworkAndKubernetesTopologiesD2AndMermaid(t *testing.T) {
	// 1. Terrastruct D2 multi-tier VPC / DMZ / HAProxy / Kubernetes / Data subnet topology.
	d2Topology := `direction: right

internet: External Clients {
  shape: person
}

dmz: Edge DMZ (10.20.30.0/24) {
  waf: Cloudflare / Edge TLS
  haproxy: HAProxy External LB (VIP :6443 / :443) {
    shape: hexagon
  }
  waf -> haproxy: mTLS Passthrough
}

k8s_vpc: Production Kubernetes Cluster (Calico BGP) {
  control_plane: Control-Plane Subnet {
    cp1: kube-apiserver-1 (etcd leader)
    cp2: kube-apiserver-2 (etcd peer)
    cp3: kube-apiserver-3 (etcd peer)
  }
  workers: Worker Node Pool {
    ing: Envoy Ingress DaemonSet
    api: Galt BYOK Runner Pods
    arc: GitHub ARC Runner ScaleSet
  }
  ing_to_api: workers.ing -> workers.api: HTTP/2
}

data_tier: Stateful Data Subnet {
  pg: Patroni PostgreSQL Primary {
    shape: cylinder
  }
  os: OpenSearch Log Cluster {
    shape: cylinder
  }
  consul: Consul DCS Raft {
    shape: queue
  }
}

internet -> dmz.waf: HTTPS 443
dmz.haproxy -> k8s_vpc.control_plane.cp1: TCP 6443
dmz.haproxy -> k8s_vpc.control_plane.cp2: TCP 6443
dmz.haproxy -> k8s_vpc.control_plane.cp3: TCP 6443
dmz.haproxy -> k8s_vpc.workers.ing: HTTPS 443
k8s_vpc.workers.api -> data_tier.pg: pgx TLS 5432
k8s_vpc.workers.api -> data_tier.os: Bulk Index 9200
data_tier.pg -> data_tier.consul: Leader Lease`

	d2Res, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineAuto,
		Source:       d2Topology,
		OutputFormat: diagrams.FormatBoth,
		Theme:        diagrams.ThemeDark,
		Title:        "HA Kubernetes + Patroni VPC Network Architecture",
		Scale:        2.0,
	})
	if err != nil {
		t.Fatalf("D2 network render error: %v", err)
	}
	if !d2Res.Valid {
		t.Fatalf("D2 network expected Valid=true, got line %d: %s", d2Res.Line, d2Res.Error)
	}
	if d2Res.Engine != diagrams.EngineD2 {
		t.Fatalf("auto-detected engine = %q, want d2", d2Res.Engine)
	}
	assertValidXML(t, d2Res.SVG)
	assertValidPNG(t, d2Res.PNGBytes, 500, 300)
	for _, want := range []string{
		"Edge DMZ",
		"HAProxy External LB",
		"kube-apiserver-1",
		"Patroni PostgreSQL Primary",
		"OpenSearch Log Cluster",
		"TCP 6443",
	} {
		if !strings.Contains(d2Res.SVG, want) {
			t.Errorf("D2 network SVG missing %q", want)
		}
	}

	// 2. Mermaid Flowchart nested subgraph network & GPU routing architecture.
	mmdNetwork := `flowchart LR
    subgraph Workstation["Workstation Host (br0 10.20.30.85/22)"]
        Operator(["Platform Operator"]) --> Galt["Galt Local Harness (Shadow Mode)"]
        Galt --> Pruner{"AST Pruner + Secret Redactor"}
    end

    subgraph LocalVRAM["Dual-GPU Local Inference (InsightForge)"]
        GPU0["GPU-0 RTX 5070 Ti: qwen3.8:27b (2 slots)"]
        GPU1["GPU-1 RTX 4070 Ti Super: ComfyUI / Dual-GPU Lease"]
        SQLite[("SQLite FTS5 + sqlite-vec Cache")]
    end

    subgraph CloudBYOK["Guardrailed BYOK Cloud Escalation"]
        Claude["Claude Messages API"]
        Gemini["Google Gemini API"]
        OpenAI["OpenAI Responses API"]
    end

    Pruner -->|"60-75% $0 Local"| GPU0
    Pruner <-->|"RRF Hybrid Lookup"| SQLite
    Galt -.->|"Explicit ESCALATE (0 secrets)"| Claude
    Galt -.->|"Explicit ESCALATE (0 secrets)"| Gemini
    Galt -.->|"Explicit ESCALATE (0 secrets)"| OpenAI
    GPU0 <-->|"Auto-Lease 35B"| GPU1`

	mmdRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineMermaid,
		Source:       mmdNetwork,
		OutputFormat: diagrams.FormatBoth,
		Theme:        diagrams.ThemeLight,
	})
	if err != nil || !mmdRes.Valid {
		t.Fatalf("Mermaid network render failed (err=%v, line=%d, msg=%s)", err, mmdRes.Line, mmdRes.Error)
	}
	assertValidXML(t, mmdRes.SVG)
	assertValidPNG(t, mmdRes.PNGBytes, 500, 250)
	for _, want := range []string{"Workstation Host", "Shadow Mode", "Secret Redactor", "SQLite FTS5", "Claude Messages API"} {
		if !strings.Contains(mmdRes.SVG, want) {
			t.Errorf("Mermaid network SVG missing %q", want)
		}
	}
}

func TestEngineeringGraphvizDOTAndDatabaseERDiagramAndStateDiagram(t *testing.T) {
	// 1. Graphviz DOT microservice & event-streaming DAG.
	dotSrc := `digraph ClaimsPipeline {
    rankdir=LR;
    subgraph cluster_ingest {
        label="Ingestion Tier";
        sip_gw [label="SIP Call Gateway"];
        whisper [label="Local ASR Transcriber"];
    }
    subgraph cluster_audit {
        label="Audit & Triage Tier";
        redactor [label="PII / HIPAA Redactor", shape=diamond];
        classifier [label="Claims Policy Classifier"];
        human_gate [label="Adjuster Shadow Review"];
    }
    subgraph cluster_store {
        label="Storage Tier";
        pg [label="Claims PostgreSQL", shape=cylinder];
        s3 [label="Encrypted Object Vault", shape=cylinder];
    }
    sip_gw -> whisper [label="PCM Stream"];
    whisper -> redactor [label="Raw Transcript"];
    redactor -> classifier [label="Sanitized JSON"];
    classifier -> human_gate [label="Confidence < 0.92", style=dashed];
    classifier -> pg [label="Auto-Approved"];
    human_gate -> pg [label="Approved"];
    sip_gw -> s3 [label="LUKS/KMS Archive"];
}`

	dotRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineAuto,
		Source:       dotSrc,
		OutputFormat: diagrams.FormatBoth,
	})
	if err != nil || !dotRes.Valid {
		t.Fatalf("Graphviz DOT render failed: err=%v line=%d msg=%s", err, dotRes.Line, dotRes.Error)
	}
	if dotRes.Engine != diagrams.EngineGraphviz {
		t.Fatalf("auto engine = %q, want graphviz", dotRes.Engine)
	}
	assertValidXML(t, dotRes.SVG)
	assertValidPNG(t, dotRes.PNGBytes, 450, 220)
	for _, want := range []string{"SIP Call Gateway", "PII / HIPAA Redactor", "Claims PostgreSQL", "PCM Stream"} {
		if !strings.Contains(dotRes.SVG, want) {
			t.Errorf("DOT SVG missing %q", want)
		}
	}

	// 2. Mermaid erDiagram for PostgreSQL relational schema.
	erdSrc := `erDiagram
    TENANTS ||--o{ OPERATORS : employs
    TENANTS ||--o{ BYOK_CREDENTIALS : configures
    OPERATORS ||--o{ EXECUTIONS : approves
    EXECUTIONS ||--o{ RECIPES : promotes
    TENANTS {
        uuid id PK
        text slug UK
        text plan_tier
        timestamptz created_at
    }
    OPERATORS {
        uuid id PK
        uuid tenant_id FK
        text email UK
        text role
    }
    EXECUTIONS {
        text id PK
        text capability_tag
        text verify_status
        boolean trainable
    }
    RECIPES {
        text id PK
        text origin_execution_id FK
        text source_license
        float rrf_weight
    }`

	erdRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineAuto,
		Source:       erdSrc,
		OutputFormat: diagrams.FormatBoth,
	})
	if err != nil || !erdRes.Valid {
		t.Fatalf("erDiagram render failed: err=%v line=%d msg=%s", err, erdRes.Line, erdRes.Error)
	}
	assertValidXML(t, erdRes.SVG)
	assertValidPNG(t, erdRes.PNGBytes, 400, 250)
	for _, want := range []string{"TENANTS", "OPERATORS", "EXECUTIONS", "RECIPES", "origin_execution_id", "employs"} {
		if !strings.Contains(erdRes.SVG, want) {
			t.Errorf("ERD SVG missing %q", want)
		}
	}

	// 3. Mermaid stateDiagram-v2 for GPU lease state machine.
	stateSrc := `stateDiagram-v2
    [*] --> SingleGPUReady
    SingleGPUReady --> DualGPULeased : request_35b_model
    SingleGPUReady --> ComfyUIActive : generate_image
    DualGPULeased --> Draining : idle_ttl_expired
    ComfyUIActive --> SingleGPUReady : image_complete
    Draining --> SingleGPUReady : vram_released
    SingleGPUReady --> [*] : shutdown`

	stRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineAuto,
		Source:       stateSrc,
		OutputFormat: diagrams.FormatBoth,
	})
	if err != nil || !stRes.Valid {
		t.Fatalf("stateDiagram-v2 render failed: err=%v line=%d msg=%s", err, stRes.Line, stRes.Error)
	}
	assertValidXML(t, stRes.SVG)
	assertValidPNG(t, stRes.PNGBytes, 350, 200)
}

func TestDiagramSyntaxErrorsAndSVGSanitization(t *testing.T) {
	badCases := []struct {
		name   string
		engine string
		src    string
	}{
		{
			name:   "unclosed_mermaid_subgraph",
			engine: diagrams.EngineMermaid,
			src:    "flowchart LR\n  subgraph VPC\n    A --> B\n",
		},
		{
			name:   "invalid_sequence_statement",
			engine: diagrams.EngineMermaid,
			src:    "sequenceDiagram\n  participant API\n  @@@ INVALID SYNTAX LINE @@@\n",
		},
		{
			name:   "unclosed_d2_container_brace",
			engine: diagrams.EngineD2,
			src:    "vpc: Production VPC {\n  api: API Pod\n  db: Postgres\n",
		},
		{
			name:   "unclosed_graphviz_brace",
			engine: diagrams.EngineGraphviz,
			src:    "digraph G {\n  a -> b;\n",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := diagrams.Render(diagrams.RenderRequest{
				Engine:       tc.engine,
				Source:       tc.src,
				OutputFormat: diagrams.FormatSVG,
			})
			if err != nil {
				t.Fatalf("expected structured Valid=false without fatal error, got err=%v", err)
			}
			if res.Valid {
				t.Fatalf("expected Valid=false for %s, but render succeeded", tc.name)
			}
			if res.Line <= 0 || strings.TrimSpace(res.Error) == "" {
				t.Fatalf("expected 1-indexed Line > 0 and non-empty Error, got line=%d err=%q", res.Line, res.Error)
			}
		})
	}

	// Adversarial XSS / SSRF raw SVG sanitization test.
	hostileSVG := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 120" onload="fetch('http://169.254.169.254/latest/meta-data')">
  <script type="text/javascript">alert('xss')</script>
  <foreignObject width="100" height="50"><body><iframe src="javascript:evil()"></iframe></body></foreignObject>
  <a href="javascript:stealCookies()"><rect x="10" y="10" width="120" height="50" fill="#2563eb" onclick="pwn()"/></a>
  <image x="140" y="10" width="50" height="50" href="https://attacker.example/beacon.png"/>
  <text x="24" y="40" fill="#ffffff">Safe Vector Node</text>
</svg>`

	sanRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineSVG,
		Source:       hostileSVG,
		OutputFormat: diagrams.FormatBoth,
	})
	if err != nil || !sanRes.Valid {
		t.Fatalf("expected sanitized SVG to succeed cleanly, got err=%v valid=%v msg=%s", err, sanRes.Valid, sanRes.Error)
	}
	assertValidXML(t, sanRes.SVG)
	assertValidPNG(t, sanRes.PNGBytes, 200, 80)

	lowerSVG := strings.ToLower(sanRes.SVG)
	for _, forbidden := range []string{"<script", "onload=", "onclick=", "javascript:", "<foreignobject", "169.254.169.254", "attacker.example"} {
		if strings.Contains(lowerSVG, forbidden) {
			t.Fatalf("SECURITY FAILURE: sanitized SVG still contains %q:\n%s", forbidden, sanRes.SVG)
		}
	}
	if !strings.Contains(sanRes.SVG, "Safe Vector Node") {
		t.Fatalf("expected safe SVG content to remain intact:\n%s", sanRes.SVG)
	}

	// Regression check from live qwen3.8:27b E2E: dashed return arrows (`IDP-->>GW:`)
	// must NOT greedily append trailing `-` onto participant IDs (`IDP-`).
	seqReg, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineMermaid,
		OutputFormat: diagrams.FormatBoth,
		Title:        "REST & OIDC API Sequence — Client → Envoy → Keycloak",
		Source: `sequenceDiagram
  participant C as "Client App"
  participant GW as "Envoy Edge Proxy"
  participant IDP as "Keycloak OIDC"
  C->>GW: POST /v1/claims
  GW->>IDP: Validate JWT
  IDP-->>GW: 200 OK
  GW-->>C: 201 Created`,
	})
	if err != nil || !seqReg.Valid {
		t.Fatalf("dashed return sequence regression failed: err=%v line=%d msg=%s", err, seqReg.Line, seqReg.Error)
	}
	for _, bogus := range []string{">IDP-<", ">GW-<"} {
		if strings.Contains(seqReg.SVG, bogus) {
			t.Fatalf("dashed arrow created phantom participant %s in SVG:\n%s", bogus, seqReg.SVG)
		}
	}
	assertValidPNG(t, seqReg.PNGBytes, 450, 220)
}

func TestDiagramAuditFixesReverseD2CyclesQuotedInlineFlowAndSVGHrefs(t *testing.T) {
	// 1. D2 `<-` reverse arrow (`sink <- source` means edge `source -> sink`, placing source at left X < sink X).
	d2Rev, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineD2,
		Source:       "direction: right\ndb: Postgres Primary\napi: Go API Server\ndb <- api: SQL 5432\n",
		OutputFormat: diagrams.FormatSVG,
	})
	if err != nil || !d2Rev.Valid {
		t.Fatalf("D2 reverse arrow failed: err=%v line=%d msg=%s", err, d2Rev.Line, d2Rev.Error)
	}
	assertValidXML(t, d2Rev.SVG)
	apiIdx := strings.Index(d2Rev.SVG, `id="node-api"`)
	dbIdx := strings.Index(d2Rev.SVG, `id="node-db"`)
	if apiIdx < 0 || dbIdx < 0 {
		t.Fatalf("missing node-api or node-db in D2 SVG:\n%s", d2Rev.SVG)
	}
	extractRectX := func(fragment string) string {
		xPos := strings.Index(fragment, `x="`)
		if xPos < 0 {
			return ""
		}
		rest := fragment[xPos+3:]
		end := strings.IndexByte(rest, '"')
		if end < 0 {
			return ""
		}
		return rest[:end]
	}
	apiX := extractRectX(d2Rev.SVG[apiIdx:])
	dbX := extractRectX(d2Rev.SVG[dbIdx:])
	if apiX == "" || dbX == "" || apiX == dbX {
		t.Fatalf("expected api and db in distinct columns, got apiX=%q dbX=%q", apiX, dbX)
	}
	// Since api -> db in LR layout, api must be placed to the left of db (smaller X).
	if len(apiX) > len(dbX) || (len(apiX) == len(dbX) && apiX >= dbX) {
		t.Fatalf("expected D2 `db <- api` to rank api (x=%s) left of db (x=%s)", apiX, dbX)
	}

	// 2. Cyclic graph ranking: `[*] --> Ready`, `Ready --> Busy`, `Busy --> Draining`, `Draining --> Ready`
	// must place Ready, Busy, and Draining at progressive Y ranks (TD) instead of collapsing onto Rank 0!
	cyclicRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine: diagrams.EngineMermaid,
		Source: `stateDiagram-v2
    [*] --> Ready
    Ready --> Busy : lease
    Busy --> Draining : ttl
    Draining --> Ready : released`,
		OutputFormat: diagrams.FormatSVG,
	})
	if err != nil || !cyclicRes.Valid {
		t.Fatalf("cyclic stateDiagram render failed: err=%v line=%d msg=%s", err, cyclicRes.Line, cyclicRes.Error)
	}
	assertValidXML(t, cyclicRes.SVG)
	extractRectY := func(nodeID string) string {
		pos := strings.Index(cyclicRes.SVG, `id="node-`+nodeID+`"`)
		if pos < 0 {
			return ""
		}
		frag := cyclicRes.SVG[pos:]
		yPos := strings.Index(frag, `y="`)
		if yPos < 0 {
			return ""
		}
		rest := frag[yPos+3:]
		end := strings.IndexByte(rest, '"')
		return rest[:end]
	}
	yStart := extractRectY("__start__")
	yReady := extractRectY("Ready")
	yBusy := extractRectY("Busy")
	yDrain := extractRectY("Draining")
	if yStart == "" || yReady == "" || yBusy == "" || yDrain == "" {
		t.Fatalf("missing state node Y positions: start=%q ready=%q busy=%q drain=%q", yStart, yReady, yBusy, yDrain)
	}
	if yReady == yStart || yBusy == yStart || yDrain == yStart || yReady == yBusy || yBusy == yDrain {
		t.Fatalf("cycle nodes collapsed onto identical rank: start=%s ready=%s busy=%s drain=%s", yStart, yReady, yBusy, yDrain)
	}

	// 3. Mermaid flowchart with `--` inside quoted node labels AND `-. label .->` dotted inline edge.
	flowSrc := `flowchart LR
    A["Envoy -- Edge Proxy"] -. mTLS :8443 .-> B["Keycloak -- OIDC"] -- JWT Introspect --> C["Order API -- v2"]`
	flowRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineMermaid,
		Source:       flowSrc,
		OutputFormat: diagrams.FormatSVG,
	})
	if err != nil || !flowRes.Valid {
		t.Fatalf("flowchart with quoted '--' and '-. label .->' failed: err=%v line=%d msg=%s", err, flowRes.Line, flowRes.Error)
	}
	assertValidXML(t, flowRes.SVG)
	for _, want := range []string{"Envoy -- Edge Proxy", "Keycloak -- OIDC", "Order API -- v2", "mTLS :8443", "JWT Introspect", `stroke-dasharray="6,4"`} {
		if !strings.Contains(flowRes.SVG, want) {
			t.Errorf("flowchart SVG missing %q:\n%s", want, flowRes.SVG)
		}
	}

	// 4. SVG href sanitization against whitespace-padded, entity-encoded `javascript:` and `data:text/html` URIs.
	paddedXSS := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100">
  <defs><rect id="safe-card" width="40" height="20"/></defs>
  <use href="#safe-card"/>
  <a href="   javascript:alert(1)"><text x="10" y="20">Link1</text></a>
  <a xlink:href=" &#x09; &#x6a;avascript:evil()"><text x="10" y="40">Link2</text></a>
  <a href="  data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="><text x="10" y="60">Link3</text></a>
  <image href="//attacker.example/ssrf.png" width="10" height="10"/>
</svg>`
	xssRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       diagrams.EngineSVG,
		Source:       paddedXSS,
		OutputFormat: diagrams.FormatSVG,
	})
	if err != nil || !xssRes.Valid {
		t.Fatalf("padded SVG sanitization failed: err=%v valid=%v msg=%s", err, xssRes.Valid, xssRes.Error)
	}
	assertValidXML(t, xssRes.SVG)
	lowerOut := strings.ToLower(xssRes.SVG)
	for _, bad := range []string{"javascript", "avascript", "data:text/html", "attacker.example"} {
		if strings.Contains(lowerOut, bad) {
			t.Fatalf("sanitized SVG leaked %q:\n%s", bad, xssRes.SVG)
		}
	}
	if !strings.Contains(xssRes.SVG, `href="#safe-card"`) {
		t.Fatalf("expected safe internal fragment href=\"#safe-card\" to be preserved:\n%s", xssRes.SVG)
	}
}
