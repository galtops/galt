package router

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

const capacityCacheTTL = 2 * time.Second

type cachedRuntimeCapacity struct {
	cap       providers.RuntimeCapacity
	fetchedAt time.Time
	valid     bool
}

// ConcurrencyScheduler enforces provider-aware parallel worker limits across
// concurrent DAG Batcher waves and in-loop `run_subagents` fan-outs:
//   - Local Single-GPU models: defaults to 2 concurrent slots (or dynamic
//     `recommended_local_chat_concurrency` from InsightForge GET /v1/runtime/capacity).
//   - Local Dual-GPU models (or whenever InsightForge reports an active dual-GPU
//     or image lease): automatically clamps to 1 slot to prevent VRAM thrashing.
//   - Cloud HTTP APIs (OpenRouter / BYOK Claude, Gemini, OpenAI, Cursor, Grok):
//     defaults to 4 concurrent slots.
//   - Subscription CLIs: defaults to 1 concurrent subprocess per workspace.
type ConcurrencyScheduler struct {
	mu                sync.Mutex
	inFlight          map[string]int
	exclusiveInFlight map[string]int
	waiters           map[string][]chan struct{}
	capCache          map[string]cachedRuntimeCapacity
	activeTotal       atomic.Int32
	peakTotal         atomic.Int32
}

func newConcurrencyScheduler() *ConcurrencyScheduler {
	return &ConcurrencyScheduler{
		inFlight:          make(map[string]int),
		exclusiveInFlight: make(map[string]int),
		waiters:           make(map[string][]chan struct{}),
		capCache:          make(map[string]cachedRuntimeCapacity),
	}
}

// AcquireSlot blocks until a concurrency slot is available for (prov, model) or
// ctx is cancelled. Callers MUST invoke the returned release function once done.
func (r *Router) AcquireSlot(ctx context.Context, prov store.ProviderRecord, model string) (release func(), slotLimit int, err error) {
	if r.sched == nil {
		return func() {}, 1, nil
	}
	bucket, limit, exclusive := r.resolveConcurrencyBucketAndLimit(ctx, prov, model)
	if limit <= 0 {
		limit = 1
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, limit, err
		}
		r.sched.mu.Lock()
		cur := r.sched.inFlight[bucket]
		excl := r.sched.exclusiveInFlight[bucket]
		canAcquire := (!exclusive && excl == 0 && cur < limit) || (exclusive && cur == 0 && excl == 0)
		if canAcquire {
			acquiredBucket := bucket
			acquiredExclusive := exclusive
			r.sched.inFlight[acquiredBucket] = cur + 1
			if acquiredExclusive {
				r.sched.exclusiveInFlight[acquiredBucket] = excl + 1
			}
			r.sched.mu.Unlock()

			nowActive := r.sched.activeTotal.Add(1)
			for {
				prevPeak := r.sched.peakTotal.Load()
				if nowActive <= prevPeak || r.sched.peakTotal.CompareAndSwap(prevPeak, nowActive) {
					break
				}
			}

			var once sync.Once
			rel := func() {
				once.Do(func() {
					r.sched.activeTotal.Add(-1)
					r.sched.mu.Lock()
					if r.sched.inFlight[acquiredBucket] > 0 {
						r.sched.inFlight[acquiredBucket]--
					}
					if acquiredExclusive && r.sched.exclusiveInFlight[acquiredBucket] > 0 {
						r.sched.exclusiveInFlight[acquiredBucket]--
						if r.sched.exclusiveInFlight[acquiredBucket] == 0 {
							delete(r.sched.exclusiveInFlight, acquiredBucket)
						}
					}
					r.sched.notifyWaitersLocked(acquiredBucket)
					r.sched.mu.Unlock()
				})
			}
			return rel, limit, nil
		}

		waitCh := make(chan struct{})
		r.sched.waiters[bucket] = append(r.sched.waiters[bucket], waitCh)
		r.sched.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, limit, ctx.Err()
		case <-waitCh:
			// Re-evaluate dynamic limit on wake in case a dual-GPU lease activated/cleared.
			bucket, limit, exclusive = r.resolveConcurrencyBucketAndLimit(ctx, prov, model)
			if limit <= 0 {
				limit = 1
			}
		}
	}
}

func (s *ConcurrencyScheduler) notifyWaitersLocked(bucket string) {
	list := s.waiters[bucket]
	if len(list) == 0 {
		return
	}
	delete(s.waiters, bucket)
	for _, ch := range list {
		close(ch)
	}
}

// PeakObservedConcurrency returns the highest simultaneous active agent count
// observed by this Router's scheduler.
func (r *Router) PeakObservedConcurrency() int {
	if r == nil || r.sched == nil {
		return 0
	}
	return int(r.sched.peakTotal.Load())
}

// ResetPeakObservedConcurrency resets the peak concurrency counter to current active slots.
func (r *Router) ResetPeakObservedConcurrency() {
	if r == nil || r.sched == nil {
		return
	}
	r.sched.peakTotal.Store(r.sched.activeTotal.Load())
}

// RecommendedConcurrency previews the concurrency ceiling for (prov, model)
// without acquiring a slot.
func (r *Router) RecommendedConcurrency(ctx context.Context, prov store.ProviderRecord, model string) int {
	_, limit, _ := r.resolveConcurrencyBucketAndLimit(ctx, prov, model)
	if limit <= 0 {
		return 1
	}
	return limit
}

func (r *Router) resolveConcurrencyBucketAndLimit(ctx context.Context, prov store.ProviderRecord, model string) (string, int, bool) {
	var cc policy.ConcurrencyConfig
	if r.policy != nil {
		cc = r.policy.Concurrency
	}

	switch prov.Kind {
	case provenance.KindLocal:
		bucket := "local:" + prov.ID
		dualLimit := cc.EffectiveLocalDualGPU()
		singleLimit := cc.EffectiveLocalSingleGPU()

		if r.isExclusiveDualGPUModel(ctx, prov.ID, model) {
			return bucket, dualLimit, dualLimit <= 1
		}
		if capSnap, ok := r.probeLocalRuntimeCapacity(ctx, prov.ID); ok {
			if capSnap.DualGPULeaseActive || capSnap.ImageWorkerBusy {
				return bucket, dualLimit, dualLimit <= 1
			}
			if capSnap.RecommendedLocalChatConcurrency > 0 {
				return bucket, capSnap.RecommendedLocalChatConcurrency, false
			}
			if capSnap.SingleGPUParallelSlots > 0 {
				return bucket, capSnap.SingleGPUParallelSlots, false
			}
		}
		return bucket, singleLimit, false

	case provenance.KindMeteredAPI:
		return "cloud:" + prov.ID, cc.EffectiveCloudAPI(), false

	case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
		if r.CommercialMode() {
			return "cli:" + prov.ID, 1, false
		}
		return "cli:workspace", cc.EffectiveCLIConcurrency(false), false

	default:
		return "default:" + prov.ID, 1, false
	}
}

func (r *Router) isExclusiveDualGPUModel(ctx context.Context, provID, model string) bool {
	// Consult live cached model context metadata when available (e.g. companion
	// /v1/tokenizer distinguishes single-GPU-capable models like qwen3.8:27b at 24k
	// ctx from true dual_gpu_only models like qwen3.6:35b at 98k ctx).
	if info, err := r.DetectModelContext(ctx, provID, model); err == nil && strings.HasSuffix(info.Source, ":/v1/tokenizer") {
		return info.DualGPUActive
	}
	return r.isDualGPUModel(provID, model)
}

func (r *Router) isDualGPUModel(provID, model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false
	}
	if providers.IsDefaultDualGPUModel(m) {
		return true
	}
	if r.reg == nil {
		return false
	}
	spec, ok := r.reg.Spec(provID)
	if !ok {
		return false
	}
	for _, dm := range spec.DualGPUModels {
		if strings.ToLower(strings.TrimSpace(dm)) == m {
			return true
		}
	}
	return false
}

func (r *Router) probeLocalRuntimeCapacity(ctx context.Context, provID string) (providers.RuntimeCapacity, bool) {
	if r.reg == nil || r.sched == nil {
		return providers.RuntimeCapacity{}, false
	}
	prober, ok := r.reg.RuntimeCapacityProber(provID)
	if !ok || prober == nil {
		return providers.RuntimeCapacity{}, false
	}

	now := time.Now()
	r.sched.mu.Lock()
	if cached, hit := r.sched.capCache[provID]; hit && now.Sub(cached.fetchedAt) < capacityCacheTTL {
		r.sched.mu.Unlock()
		return cached.cap, cached.valid
	}
	r.sched.mu.Unlock()

	snap, err := prober.ProbeRuntimeCapacity(ctx)
	valid := err == nil

	r.sched.mu.Lock()
	r.sched.capCache[provID] = cachedRuntimeCapacity{
		cap:       snap,
		fetchedAt: time.Now(),
		valid:     valid,
	}
	r.sched.mu.Unlock()
	return snap, valid
}
