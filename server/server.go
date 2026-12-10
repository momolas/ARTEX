package server

import (
	"context"
	"crypto/x509"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"

	"path/filepath"

	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/archivestore"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// BuildVersion is the backend application version, injected from cmd/artex at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the ARTEX backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	m      *Manager
	engine *Engine
	ctx    context.Context

	skillDir string // root directory for skill subdirectories
	jwtKey   []byte // HS256 signing key loaded from / generated into keyDir/jwt.key

	scrubSecrets bool // drop ARTEX_PG_DSN and the API keys from the environment once read (binary only)

	execPriv      ExecPrivilege // identity agent processes run under; zero keeps the server's own
	isolation     IsolationStatus
	sandboxMode   string
	sandboxClient SandboxClient // result of the startup isolation self-test (isolation.go); zero when not run

	chatBridges *chatBridgeRunner // inbound chat bridges (issue #5); nil without PostgreSQL

	// browser is the shared Chromium the operator can watch and take over
	// (sharedbrowser.go); nil when turned off (-shared-browser=false).
	browser                  *sharedBrowser
	sharedBrowserOn          bool
	sharedBrowserLockTimeout time.Duration

	setupMu    sync.Mutex
	setupToken string // one-time token POST /api/auth/init requires; empty when none is active
	// pwdVersion is auth.password_version, a counter. Zero means no password
	// change is stored yet, and any valid token is accepted. pwdState is
	// pwdUnreadable when that counter could not be read; every session is
	// rejected until login reads it again.
	pwdVersion atomic.Int64
	pwdState   atomic.Int32
	// authHashKey and authVersionKey override the settings keys. Empty uses
	// the production keys. Tests set unique keys so a shared database is left alone.
	authHashKey    string
	authVersionKey string
	// sessions backs session tokens; nil uses m.pg (sessionStore). sessCache
	// limits session row reads and last_seen_at writes.
	sessions  sessionStore
	rbac      rbacStore
	sessCache sessionCache

	// Test-only seams for the model URL guard (pgListModels, testLLM). All remain zero/nil in
	// production (strict public-only default; only exact host:port entries in
	// ARTEX_LLM_PRIVATE_ENDPOINTS may resolve to private addresses).
	allowLoopbackModels bool
	modelLookupIP       func(ctx context.Context, host string) ([]netip.Addr, error)
	modelDialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	modelRootCAs        *x509.CertPool

	loginLimit     *loginLimiter  // per-IP attempt limit on POST /api/auth/login
	pwdLimit       *loginLimiter  // attempt limit on POST /api/auth/change-password (IP + session token)
	trustedProxies []netip.Prefix // ARTEX_TRUSTED_PROXIES; see clientIP

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex

	readyPG readyCache

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	// llmHealthProfileID is the llm_profiles row llmProv was built from, or 0
	// when it came from environment settings. Task selections use it to key
	// breaker health for the global fallback path.
	llmHealthProfileID int64
	llmOn              bool
	llmProf            string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc
	// Includes retest sandbox cleanup before shutdown.
	conversationWG sync.WaitGroup

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's policy: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read policy so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64

	// llmHealth is the process-wide circuit-breaker state for LLM failover (failover pool).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	// llmHealthSync flushes that state when ctx is cancelled, before the database closes.
	llmHealth     *llmpool.Registry
	llmHealthSync *healthSync

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake     chan struct{}
	archiveWG       sync.WaitGroup
	archiveStore    *archivestore.Store
	archiveStoreErr error
	side            *sideQuestionState
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // event body (trigger phrase + tool/args/results etc.); no task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, same across one task); rendered once when merged
	taskGoal  string // task goal (task-level, same across one task); rendered once when merged
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
	// sourceTaskIDs are every task that fired this run (one per item, deduped when
	// merged). The chat turn carries them as a server-owned ctx value so finding
	// tools can scope writes to the originating task(s); empty for interval fires.
	sourceTaskIDs []int64
	// targetGate: the source task had the target gate on when the event fired; a
	// merged run is gated if any of its fires is. Never carries pins.
	targetGate bool
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string, opts ...Option) *Server {
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		taskAgents:     map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1),
		loginLimit: newLoginLimiter(time.Now), pwdLimit: newLoginLimiter(time.Now)}
	s.llmHealth, s.llmHealthSync = newLLMHealthRegistry(ctx, m.pg)
	for _, o := range opts {
		o(s)
	}
	s.engine.SetKillSwitchConfig(dataDir, s.execPriv)
	s.engine.SetSandbox(s.sandboxClient, s.sandboxMode, dataDir)
	if s.sandboxMode != "" {
		agent.SetSandboxExecutor(&agent.SandboxExecutor{
			Mode:          s.sandboxMode,
			Runner:        s.sandboxClient,
			OnUnavailable: s.pauseTaskForSandboxFailure,
		})
	}
	s.initSetupToken()
	s.loadPasswordVersion()
	s.initSideQuestions()
	// Circuit-breaker thresholds/cooldowns are hot parameters on the failure path; push the global retry policy to the Registry once at startup,
	// and again on every policy save (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (new design plan §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.SetPromptOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		})
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.SetWrapupOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		})
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.SetWrapupMaxTurnsOverride(func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		})
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.SetWrapupTaskTimeoutOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		})
		agent.SetWrapupTaskTimeoutTurnsOverride(func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		})
		if s.sharedBrowserOn {
			s.browser = newSharedBrowser(ctx, sharedBrowserConfig{
				ProfileDir:          filepath.Join(m.dir, sharedBrowserProfileDir),
				Priv:                s.execPriv,
				OperatorLockTimeout: s.sharedBrowserLockTimeout,
			})
		}
		wireAgentAugment(m.pg, s.skillDir, s.hostTools, s.execPriv, s.browser) // wire visible skills/MCP + traffic/orchestration host tools into the agent toolset
		domainReg := s.buildDomainReg()
		wireTools(m.pg, domainReg)   // built-in tools table: filter per agent + override description/schema + inject defaults
		seedPrompts(m.pg)            // seed built-in agent default prompt bodies into agent_prompts (only when empty)
		warnBrokenSkills(s.skillDir) // surface skills whose frontmatter silently failed to parse
		s.seedOrchestrationTools()   // seed P2 cross-task orchestration tools into the tools table (bindable per agent)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		go s.evidenceStore().RunGC(s.ctx)
		s.seedPythonInterpreter()     // custom script tool: detect the python interpreter at boot and store it (only when empty)
		go newScheduler(s).Run(s.ctx) // P3 trigger scheduling (scheduled/finding/goal events), custom agents only
		// Vulnerability IM push delivery engine. Sits beside the Scheduler but independent: push latency demands (3s)
		// differ from the triggers' business cadence, and neither's failures drag the other down — a stuck push must not affect agent triggers.
		go newNotifier(s).Run(s.ctx)
		// Inbound chat bridges: an operator drives ARTEX from a chat app. Off until a bridge is enabled,
		// and only allowlisted chats are served; long polling only, so no inbound port is opened.
		s.chatBridges = newChatBridgeRunner(m.pg)
		s.chatBridges.handlers = s.chatBridgeHandlers
		go s.chatBridges.Run(s.ctx)
		if m.interceptor != nil {
			go s.runChatBridgeApprovals(s.ctx) // approval requests pushed with Allow/Block buttons
		}
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	s.initTaskArchiveStore()
	// Startup env readers have now run (NewManager for the DSN, the LLM provider
	// and archive store for their credentials). Drop the secrets before anything
	// below can spawn a child process:
	// restoring runtimes resumes workers that run shells, and MCP discovery starts
	// stdio servers.
	if s.scrubSecrets {
		ScrubSecretEnv()
	}
	// Fill the tool cache for any enabled MCP that has none yet (notably the
	// seeded browser MCP on first run). Async so it never blocks startup.
	go s.discoverEmptyMCPsOnStartup()
	s.restoreTaskRuntimes()
	go s.reconcileConcurrency()
	s.startTaskArchiveWorker()
	s.wireInterceptReviewer() // LLM fallback approval: commands that hit no interception rule go to the model for judgment
	return s
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, err := t.Store.ResetRunningIntents(); err != nil {
			log.Printf("[engine] task %s reset leftover running intents: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[engine] task %s reset %d leftover running intents to open", t.ID, n)
		}
		if n, err := t.Store.FlushActivityOutbox(); err != nil {
			log.Printf("[activity] task %s outbox: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[activity] task %s stored %d activities recovered from the outbox", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// Task-level timeout: start a deadline coordinator for every non-terminal task with a timeout, independent of the planner/worker
		// loop — inactive tasks also get wrapped up on time after a restart (an already-passed deadline runs the wrap-up sequence immediately).
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.ctx, t)
		}
	}
}

// Wait blocks until task and conversation runs (including sandbox cleanup),
// and the archive worker, have finished, or until ctx ends.
func (s *Server) Wait(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if s.engine != nil {
		if err := s.engine.Wait(ctx); err != nil {
			return err
		}
	}
	done := make(chan struct{})
	go func() {
		s.conversationWG.Wait()
		s.archiveWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.CustomHeaders = p.CustomHeaders
	cfg.Options = p.Options
	s.applyProfileRetry(&cfg, p)
	// Ollama profiles run keyless (local server); the other formats need a key.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// prepareLegacyLLMProfile merges settings omitted by the legacy API without persisting them.
func (s *Server) prepareLegacyLLMProfile(cfg agent.Config) (*db.LLMProfile, error) {
	// cfg.Provider() already returns one of the three valid format strings
	// (anthropic / openai / openai-responses), matching the DB CHECK constraint.
	format := cfg.Provider()
	var id int64
	// This legacy endpoint's request body carries no failover/streaming/output-cap params, so the values already stored in the DB are passed back untouched —
	// otherwise every save would silently reset the profile's priority, pool_exclude, streaming and output caps
	// (max_tokens / max_tokens_field) to zero values.
	var priority int
	var poolExclude bool
	streaming := true // legacy DBs / new saves default to streaming
	var maxTokens int
	var maxTokensField string
	var sessionHeaderKey string
	var userAgent string
	var affinityOptions llmpolicy.Options
	var retry db.RetryOverride
	clearCustomHeaders := format != "bedrock-gateway"
	profs, err := s.m.pg.ListProfiles()
	if err != nil {
		return nil, err
	}
	for _, p := range profs {
		if p.Name == "default" {
			// A header saved for one gateway must not follow the legacy
			// endpoint's default profile to another destination or egress
			// proxy.
			if !sameLLMRoute(format, cfg.BaseURL, cfg.Proxy, p.Format, p.BaseURL, p.Proxy) {
				clearCustomHeaders = true
			}
			id, priority, poolExclude, streaming = p.ID, p.Priority, p.PoolExclude, p.Streaming
			maxTokens, maxTokensField = p.MaxTokens, p.MaxTokensField
			sessionHeaderKey = p.SessionHeaderKey
			userAgent = p.UserAgent
			affinityOptions = p.Options
			retry = p.Retry
			break
		}
	}
	return &db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Priority: priority, PoolExclude: poolExclude, Streaming: streaming,
		MaxTokens: maxTokens, MaxTokensField: maxTokensField, SessionHeaderKey: sessionHeaderKey, UserAgent: userAgent, Options: affinityOptions,
		Retry: retry, CustomHeaders: cfg.CustomHeaders, ClearCustomHeaders: clearCustomHeaders,
	}, nil
}

// reapplyActiveProfile hot-reloads the engine from the active DB profile so that
// saving or activating a profile takes effect without a restart. Best-effort:
// logs on failure and leaves the running engine untouched.
func (s *Server) reapplyActiveProfile() {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	var prov llm.Provider
	var healthID int64
	// A persisted active profile must use the same cached provider as task chains
	// and Agent bindings, otherwise each path owns a separate rate limiter.
	if active, _ := s.m.pg.ActiveProfile(); active != nil {
		if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
			prov, _, _ = s.providerForProfile(active.ID)
			healthID = active.ID
		}
	}
	if prov == nil {
		var err error
		prov, err = s.guardModelConfig(cfg).NewProvider()
		if err != nil {
			return err
		}
		// Non-persisted/env configs do not have a profile cache key.
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, 0, profName)
	}
	s.cfgMu.Lock()
	s.llmDirect = prov
	s.cfgMu.Unlock()
	// LLM failover pool (default off): wraps the active profile in a failover chain and switches to the next one automatically when the current is unavailable.
	// It only affects this "global active profile" path — agent-bound / task-pinned ones go through providerForProfile,
	// still owning that profile exclusively by default (see poolForBinding). When off or with no alternatives, the original provider is returned and behavior is unchanged.
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	s.cfgMu.Lock()
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. Conversations always use the active profile.
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(nonStreamingResolver(cfg))
	s.chatAgent.SetMaxTokens(maxTokensResolver(cfg))
	s.chatAgent.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmHealthProfileID = healthID
	s.llmOn = true
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or unusable (no api key for the key-requiring
// formats).
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.CustomHeaders = p.CustomHeaders
	cfg.Options = p.Options
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		return cfg, false
	}
	return cfg, true
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM not configured" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "No LLM configured yet: go to System → LLM Profiles to add one"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "No active LLM profile: activate one under System → LLM Profiles, or pick one for this conversation"
		}
	}
	return "LLM not ready for chat: check that System → LLM Profiles has a usable, activated profile"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid → caller falls back to the global pair.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	if e := s.provByProfile[id]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	// Only the client is built from the guarded copy: the cached cfg stays equal
	// to loadProfileConfig's, which applyLLM compares with the active profile.
	prov, err := s.guardModelConfig(cfg).NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	// Wrap with recorder, tagged with this profile's name.
	if p, _ := s.m.pg.ProfileByID(id); p != nil {
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, id, p.Name)
	}
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		prov, cfg = e.prov, e.cfg
	} else {
		s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. Returns nil if the profile is missing or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(s.poolForBinding(id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	return s.handlerFor(s.apiRoutes())
}

// handlerFor builds the production handler around an API mux. Handler uses
// it with the real route table; tests use it with their own routes, so they
// exercise the same chain.
func (s *Server) handlerFor(mux *apiMux) http.Handler {
	// /api/* goes through CORS, JWT and the route permission check (routes.go);
	// everything else is served by the embedded frontend (public — auth is
	// enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	securedAPI := s.cors(s.requireAuth(s.requirePerm(mux)))
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Posture is a live security snapshot. Set no-store before auth so counts
		// and 401/503 responses cannot be reused from a browser or proxy cache.
		if r.URL.Path == "/api/target-gate/posture" {
			w.Header().Set("Cache-Control", "no-store")
		}
		securedAPI.ServeHTTP(w, r)
	})
	root := http.NewServeMux()
	root.Handle("/api/", api)
	webui := s.webuiHandler()
	root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Document-only headers; the shared ones come from securityHeaders.
		consoleHeaders(w.Header())
		webui.ServeHTTP(w, r)
	})
	return s.securityHeaders(limitRequestBody(root))
}

// --- handlers ---

// health answers without a token (requireAuth exempts it), but only a caller
// with a valid token gets the service name and version; the web UI's
// preferences panel reads the version, and sends its token.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	p, _ := s.authenticateRequest(r)
	if p == nil {
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	out := map[string]any{"ok": true, "service": "artex", "version": BuildVersion, "build": currentBuildInfo(BuildVersion, BuildCommit)}
	// The web UI shows a banner on every page for a degraded isolation (isolation.go).
	if s.isolation.Mode != "" {
		out["isolation"] = s.isolation
	}
	// Opt-in only (ARTEX_UPDATE_CHECK); off, this returns "" without any request.
	if latest := updates.newerVersion(r.Context(), time.Now(), BuildVersion); latest != "" {
		out["latest_version"] = latest
	}
	writeJSON(w, 200, out)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	// Queued tasks: only set active for viewing; the engine is not started (the concurrency cap holds, reconcile fills freed slots).
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            maskedSecret(s.llmCfg.Proxy),
		"proxy_set":        s.llmCfg.Proxy != "",
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
		CustomHeaders   string  `json:"custom_headers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if isMaskedSecret(req.Proxy) { // getLLM returns the proxy masked: keep the current one
		s.cfgMu.Lock()
		req.Proxy = s.llmCfg.Proxy
		s.cfgMu.Unlock()
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	cfg.CustomHeaders = req.CustomHeaders
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	// A rotated token at the same gateway still uses that gateway's saved
	// headers. Neither secret follows a changed endpoint or egress proxy.
	s.cfgMu.Lock()
	if sameLLMRoute(req.Provider, req.BaseURL, cfg.Proxy, s.llmCfg.Provider(), s.llmCfg.BaseURL, s.llmCfg.Proxy) {
		if cfg.APIKey == "" && cfg.NeedsAPIKey() {
			cfg.APIKey = s.llmCfg.APIKey
		}
		if cfg.CustomHeaders == "" && cfg.Format == agent.FormatBedrockGateway {
			cfg.CustomHeaders = s.llmCfg.CustomHeaders
		}
	}
	s.cfgMu.Unlock()
	// Keyless formats (Ollama) need no key; the others keep/require one.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		writeErr(w, 400, "api_key required")
		return
	}
	// Same endpoint and proxy guard as a saved profile (checkModelRoute).
	if err := s.checkModelRoute(r.Context(), cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Validate the settings that will actually be saved, including affinity
	// overrides that this legacy request cannot express.
	profile, err := s.prepareLegacyLLMProfile(cfg)
	if err != nil {
		writeInternalErr(w, "setLLM: load provider settings failed", err)
		return
	}
	cfg.Options, cfg.SessionHeaderKey = profile.Options, profile.SessionHeaderKey
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	id, err := s.m.pg.SaveProfile(profile)
	if err == nil {
		err = s.m.pg.SetActiveProfile(id)
	}
	if err != nil {
		writeInternalErr(w, "setLLM: persist provider failed", err)
		return
	}
	s.invalidateProfileAgents()
	// Build the runtime provider from the complete persisted configuration.
	// This also keeps global and profile-bound calls on the same settings.
	var ok bool
	if cfg, ok = s.loadLLMConfig(); !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string  `json:"provider"`
		Model            string  `json:"model"`
		BaseURL          string  `json:"base_url"`
		Proxy            string  `json:"proxy"`
		APIKey           string  `json:"api_key"`
		ThinkingType     string  `json:"thinking_type"`
		ReasoningEffort  string  `json:"reasoning_effort"`
		ProfileID        *int64  `json:"profile_id"`         // passed when testing a stored profile: if api_key is empty, its stored key is used
		Streaming        *bool   `json:"streaming"`          // omitted = streaming, the same defaults as when saving a profile
		SessionHeaderKey *string `json:"session_header_key"` // non-empty = the test also sends this custom session header, with a one-off random session id as the value
		UserAgent        string  `json:"user_agent"`         // non-empty = the test overrides the User-Agent header with this value (mirrors production)
		CustomHeaders    string  `json:"custom_headers"`
		// Which request key carries the output cap (openai format only): "" = max_tokens,
		// "max_completion_tokens" = the newer key. Omitted (nil) = the stored profile's choice.
		MaxTokensField      *string `json:"max_tokens_field"`
		SessionHeaderMode   *string `json:"session_header_mode"`
		SessionRecoveryMode *string `json:"session_recovery_mode"`
		PromptCacheKeyMode  *string `json:"prompt_cache_key_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// A stored profile must be tested AS STORED: the list-view test button
	// sends only profile_id, and ConfigFrom's defaults for an empty
	// provider/base_url point at the canonical provider endpoint, sending this
	// profile's key to the wrong host (the stored-key 401s). Fill whatever the
	// form left empty from the row first; explicit form values still win.
	var stored *db.LLMProfile
	if req.ProfileID != nil {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			stored = p
		}
	}
	if isMaskedSecret(req.Proxy) { // the form echoes the masked proxy: test with the stored one
		req.Proxy = ""
		if stored == nil {
			s.cfgMu.Lock()
			req.Proxy = s.llmCfg.Proxy
			s.cfgMu.Unlock()
		}
	}
	if stored != nil {
		if strings.TrimSpace(req.Provider) == "" {
			req.Provider = stored.Format
		}
		if strings.TrimSpace(req.Model) == "" {
			req.Model = stored.Model
		}
		if strings.TrimSpace(req.BaseURL) == "" {
			req.BaseURL = stored.BaseURL
		}
		if strings.TrimSpace(req.Proxy) == "" {
			req.Proxy = stored.Proxy
		}
		if req.Streaming == nil {
			st := stored.Streaming
			req.Streaming = &st
		}
		if strings.TrimSpace(req.ThinkingType) == "" {
			req.ThinkingType = stored.ThinkingType
		}
		if strings.TrimSpace(req.ReasoningEffort) == "" {
			req.ReasoningEffort = stored.ReasoningEffort
		}
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	// Likewise, the streaming mode follows that profile's choice: endpoints supporting only one of the two channels must fail
	// here already, instead of discovering mid-conversation that "the profile that passed the test cannot run at all".
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	// The output-cap key follows the profile as well: OpenAI reasoning models reject
	// max_tokens with unsupported_parameter, so a profile set to max_completion_tokens
	// must be tested with that key, or the test 400s while conversations would work.
	// Same normalization as saving a profile: only openai + the known value survives.
	if req.MaxTokensField != nil {
		cfg.MaxTokensField = strings.TrimSpace(*req.MaxTokensField)
	} else if stored != nil {
		cfg.MaxTokensField = stored.MaxTokensField
	}
	if cfg.Format != llm.FormatOpenAI || cfg.MaxTokensField != llm.MaxTokensFieldCompletion {
		cfg.MaxTokensField = ""
	}
	// The custom session header name follows that profile too: when non-empty, the test request also sends it (value is a one-off random session id,
	// see TestConnection). Endpoints like opencode zen that mandate x-opencode-session return
	// 400 without it, so the test path must send it too — otherwise "chat works, test 400s".
	key, opts, affinityErr := resolveAffinityInput(affinityInput{req.SessionHeaderKey, req.SessionHeaderMode, req.SessionRecoveryMode, req.PromptCacheKeyMode}, stored)
	if affinityErr != nil {
		writeErr(w, 400, affinityErr.Error())
		return
	}
	cfg.SessionHeaderKey, cfg.Options = key, opts

	// The custom User-Agent follows the profile too, so the test request uses the
	// exact UA a real conversation would; the form value wins, else the stored one.
	cfg.UserAgent = strings.TrimSpace(req.UserAgent)
	if stored != nil && cfg.UserAgent == "" {
		cfg.UserAgent = strings.TrimSpace(stored.UserAgent)
	}
	// Same rule as saving a profile: a value with control characters or over the
	// length cap never reaches the wire, not even from the test button.
	ua, err := agent.ValidateUserAgent(cfg.UserAgent)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg.UserAgent = ua
	cfg.CustomHeaders = req.CustomHeaders
	if stored != nil && cfg.CustomHeaders == "" && sameLLMCredentialRoute(cfg, stored.Format, stored.BaseURL, stored.Proxy) {
		cfg.CustomHeaders = stored.CustomHeaders
	}
	if _, err := agent.ParseBedrockGatewayHeaders(cfg.CustomHeaders); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Keyless formats (Ollama) skip the key resolution entirely.
	if cfg.NeedsAPIKey() {
		// API key resolution precedence: form input > the named profile's stored key > the global config's key.
		// A stored profile's key is never sent back to the browser, so the form is empty when testing a stored profile and the key comes from the DB.
		// Saved credentials follow only their saved endpoint and proxy. An HTTP
		// proxy can observe a plaintext gateway request even when its URL is unchanged.
		withheld := false
		if stored != nil && cfg.APIKey == "" {
			if sameLLMCredentialRoute(cfg, stored.Format, stored.BaseURL, stored.Proxy) {
				// Trim like ConfigFrom does for form values: a key stored with
				// surrounding whitespace runs fine in conversations (the runtime
				// path re-trims) but would be sent raw here and fail auth.
				cfg.APIKey = strings.TrimSpace(stored.APIKey)
			} else {
				withheld = true
			}
		}
		if cfg.APIKey == "" {
			s.cfgMu.Lock()
			global := s.llmCfg
			s.cfgMu.Unlock()
			if global.APIKey != "" {
				if sameLLMCredentialRoute(cfg, global.Provider(), global.BaseURL, global.Proxy) {
					cfg.APIKey = global.APIKey
					if cfg.CustomHeaders == "" {
						cfg.CustomHeaders = global.CustomHeaders
					}
				} else {
					withheld = true
				}
			}
		}
		if cfg.APIKey == "" {
			msg := "no API key provided"
			if withheld {
				msg = "no API key provided: the saved key is only sent through its saved endpoint and proxy; enter the key to test a different base URL, provider, or proxy"
			}
			writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
			return
		}
	}
	// The test sends a real request to the base URL and proxy the form names and
	// returns the reply or the error text. Same guard as POST /api/llm/models:
	// both URLs are validated before anything is sent (only public addresses,
	// or an exact host:port listed in ARTEX_LLM_PRIVATE_ENDPOINTS), and every
	// connection and redirect goes through it, so the button cannot reach
	// loopback, private or instance-metadata addresses.
	guard := newModelURLGuard(s)
	var proxyURL *url.URL
	if p := strings.TrimSpace(cfg.Proxy); p != "" {
		if proxyURL, err = guard.validateURL(r.Context(), p, "proxy"); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	if cfg.Format == agent.FormatOllama && strings.TrimSpace(req.BaseURL) == "" {
		guard.allowDefaultOllama()
	} else if strings.TrimSpace(cfg.BaseURL) != "" {
		if _, err := guard.validateURL(r.Context(), cfg.BaseURL, "endpoint"); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	transport := s.modelTransport(guard, proxyURL)
	defer transport.CloseIdleConnections()
	cfg.HTTPTransport = transport
	cfg.RedirectPolicy = guard
	// Retry params do [not] go into the connection test: the test has a 30s hard timeout, and stacking the configured retry counts/long intervals on top
	// would only turn a perfectly usable endpoint into a "timeout failure". The test asks "does this endpoint work at all"; retry pacing
	// is a runtime concern.
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// Return the model's actual reply so a "passed" test has evidence: you can see it really spoke, not just an HTTP 200.
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
		"policy": func() llmpolicy.Policy { p, _ := cfg.CachePolicy(); return p }(),
	})
}

// sameLLMEndpoint reports whether two provider/base URL pairs resolve to the same
// endpoint after ConfigFrom's normalization (trimmed, endpoint suffix stripped;
// an empty base URL means the provider's canonical host). A saved API key may only
// be sent when the request's endpoint matches the one it was saved for.
func sameLLMEndpoint(provA, baseA, provB, baseB string) bool {
	a := agent.ConfigFrom(provA, "", baseA, "", "")
	b := agent.ConfigFrom(provB, "", baseB, "", "")
	return a.Format == b.Format && a.BaseURL == b.BaseURL
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := min(atoiDefault(r.URL.Query().Get("limit"), 200), 500)
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeInternalErr(w, "getLogsHistory: db", err)
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  maskURLCredentials(r.Text), // rows written before the sink masked them
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	tok, src := extractRequestCredential(r)
	if !s.credentialLive(tok, src) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		if !s.credentialLive(tok, src) {
			return
		}
		send(l)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok || !s.credentialLive(tok, src) {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l)
		case <-ping.C:
			if !s.credentialLive(tok, src) {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, keenableKey, proxy := s.m.WebSearch()
	globalProxy, poolEntry := s.globalProxyView()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // when off, still echo a sane default to the UI
	}
	limits := notifyLimits(s.m.pg)
	return map[string]any{
		"traffic_capture":          s.m.TrafficEnabled(),
		"agent_traffic_binding":    s.m.pg.GetBool(settingAgentTrafficBinding, false),
		"triage_profile_id":        s.triageProfileID(),
		"triage_min_confidence":    s.triageMinConfidence(),
		"llm_record":               s.m.LLMRecordEnabled(),
		"web_search_enabled":       on,
		"web_search_backend":       backend,
		"brave_key_set":            strings.TrimSpace(braveKey) != "",
		"tavily_key_set":           strings.TrimSpace(tavilyKey) != "",
		"keenable_key_set":         strings.TrimSpace(keenableKey) != "",
		"web_search_proxy":         maskedSecret(proxy), // proxies may carry user:pass: masked when set, "" = direct
		"web_search_proxy_set":     proxy != "",
		"global_proxy":             maskedSecret(globalProxy), // global egress proxy, masked when set, "" = direct
		"global_proxy_set":         globalProxy != "",
		"global_proxy_pool_entry":  poolEntry,                   // {id,label} of the active pool entry, null when set by hand or direct
		"python_interpreter":       strings.TrimSpace(pyStored), // user/auto-set value (empty = use runtime detection)
		"workers":                  s.m.Workers(),               // number of concurrent worker agents (default 3); applies to tasks started afterwards
		"task_concurrency_enabled": concOn,                      // task concurrency cap switch (default off)
		"task_concurrency_limit":   concLimit,                   // max simultaneously running tasks (default 5 when enabled)
		// LLM failover pool. Default off; when on, agents on the global active profile automatically
		// switch to the next profile when the current one is unavailable. bind_fallback only matters when the pool is on (default off).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// operation-constraint injection scope (default both on): splices this task's allow/deny constraints into the matching agents' system prompts.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa model-driven context compaction (default off). When on, noa takes over context
		// compaction for the platform's four agent kinds, replacing built-in compaction; read once per run, applies to runs started afterwards.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// Vulnerability IM push global settings. Channels are standalone resources managed via /api/notify/*;
		// only the three items that "apply to all channels" live here.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// Render limits of IM messages; 0 = no truncation.
		"notify_summary_max_runes": limits.SummaryRunes,
		"notify_assets_max_shown":  limits.AssetsShown,
		// Effective target noise profile (off by default): the stored setting, else ARTEX_NOISE_PROFILE.
		"noise_profile": egress.CurrentProfile().Name,
	}
}

// notifyPublicBaseURL reads the external address used in push backlinks.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default when invalid or unset.
// Echo the default instead of an empty string so the UI can fill the effective value into the input.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python is on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeInternalErr(w, "pgDetectPython", err)
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture      *bool `json:"traffic_capture"`
		AgentTrafficBinding *bool `json:"agent_traffic_binding"`
		LLMRecord           *bool `json:"llm_record"` // LLM recording switch (default off); takes effect immediately, no agent rebuild needed
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey/KeenableKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear. The Keenable
		// key is optional even when its backend is selected: empty uses the keyless public endpoint.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		KeenableKey      *string `json:"keenable_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"`   // dedicated egress proxy (http/https/socks5); null = keep, "" = clear
		GlobalProxy      *string `json:"global_proxy"`       // global egress proxy (http/https/socks5); null = keep, "" = clear (direct)
		PythonInterp     *string `json:"python_interpreter"` // python interpreter path for the custom script tool
		Workers          *int    `json:"workers"`            // number of concurrent worker agents (>0); applies to tasks started afterwards
		// task concurrency cap: max simultaneously "running" tasks. Off = unlimited; on, new tasks beyond the cap queue and start automatically as slots free up.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// LLM failover pool switch + the "fall back to the pool chain even when a bound profile fails" switch. Both need the
		// provider chain rebuilt to take effect, via the changed → applyLLM path below.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// operation-constraint injection scope switches (default both on); take effect immediately (planner/worker read them every round), no agent rebuild needed.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// Triage profile: an llm_profiles row serving the decision-model (/v1/systemone)
		// contract, used for closed-list judgements (report_finding dedup). 0/null-safe:
		// omit = keep, 0 = off. Read per agent run, so it applies to runs started afterwards.
		TriageProfileID *int64 `json:"triage_profile_id"`
		// Suppression threshold for a duplicate answer (0..1). Lower catches more real
		// duplicates and risks suppressing a distinct one; the caller is told to
		// re-register in that case, which is what makes the low end affordable.
		TriageMinConfidence *float64 `json:"triage_min_confidence"`
		// Experimental: noa context compaction switch (default off); read per run, applies to runs started afterwards, no agent rebuild needed.
		NoaCompaction *bool `json:"noa_compaction"`
		// Vulnerability IM push global settings. The delivery engine re-reads all three every round, so changes
		// take effect immediately with no agent rebuild or restart.
		NotifyEnabled    *bool   `json:"notify_enabled"`
		NotifyBaseURL    *string `json:"notify_public_base_url"`
		NotifyDigestMins *int    `json:"notify_digest_interval_min"`
		// Render limits of IM messages: summary characters (0-4000) and asset names listed (0-50); 0 = no truncation.
		NotifySummaryMaxRunes *int `json:"notify_summary_max_runes"`
		NotifyAssetsMaxShown  *int `json:"notify_assets_max_shown"`
		// Target noise profile: off|quiet|balanced|aggressive; null = unchanged. Applies to the next request, no agent rebuild.
		NoiseProfile *string `json:"noise_profile"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Validated before any other field is written, so a bad value changes nothing.
	var noise egress.Profile
	if req.NoiseProfile != nil {
		var ok bool
		if noise, ok = egress.ProfileByName(*req.NoiseProfile); !ok {
			writeErr(w, 400, "noise_profile must be off, quiet, balanced or aggressive")
			return
		}
		if err := s.m.pg.SetSetting(settingNoiseProfile, noise.Name); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
		egress.SetProfile(noise)
	}
	// Triage settings are checked before either is stored. A profile id that does
	// not exist resolves to "off" at run time, which reads as a broken dedup rather
	// than as a rejected setting; a threshold outside 0..1 is silently ignored by
	// the agent. Reject both here instead of storing them.
	if req.TriageProfileID != nil {
		if *req.TriageProfileID < 0 {
			writeErr(w, 400, "triage_profile_id must be >= 0 (0 turns the duplicate check off)")
			return
		}
		if *req.TriageProfileID > 0 {
			if p, err := s.m.pg.ProfileByID(*req.TriageProfileID); err != nil || p == nil {
				writeErr(w, 400, fmt.Sprintf("triage_profile_id %d does not match any LLM profile", *req.TriageProfileID))
				return
			}
		}
	}
	if req.TriageMinConfidence != nil && (*req.TriageMinConfidence < 0 || *req.TriageMinConfidence > 1) {
		writeErr(w, 400, "triage_min_confidence must be between 0 and 1")
		return
	}
	// A masked placeholder echoed back keeps the stored secret, like null.
	req.BraveKey, req.TavilyKey, req.KeenableKey = keepIfMasked(req.BraveKey), keepIfMasked(req.TavilyKey), keepIfMasked(req.KeenableKey)
	req.WebSearchProxy, req.GlobalProxy = keepIfMasked(req.WebSearchProxy), keepIfMasked(req.GlobalProxy)
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.TriageMinConfidence != nil {
		if err := s.m.pg.SetSetting(settingTriageMinConfidence, strconv.FormatFloat(*req.TriageMinConfidence, 'f', 3, 64)); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
		s.applyTriageThreshold()
	}
	if req.TriageProfileID != nil {
		if err := s.m.pg.SetSetting(settingTriageProfile, strconv.FormatInt(*req.TriageProfileID, 10)); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.NoaCompaction != nil {
		// The resolver is read per run; toggling takes effect immediately for runs started afterwards, no applyLLM rebuild needed.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	// Push global settings: the delivery engine re-reads them every round, so they take effect immediately without a restart.
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// Trim trailing slashes uniformly: backlinks are joined with fmt.Sprintf("%s/function/..."),
		// and a trailing slash would produce double-slash paths like "//function/...".
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "backlink base URL must start with http:// or https://")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// 1-minute floor: any shorter period equals realtime push, in which case the channel should just be set to realtime mode.
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "digest interval must be between 1 and 1440 minutes")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.NotifySummaryMaxRunes != nil {
		if *req.NotifySummaryMaxRunes < 0 || *req.NotifySummaryMaxRunes > notifySummaryMaxRunesCap {
			writeErr(w, 400, fmt.Sprintf("summary limit must be between 0 and %d characters (0 = no truncation)", notifySummaryMaxRunesCap))
			return
		}
		if err := s.m.pg.SetSetting(settingNotifySummaryMaxRunes, strconv.Itoa(*req.NotifySummaryMaxRunes)); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.NotifyAssetsMaxShown != nil {
		if *req.NotifyAssetsMaxShown < 0 || *req.NotifyAssetsMaxShown > notifyAssetsMaxShownCap {
			writeErr(w, 400, fmt.Sprintf("asset limit must be between 0 and %d (0 = no truncation)", notifyAssetsMaxShownCap))
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyAssetsMaxShown, strconv.Itoa(*req.NotifyAssetsMaxShown)); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT: fields not supplied fall back to current values, so changing one doesn't reset the other.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// Reconcile immediately: turning off releases all queued tasks, raising the cap backfills starts — no need to wait for the next tick.
		go s.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.LLMRecord != nil {
		// The recorder reads this flag on every call; toggling takes effect immediately, no applyLLM rebuild needed.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	changed := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
		changed = true
	}
	if req.GlobalProxy != nil {
		// Validation failure (bad scheme/host) is a client error; a failure to
		// save or apply a valid value is not.
		if v := strings.TrimSpace(*req.GlobalProxy); v != "" {
			if _, err := traffic.ValidateProxyURL(v); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			log.Printf("[settings] global proxy not saved or applied: %v", err)
			writeErr(w, 500, "the global proxy could not be saved or applied")
			return
		}
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.KeenableKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.KeenableKey, req.WebSearchProxy); err != nil {
			writeInternalErr(w, "putSettings", err)
			return
		}
		changed = true
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				writeInternalErr(w, "putSettings", err)
				return
			}
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend     string `json:"web_search_backend"`
		Proxy       string `json:"web_search_proxy"`
		BraveKey    string `json:"brave_search_api_key"`
		TavilyKey   string `json:"tavily_search_api_key"`
		KeenableKey string `json:"keenable_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, storedKeenableKey, storedProxy := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	// The masked placeholder the form shows for a saved proxy means the saved one.
	proxy := strings.TrimSpace(req.Proxy)
	if isMaskedSecret(proxy) {
		proxy = storedProxy
	}
	// API keys are secrets the form omits when already saved, so fall back to stored.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	keenableKey := storedKeenableKey
	if strings.TrimSpace(req.KeenableKey) != "" {
		keenableKey = req.KeenableKey
	}
	cfg := actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, KeenableAPIKey: keenableKey, KeenableTitle: agent.KeenableSearchTitle, Proxy: proxy}
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	// deepseek's credentials are not in the form; they come from the currently active LLM profile. Each search also runs one
	// model inference, so the generic 30s cap is tight — relaxed just for it. We don't pre-judge whether the profile works: this test
	// exists precisely for the user to confirm, and a real failure's error below says more than any pre-check.
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = s.m.deepSeekSearchCreds()
		wall = 120 * time.Second
		// The search term is decided by the model on DeepSeek's side; "test" is too vague and would make it skip the search and answer directly.
		probeQuery = "DeepSeek company official website"
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "search returned 0 results (possibly rate-limited or the proxy is unreachable)", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// globalProxyTestURL is fetched through the proxy by testGlobalProxy: a cheap
// HTTPS GET whose plain-text body is the caller's (the proxy's egress) IP.
var globalProxyTestURL = "https://api.ipify.org"

// testGlobalProxy checks that a request through the global proxy works, without
// saving anything. It uses the proxy from the form, or the saved one when the
// form echoes the masked placeholder, and reports latency and the egress IP.
// The proxy address itself is never echoed back: it may carry credentials.
func (s *Server) testGlobalProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy string `json:"global_proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	proxy := strings.TrimSpace(req.Proxy)
	if isMaskedSecret(proxy) {
		proxy = s.m.GlobalProxy()
	}
	if proxy == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no proxy configured"})
		return
	}
	pu, err := traffic.ValidateProxyURL(proxy)
	if err != nil {
		// The validation error quotes the raw address, credentials included.
		writeJSON(w, 200, map[string]any{"ok": false, "error": "invalid proxy address: use http://, https:// or socks5://host:port"})
		return
	}
	allowPriv := allowPrivateGlobalProxy()
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return s.globalProxyDialControl(allowPriv, network, address, c)
		},
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pu),
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, globalProxyTestURL, nil)
	if err != nil {
		writeInternalErr(w, "build global proxy test request", err)
		return
	}
	start := time.Now()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(hreq)
	if err != nil {
		// Never echo err.Error(): it can carry the proxy address or a proxy
		// response line (for example a 407 on an HTTPS CONNECT comes back here).
		msg := "could not connect through the proxy"
		switch {
		case errors.Is(err, errProxyAddrBlocked):
			msg = "proxy address is not allowed (set ARTEX_PROXY_ALLOW_PRIVATE=1 to permit private or loopback proxies)"
		case errors.Is(err, context.DeadlineExceeded):
			msg = "proxy did not respond within 15s"
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	latency := time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusOK {
		// A plain-HTTP proxy surfaces 407 here. Map it to a fixed message so the
		// raw proxy response line never reaches the UI.
		if resp.StatusCode == http.StatusProxyAuthRequired {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "proxy authentication failed", "latency_ms": latency})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": "unexpected response: " + resp.Status, "latency_ms": latency})
		return
	}
	ip := ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(string(body))); err == nil {
		ip = addr.String()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": latency, "ip": ip})
}
