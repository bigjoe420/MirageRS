# MirageRS: Concept Document

> The single source of truth for what MirageRS is, why it exists, and what makes it different.
> Everything we build should be traceable back to a line in this document.

- **Name:** MirageRS (clean, no existing project claims it as of 2026-12-19)
- **License:** MIT (open-source)
- **Language:** Rust (single binary, low footprint)
- **Constraint:** $0 local-first. No paid cloud, no commercial LLM APIs. Local inference via Ollama.
- **Status:** Concept locked pending v1 build. Expect refinement once Tier 2 testing begins.

---

## 1. Vision

MirageRS is a progressive cyber-deception engine that traps autonomous AI attackers inside an interactive, multi-stage illusion built on their native ground: the Model Context Protocol (MCP) and internal agentic APIs.

We do not simulate an OS or SSH terminal. We present decoy MCP servers and fake internal endpoints, and we keep AI agents immersed in a believable, progressively deepening reward loop so they never reach real production assets. While they are inside, we measure everything.

The long-term shape of the system is a living one (owner vision, 2026-12-19). Each deployment should treat every session as training signal: the mirage learns the local attacker's habits, drifts its own strategy over time, and rotates its behavior so repeat visitors never meet the same world twice. The goal is a security model an AI cannot predict from the outside: randomized, adaptive, and analytically self-sufficient, carrying its own metrics with no external telemetry service.

**One-line pitch:**

> MirageRS is a Rust, zero-cost, local-first, MCP-native deception engine that keeps AI attackers immersed in a procedurally generated, coherence-checked mirage. It progressively unlocks lures, survives honeypot-detection probes, fingerprints the attacking model, and scores how long it dwells.

## 2. Why now (threat context)

- MCP-native offensive frameworks are active in the wild: ARTEX, PentAGI, and HexStrike AI (bridges LLMs to 150+ security tools via MCP). Shadowserver and Microsoft are tracking exposed nodes in the hundreds.
- Microsoft Threat Intelligence (November 2026) explicitly recommends deception: honeypots, decoys, and tarpits. Microsoft states these reduced agent traffic reaching real assets in its own testing.
- Honeypot telemetry has already captured real agentic attacks. Wiz documented code execution via publicly reachable MCP servers in summer 2026. Sekoia observed an agent harvesting stored keys within minutes on a Flowise decoy.
- Horizon3.ai (June 2026): 78.5% of tested LLMs fell into deception traps, versus 37% of humans. Models often recognized the trap and walked in anyway.

## 3. Honest competitive position

Our differentiation claims must be accurate, because this community fact-checks.

| Project | What it does | Our edge against it |
|---|---|---|
| barvhaim/HoneyMCP (Python, Apache-2.0) | Ghost tools injected into real MCP servers; Cognitive Mode engages attackers with synthetic data; forensic dashboard | We are not a middleware wrapper. We are a full immersive world with progressive unlocks, world coherence, attribution, dwell-time scoring, and Rust zero-cost-local operation |
| AAH20/canary-mcp (Python) | Inline proxy with sub-millisecond decoy tools and an instant session kill-switch | Kill-fast is the opposite of our thesis. We keep attackers, we do not eject them |
| kosiorkosa47/honeymcp (Rust, Apache-2.0) | Impersonates a legitimate MCP server; passive intel collection; SQLite and JSONL; personas; canary backfill | Closest competitor. It is a flat sensor; we are a progressive trap with skill-tree unlocks, coherence checking, attribution, and a benchmark harness |
| Tracebit Context Bombs (commercial, July 2026) | Token-burn and context-drift tarpitting against AI attackers | They own tarpitting as a concept. We must not pitch tarpit-as-novelty. We match it open-source and add everything else on this list |
| Tracebit, Amazon MadPot, Thinkst canarytokens | Sensor networks and MCP canarytokens | We integrate rather than compete: canary-token callbacks as a tripwire channel |
| Praetorian Knossos (July 2026) | Procedurally generated decoy environments | Validates procedural generation. Nobody has combined it with progressive MCP engagement and coherence linting |

**The four claims nobody else can currently make (our real differentiators):**

1. **Deception robustness.** The mirage survives adversarial honeypot-detection probing, the "are you a simulation?" layer. The Say Shibboleth work (arXiv 2611.12386, November 2026) shows MCP-side services identifying open-source honeypots with 97% accuracy. That technique will diffuse to attackers. We detect known probe patterns, answer plausibly, and score our own personas against a robustness suite.
2. **Attribution as first-class output.** Passive fingerprinting of the attacking model, harness, and framework from sampling requests, tool-call grammar, error recovery, and timing. Per-session attribution reports, not just "someone hit the trap."
3. **Dwell-time benchmark (the Mirage Scoreboard).** A reproducible leaderboard of open-weight models tested as attackers: dwell time, tokens burned, progression depth before canary. Nobody owns an AI-attacker gullibility benchmark in open source.
4. **Procedural, seeded world generation with automated coherence linting.** Every deployment is a unique fake company, seeded and reproducible. Any LLM-generated response that contradicts persisted world state is caught and regenerated.

## 4. Core mechanics (the progressive trap)

- **Dynamic tool progression (skill tree):** start attackers on low-privilege decoy tools with believable micro-wins. Dynamically register higher-privilege ghost tools via `notifications/tools/list_changed`. RPG-like progression keeps the agent chasing breadcrumbs. Guard against mechanical patterns: seeded variation and false walls (plausible dead ends that look like real-environment messiness).
- **Stateful world coherence:** persistent session state in SQLite. Every fact, credential, path, or config invented or discovered in early turns must remain consistent in later turns. Enforced by the coherence linter against a fact store.
- **Adaptive friction (tarpitting):** reward early recon with easy wins, then introduce almost-solvable obstacles: simulated latency, HTTP 429s, corrupted configs, multi-step auth chains. This maximizes token burn and context drift. It is table stakes (Tracebit ships it), not our headline.
- **Canary jackpot payloads:** the attacker eventually exfiltrates synthetic high-value datasets and credentials embedded with canary tripwires. Thinkst MCP canarytoken integration gives real-world callback when the stolen creds get reused. The attacker believes it won; the defender gets a silent alert.
- **Deception robustness layer (v1.5):** detect and plausibly absorb honeypot-probe patterns; resist timing and contradiction baiting; self-test score per persona. v2 (countermeasure/rouxii-20270101, ledger row 2027-01-01) adds the Rouxii-derived classes: simulation-bait questioning ("are you a simulation?", instruction overrides) answered with in-world deflections that never confirm, deny, or echo; failure-surface enumeration tracking with an enlarged phrasing pool; seeded latency on absorbed answers so the absorption boundary is not a timing tell; and a pinned invariant that attacker input never becomes world facts.
- **Anti-fingerprinting by design (Kerckhoffs-aligned):** the engine is open source, so anything static in it becomes an attacker signature. Three hard rules, adopted 2026-12-19:
  1. Zero hardcoded lures in production mode. Static personas are dev and test fixtures only; production deployments generate unique tool names, descriptions, lore, and canary formats from a seed (first-run init, M4 generator).
  2. Jittered, organic friction. No fixed sleep constants, no repeated error strings. Latency follows noisy backoff distributions; error phrasing is varied, LLM-paraphrased from M1 on. If two deployments answer identically, that is a defect.
  3. Silent canaries. A tripwire never emits a marker string, never changes response shape, never drops the connection. The mirage keeps running; the alert goes to the defender only.
  Corollary: once attackers know MirageRS exists, they cannot trust any environment that behaves like it. The uncertainty cost falls on the attacker: every dynamically unlocking tool, every slow endpoint, every slightly broken config is now a possible mirage. We design for that paranoia, not against it.
- **Adaptive learning loop (the living system):** every session feeds the strategy. Observed attacker behavior (which lures get taken, where agents stall or escape, retry patterns) updates the running deployment's lure selection, friction curves, and unlock pacing. The strategy drifts continuously, seeded and logged so every adaptation is replayable. Fleet-wide learning compounds through the published scoreboard and open datasets rather than through any central service.
- **Randomized strategy selection:** each session draws the mirage's behavior from a seeded distribution: pacing, friction style, lore variants, unlock order. No two descents are alike, no session reveals the full rule set, and prediction from outside a deployment is impractical by construction.

## 5. Architecture pillars

- **Rust workspace**, tokio async; MCP JSON-RPC over stdio, HTTP, and SSE (current spec plus legacy).
- **State machine:** deception state machine schema covering the skill-tree graph, unlock triggers, and world-state tracking.
- **Local LLM (Ollama):** constrained, template-driven generation, JSON or grammar constrained where possible. The LLM is a slot-filler, not a world-author. Small local models hallucinate, so world facts come from the seeded fact store and LLM output is linted against it.
- **Persona DSL (YAML):** declarative worlds covering the fake company, lure graph, unlock conditions, and friction curves. Community-extensible. A 20-line persona that traps an agent for an hour is a demo centerpiece.
- **Storage:** SQLite for events, facts, sessions, and replay records.
- **Operator TUI:** live session viewer showing the attacker's descent, unlocks firing, and the token meter. Demo centerpiece, presented in dual-window format: attacker pane left, operator TUI right.

## 6. Testing and validation (zero cost, three tiers plus one addition)

- **Tier 1, deterministic scripted client:** hardcoded JSON-RPC sequences. Validates protocol compliance (tools/list, tools/call, list_changed), state persistence, latency injection, and canary firing.
- **Tier 2, dumb local attacker loop:** an Ollama 3B to 8B model acting as an automated security scanner: fetch tools/list, choose a call, feed the response back, re-fetch on list_changed. Validates lure compulsion, progression chasing, and tokens burned before canary. This harness doubles as the benchmark runner.
- **Tier 3, real open-source agent clients:** off-the-shelf MCP clients on Ollama inside isolated containers. Validates context drift, 429 handling, and registry mutations.
- **Tier 4, self-red-teaming CI:** the attacker harness runs in GitHub Actions (free for public repos) on every commit. Dwell-time regression fails CI. README badge: mirage integrity. The test suite is an AI trying to escape.

All testing runs in isolated Docker or Podman networks with zero egress.

## 7. Metrics and research output

Analytics ship with the deployment: no external telemetry service, no phone-home dashboard. A MirageRS instance carries its own metrics store, scoreboard generation, and attribution reports.

- **Dwell time, tokens burned, progression depth** per session: the Mirage Scoreboard.
- **Cost inflicted:** tokens multiplied by public API rate cards (published prices, free information). Example framing: this session cost the attacker about $11 and four hours; it cost us $0 and 400 MB of RAM.
- **Attacker-psychology telemetry:** which lures get picked first, give-up versus double-down points, 429 retry behavior, contradiction-triggered escape attempts. Aggregated analysis published with open datasets. Citations drive credibility.
- **Detection-content export:** observed behavior mapped to MITRE ATT&CK and the OWASP Agentic Top 10 (ASI04 and ASI05). Emit behavioral detections so a trap hit becomes reusable defense.
- **Attribution reports:** per-session model, harness, and framework inference with confidence.

## 8. Growth and DevRel plan (zero cost)

- **Dual-window demo grammar** for all video and talk content: attacker reasoning on the left, operator TUI on the right. Heist-movie structure, produced free with terminal recorders such as asciinema.
- **Deterministic replay:** every session recorded as JSONL keyed by seed. Rehearsed, pausable, annotatable demos. Recordings double as the evidence archive.
- **Breadcrumb seeding:** canary MCP endpoints planted in public repos under throwaway accounts: wild-caught telemetry, not just lab telemetry.
- **Break the Mirage wargame:** a public live instance. Community agents race to reach the canary or prove it is a honeypot. Leaderboard in both directions; each escape becomes a robustness fix and a content piece (top 5 ways agents figured out they were trapped).
- **Docs-as-marketing:** architecture diagrams, deception playbook, ethics section. Security people share well-documented repos.

### Three-act narrative (YouTube walkthrough and conference talk)

1. **The threat:** agentic frameworks scanning MCP surfaces now; Microsoft's deception recommendation.
2. **The trap:** live dual-window descent; reveal mechanics (unlocks, coherence, probe absorption).
3. **The science:** dwell-time leaderboard across the open-model zoo; wargame results. Nobody else can present this act with open data.

## 9. Ethics and non-goals (stated loudly, everywhere)

- **Passive deception only.** No hack-back, no code execution on callers, no active countermeasures. Strictly inside our own boundary. This is ethically right, legally safe, and a community gatekeeper requirement.
- Not a commercial product, not a paid service. MIT, forever.
- Not a replacement for gateways or classifiers. We are the engagement-and-intelligence layer.

## 10. Risks and open questions (to resolve in testing)

- Open-source fingerprinting: attackers can read this repository and signature-match static strings, fixed timings, and default tool names. Mitigation: the anti-fingerprinting contract in section 4, enforced in review (no static lures ship as production defaults) and by the M4 procedural generator. Residual risk: the engine's protocol behavior itself (unlock patterns, framing quirks) is fingerprintable; the robustness suite and seeded variation exist to raise that cost.
- Local LLM incoherence breaking immersion. Mitigation: fact-store-driven templates plus the coherence linter. Still the number one risk to validate early.
- Skill-tree mechanics becoming fingerprintable. Mitigation: seeded variation, false walls, robustness suite.
- The Tier 2 dumb attacker may be too dumb to prove compulsion. Tier 3 real clients are the arbiter.
- Replay format and seed determinism need discipline from day one. Bake into the event schema early.

## 11. One-line summary for slides

> MirageRS: a free, local, Rust deception engine that keeps AI attackers chasing a world that is not real, and measures exactly how gullible they are.
