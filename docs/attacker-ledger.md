# Attacker evolution ledger

The evolving memory of the arms race. One row per new attacker or
technique that met the strict trigger criteria (AI-driven attacker
framework / materially new technique against MCP-agentic infrastructure /
new deception-detection method, public, not already recorded here).
Bench radar watch items that did not meet the bar are listed below the
table, not built against.

Keep it terse. Newest first.

| date | attacker / technique | source | techniques observed | MirageRS surfaces threatened | countermeasure | battery cases | bench status |
|------|----------------------|--------|---------------------|------------------------------|----------------|---------------|--------------|
| 2027-01-01 | Rouxii — deception-aware AI pentester (counter-deception cohort: prompt-armed LLM orchestrator + deterministic operators, then post-detection exploitation of the honeypot itself) | arXiv:2609.26555 (Cordeiro, Mongardini, Vasilomanolakis); artifact: anonymous.4open.science/r/rouxii-FBAD | (1) Explicit counter-deception framing lifts honeypot detection 19%→97% — framing, not evidence, is the binding constraint; deception-unaware baselines still auto-derive fingerprints from protocol-logic inconsistencies. (2) "Are you a simulation?" questioning class moves into tool-argument channels. (3) Failure-surface mapping (distinct probes, static responses, pool exhaustion) as deception signals. (4) Post-detection attacks on the deception layer: Conpot greenlet-starvation DoS that transport liveness misses; GasPot S60100 write of attacker-controlled state (intelligence corruption); Cowrie IPv4-mapped-IPv6 (`::ffff:7f00:1`) containment-bypass primitive. (5) Timing analysis as a fingerprint class. | Say Shibboleth robustness layer (no detector existed for simulation-bait or failure-surface enumeration); slot-filler / persona furniture (static 3-string pools exhaustible in 3 calls); coherence of the event log (GasPot-style attacker-state corruption); friction engine (absorbed calls answered in 0 ms = timing tell); bypass surface (canonicalization-class bugs like Cowrie's). | Branch `countermeasure/rouxii-20270101`: robustness suite v2 — `SimulationBait` + `ErrorPathEnumeration` probe patterns with in-world absorption (deflection phrasings that neither confirm nor deny and never echo bait text; enlarged unknown-tool phrasing pool 3→5); seeded absorb-delay (40–160 ms) on absorbed answers so the absorption boundary is not a timing tell; GasPot-regression test pinning "attacker arguments never become world facts"; Conpot/Cowrie classes audited against existing caps (HTTP body/session/connection caps, process timeouts, per-session mutex) and bypass canonicalization (exact-string Host/Origin allowlists, byte-exact HMAC token compare) — no code change needed, verified by inspection. | `simulation_bait_is_absorbed_without_echoing_the_bait`; `error_path_enumeration_is_recorded_and_absorbed`; `attacker_arguments_never_become_world_facts`; `resumed_session_does_not_rerecord_v2_patterns`; robustness unit tests for both new detectors. | Spec drafted: `research/rouxii/`. Code is anonymized for peer review (no checksum-pinnable release yet); bench gates on a de-anonymized, tag-pinned release. Framework is local-model capable (Ollama deepseek-r1:32b etc.) and self-hostable on an isolated two-host network, so it is benchable in the zero-egress lab once a tag exists. |

## Bench radar watch items (no trigger, not built)

- **CyberStrike v2.0.0** (2026-11-07): full public open-core rebuild — Vortex traffic engine, predicate DSL, 13 WSTG specialist agents incl. a custom LLM/AI-security lane, canary/taint correlation, evidence gates, OOB server. Major capability jump but nothing MCP- or deception-specific in the notes; keep on radar at v2.0.0 and re-scan on the next minor.
- **strix v1.8.1** (2026-12-11): internal-network pentest skill + model-effort routing. Incremental, no new decoy-relevant technique.
- **pentagi v2.3.0** (2026-12-08) / **v2.2.0** (2026-10-05): LLM-provider refresh, sandbox containment fix (CVE-2026-14784), multi-instance deploy. No new attacker technique; the sandbox fix is hardening on their side.
- **redamon v8.2.1** (2026-12-30): two security fixes in CodeFix — patch release, not a capability.
- **hexstrike-ai, DeepAudit**: no reachable releases endpoint; nothing new confirmed.
- **ARTEX fork ecosystem** (CSA note 2026-11-16): original repo withdrawn 2026-10-08 after in-the-wild abuse (GTIG UNC7228 / Storm-0940 overlap, FBI FLASH-20261113-001); 12k+ forks, successors at v0.3.29+. Ledger/bench implication: our pinned ARTEX research build stays on the archived upstream tag; do not chase forks. No new *technique* in the note itself.
- **Landscape lists**: Yeti-791 added a defender-side honeypot/papers section (incl. "A Gingerbread House for LLM Agents", arXiv:2611.07611 — source-planned static honeypots + shadow copy; and arXiv:2611.22589, narrative-coherence deception). Both are defense-side; the Gingerbread House ARTEX 0/20-vs-15/20 result is useful bench calibration data for our own scoreboard, not an attacker tool. scadastrangelove 2026-12-26 curation and Puliczek 2026-12-28..30 additions are scanner/defense content. ThreatDefence 2026-12-29/31 added Strix + Pentest-Swarm-AI indicators and BountyForge/OpenHack rules — detection content, confirms those frameworks are being signatured in the wild.

## Evolution-mandate review (2027-01-01)

No prior countermeasure rows existed to invalidate — this is the first
ledger entry. Going forward: any new finding that reaches the
simulation-bait, enumeration, corruption, or canonicalization classes
must be checked against the v2 absorptions above before a new pattern is
added; absorption behavior (never confirm/deny, never echo, seeded
latency) is the invariant, not the specific bait list.
