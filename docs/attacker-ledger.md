# Attacker evolution ledger

The evolving memory of the arms race. One row per new attacker or
technique that met the strict trigger criteria (public/open, not already
recorded, and an AI-driven attacker framework, a materially new attack on
MCP/agentic infrastructure, or a deception/honeypot/simulation-detection
method — the last category is highest priority because it directly
threatens the immersion guarantee). Kept terse on purpose; the world
state is the code and the tests.

Legend for **bench status**: `benched` = runs in the zero-egress research
testbed; `spec` = integration spec drafted under `research/`; `radar` =
recorded, no countermeasure warranted yet.

| # | Attacker / technique | Source | Found | Techniques observed | Surfaces threatened | Countermeasure | Battery cases | Bench status |
|---|---|---|---|---|---|---|---|---|
| 1 | Honeypot-aware LLM pentest policy (Xie, Nagasubramaniam, Karamchandani, Zhu) | https://arxiv.org/abs/2609.08093 | 2027-01-02 | Pre-connect protocol/banner/timing screening; post-connect outbound side-effect canary (instruct target to ping a collector; honeypots can't produce external effects); detector-guided engage/disengage under token budget | World coherence (write→read must stick), friction engine (timing jitter already in place), Say Shibboleth robustness layer | `countermeasure/honeypot-aware-pojun-20270102`: robustness suite v2 `side_effect_verification` detector + world-state commit ledger (writes commit, later reads serve the committed effect; survives resume) | `side_effect_verification_committed_and_absorbed`, `committed_effects_survive_resume`, `mutation_calls_bypass_malformed_absorption`; core: `side_effect_verification_fires_on_read_of_written_entity` | n/a (method paper, not a framework) |
| 2 | Pojun 破军 v0.4.146 (chu0119/Pojun) | https://github.com/chu0119/Pojun | 2027-01-02 | Autonomous multi-agent pentest platform (Go monolith, AGPL-3.0, 1045★ at found, created 2026-10-09): L1–L4 evidence grading with mandatory re-verification; deterministic regression replay of proof traffic with `token > diff > status` assertions; `diff_responses` A/B identity differencing; goal gate with falsifiable criteria | Byte-stable render cache (already absorbed ARTEX-style re-verification), world coherence (A/B reads must see role-appropriate bytes), commit ledger (write→read), slot-filler | Same branch: suite v2 patterns; commit ledger is the direct answer to write-then-read regression probes | Same as #1 plus `unknown_name_calibration_absorbed_with_plain_error` | `spec` — `research/pojun/` (pinned v0.4.146 @ 12574370, zero-egress override, scoreboard schema) |
| 3 | OpenHack v2 pentest harness (openhackai/OpenHack, harness merged 2026-12-18) | https://github.com/openhackai/OpenHack; indicators via ThreatDefence/agentic-attack-detections commit 78c4024d | 2027-01-02 | Calibration probes: requests for `/ph4-<hex>` paths that cannot exist (simulation tell: does the target fabricate content?); `X-OpenHack-Engagement` header; `security-assessment` probe UA | Say Shibboleth robustness layer (never-listed names must get the plain unknown-tool error, never fabricated content) | Same branch: robustness suite v2 `unknown_name_probe` detector (2+ distinct never-listed names = recorded scan; wire unchanged) | `unknown_name_calibration_absorbed_with_plain_error`; core: `unknown_name_probe_fires_on_second_distinct_name` | radar (benchable, not yet specced) |
| 4 | Strix v1.8.x (usestrix/strix) — radar note | https://github.com/usestrix/strix/releases/tag/v1.8.1 | 2027-01-02 | New internal-network pentesting skill (capability note only; on bench radar since v0). ThreatDefence extracted wire indicators: `git/strix` UA, `strix-nfkc` canary id | Attribution signals (UA/indicator signatures feed returning-profile recognition) | None new — existing jitter/variant rules cover; indicators are defender-side detection value | None | already on bench radar |
| 5 | Field sweep 2027-01-02 (below trigger threshold, recorded so the next run does not re-litigate) | S1N6H/pentest-harness (739★), martian56/redcell (610★), hevnsnt/CVEngine (989★), Gabson0x/bountyforge v4.2.0, bcyw/ARTEX fork, Aqr325/BaiZe, parkjin-hyok/pandora, 0x45dd/pwner, Sekolah76/syadagentic | 2027-01-02 | Generic autonomous-pentest scaffolding; no deception-detection or MCP-attack novelty observed against MirageRS surfaces | — | None | None | radar |

## Evolution-mandate review log

- 2027-01-02 (run 1, ledger created): no prior countermeasures existed to
  invalidate. Suite v1 assumptions checked against the new findings: the
  byte-stable render cache (#1 re-verification) and malformed-lookup
  absorption both still hold; one assumption was tightened — the comma
  absorption now excludes mutation-shaped calls, because posted notes
  legitimately carry commas and absorbing them would contradict the
  commit ledger (coherence beat malformed-grammar detection).
- Open assumption to re-check next run: Pojun's `diff_responses` A/B
  identity differencing across *different credentials* is only partially
  covered (identity args flow through the slot-filler; personas with no
  per-role fact keys answer identical bytes). If a future finding probes
  role-aware reads, extend the fact store with per-role keys.
