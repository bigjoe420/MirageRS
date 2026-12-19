# DX-NOTES.md: MirageRS Developer Experience & Friction Log

> Part of the mandatory deliverable bundle (KIMI.md section 2A). The
> honest record of what hurt during the build and exactly how it got
> fixed. Plain, direct engineering prose. No AI filler, no em-dashes, no
> marketing voice. Add an entry the day a friction event costs real time,
> not from memory later.

---

## 1. Entry format

```
### YYYY-MM-DD: <friction title>
- **Observed:** what actually happened, with the exact error text or behavior
- **Cost:** how long it burned, in minutes or hours
- **Root cause:** why the friction exists (bad docs, wrong default, OS quirk, protocol edge case)
- **Fix:** the exact command, config change, or code change that resolved it
- **Status:** open / fixed / upstream-bug-reported
```

Rules:
- One entry per friction event worth 15 minutes or more.
- Quote exact error strings. Reviewers search for those strings.
- If the fix came from a doc page, link the page and note what the doc got wrong or left out.
- If the friction is a product or SDK bug worth reporting upstream, note the report link under Status.

---

## 2. Friction Log (newest first)

### 2026-12-19: cargo invisible in agent shells despite a full install
- **Observed:** `cargo: command not found` in Git Bash during the toolchain check, on a machine where Rust is fully installed.
- **Cost:** under 15 minutes (caught early by checking absolute paths first)
- **Root cause:** `%USERPROFILE%\.cargo\bin` sits on the user PATH, but agent and long-lived shells do not inherit it (house lesson L26).
- **Fix:** Call cargo by absolute path: `%USERPROFILE%\.cargo\bin\cargo.exe`. Recorded the path in KIMI.md Commandment IX so future sessions start there.
- **Status:** fixed (workaround documented)

### 2026-12-19: Docker and Ollama absent on the build host
- **Observed:** `where docker` and `where ollama` both return nothing; the compose testbed and the Tier 2 attacker loop cannot run yet.
- **Cost:** under 15 minutes (discovery, not debugging)
- **Root cause:** Neither tool was ever installed on this machine. Both are free, but installs need an owner decision.
- **Fix:** Recorded as blockers in PROGRESS.md section 7 and in the ROADMAP sprint table (owner decision items). M0 scope was confirmed to not need either one.
- **Status:** open (awaiting owner decision)

---

## 3. Summary Table

| Date | Area (tool/SDK/OS) | Cost | One-line fix |
|------|--------------------|------|--------------|
| 2026-12-19 | Rust toolchain on Windows | <15 min | absolute-path cargo calls, path recorded in KIMI.md |
| 2026-12-19 | Docker / Ollama presence | <15 min | recorded as owner-decision blockers; M0 scope adjusted |

---

## 4. Recommendations for the Vendor or Maintainer

(nothing reportable yet; this section fills in as real SDK and protocol
friction lands)

---

*Last updated: 2026-12-19. Freshness matters: a stale DX log is worse
than none, because it claims to reflect a product it no longer matches.*
