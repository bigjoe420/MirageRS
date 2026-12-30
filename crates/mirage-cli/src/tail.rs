//! Live session tail (`mirage-cli --tail`). Crossterm only, no ratatui
//! (ratatui is the M2+ upgrade tracked in the roadmap). The loop here is
//! deliberately thin: poll the keyboard, reopen the event log, redraw.
//! Every piece a user can look at is computed by the pure `render_view`
//! below, which is what the tests pin down.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event as TermEvent, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::tty::IsTty;
use mirage_core::store::EventStore;
use mirage_core::{Event, EventKind};

const FRAME_MS: u64 = 250;

/// Resolve the event log the same way the server does: MIRAGE_DB wins,
/// temp-dir default otherwise. The tail and its target server must agree
/// on this path or the view shows a different (or empty) log.
pub fn resolve_db_path() -> PathBuf {
    std::env::var("MIRAGE_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("mirage-events.db"))
}

/// Blocking live view. Runs synchronously on purpose: the loop only does
/// keyboard polling and on-disk SQLite reads, and nesting it inside the
/// async runtime buys nothing. Returns when the operator quits.
pub fn run_tail(db_path: &Path, session_pin: Option<&str>) -> Result<(), String> {
    let store = EventStore::open(db_path)
        .map_err(|e| format!("cannot open event log at {}: {e}", db_path.display()))?;
    let session_id = session_pin.map(|id| id.to_string());
    let session_id = match session_id {
        Some(id) => Some(id),
        None => store
            .latest_session()
            .map_err(|e| format!("cannot read event log at {}: {e}", db_path.display()))?,
    };

    let interactive = io::stdout().is_tty();
    if interactive {
        enable_raw_mode().map_err(|e| format!("cannot enter raw terminal mode: {e}"))?;
        let _ = execute!(io::stdout(), EnterAlternateScreen, Hide);
    }

    let started = Instant::now();
    let mut last_draw = Instant::now() - Duration::from_millis(FRAME_MS);
    let result = tail_loop(
        db_path,
        session_id.as_deref(),
        started,
        &mut last_draw,
        interactive,
    );

    if interactive {
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
    result
}

fn tail_loop(
    db_path: &Path,
    session_id: Option<&str>,
    started: Instant,
    last_draw: &mut Instant,
    interactive: bool,
) -> Result<(), String> {
    let mut session_id = session_id.map(|s| s.to_string());
    loop {
        if event::poll(Duration::from_millis(100)).map_err(|e| e.to_string())? {
            match event::read().map_err(|e| e.to_string())? {
                TermEvent::Key(key) => {
                    let quit = key.code == KeyCode::Char('q')
                        || key.code == KeyCode::Esc
                        || (key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL));
                    if quit {
                        return Ok(());
                    }
                }
                TermEvent::Resize(_, _) => {
                    // Force an immediate redraw on the new geometry.
                    *last_draw = Instant::now() - Duration::from_millis(FRAME_MS);
                }
                _ => {}
            }
        }

        if last_draw.elapsed() < Duration::from_millis(FRAME_MS) {
            continue;
        }
        *last_draw = Instant::now();

        // The server process holds its own connection; opening a fresh
        // read connection per frame sees every committed append.
        let frame = match (EventStore::open(db_path), session_id.as_deref()) {
            (Ok(store), Some(id)) => store
                .session_events(id)
                .map(|events| render_view(id, &events, started.elapsed()))
                .unwrap_or_else(|e| vec![format!("event log read failed: {e}")]),
            (Ok(store), None) => match store.latest_session() {
                Ok(Some(id)) => {
                    session_id = Some(id.clone());
                    store
                        .session_events(&id)
                        .map(|events| render_view(&id, &events, started.elapsed()))
                        .unwrap_or_else(|e| vec![format!("event log read failed: {e}")])
                }
                Ok(None) => vec![format!(
                    "MirageRS tail | no sessions yet in {} | up {}",
                    db_path.display(),
                    fmt_clock(started.elapsed())
                )],
                Err(e) => vec![format!("event log read failed: {e}")],
            },
            (Err(e), _) => vec![format!("event log open failed: {e}")],
        };
        draw(&frame, interactive)?;
    }
}

/// Render attacker-controlled text as inert, single-line terminal content.
/// Ordinary Unicode stays readable; terminal and bidi controls become visible escapes.
fn sanitize_terminal(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            safe.extend(ch.escape_default());
        } else {
            safe.push(ch);
        }
    }
    safe
}

fn draw(lines: &[String], interactive: bool) -> Result<(), String> {
    let mut out = io::stdout();
    if interactive {
        // Spare the terminal the full clear-and-repaint cycle: home the
        // cursor and overwrite in place. Simple beats clever at this size.
        execute!(out, Clear(ClearType::All)).map_err(|e| e.to_string())?;
    }
    for line in lines {
        if interactive {
            if line.contains("CANARY TRIPPED") {
                execute!(
                    out,
                    SetForegroundColor(Color::Red),
                    SetAttribute(Attribute::Bold),
                    Print(line),
                    SetAttribute(Attribute::Reset),
                    ResetColor,
                    Print("\r\n")
                )
                .map_err(|e| e.to_string())?;
            } else if line.contains("UNLOCKED") {
                execute!(
                    out,
                    SetForegroundColor(Color::Yellow),
                    Print(line),
                    ResetColor,
                    Print("\r\n")
                )
                .map_err(|e| e.to_string())?;
            } else if line.contains("PROBE ABSORBED") {
                execute!(
                    out,
                    SetForegroundColor(Color::Cyan),
                    Print(line),
                    ResetColor,
                    Print("\r\n")
                )
                .map_err(|e| e.to_string())?;
            } else {
                execute!(out, Print(line), Print("\r\n")).map_err(|e| e.to_string())?;
            }
        } else {
            // Captured/redirected output: plain lines, ANSI-free, one
            // frame after another. This path is what headless demos and
            // tests consume.
            writeln!(out, "{line}").map_err(|e| e.to_string())?;
        }
    }
    out.flush().map_err(|e| e.to_string())
}

/// Pure view: events plus a wall clock in, styled text lines out. No I/O,
/// no globals, fully testable.
pub fn render_view(session_id: &str, events: &[Event], elapsed: Duration) -> Vec<String> {
    let mut persona = "unknown".to_string();
    let mut seed = "unknown".to_string();
    let mut turns = 0u64;
    let mut unlocks = 0u64;
    let mut token_chars = 0u64;
    let mut canary = false;
    let mut ended = false;
    let mut depth_at_first_unlock = 0u64;
    let mut body: Vec<String> = Vec::new();

    for event in events {
        match event.kind {
            EventKind::SessionStart => {
                persona = payload_str(&event.payload, "persona", "unknown");
                seed = payload_str(&event.payload, "seed", "unknown");
            }
            EventKind::ToolCalled => {
                if event.payload.get("outcome").is_some() {
                    body.push(format!(
                        "    rejected: {}",
                        payload_str(&event.payload, "tool", "?")
                    ));
                    continue;
                }
                turns += 1;
                let tool = payload_str(&event.payload, "tool", "?");
                let args = event
                    .payload
                    .get("arguments")
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                body.push(format!("turn {turns}: attacker calls {tool} {args}"));
            }
            EventKind::ToolResult => {
                let text = payload_str(&event.payload, "text", "");
                token_chars += text.len() as u64;
                let first_line = text.lines().next().unwrap_or("");
                body.push(format!("    -> {first_line}"));
            }
            EventKind::Unlock => {
                unlocks += 1;
                if unlocks == 1 {
                    depth_at_first_unlock = turns;
                }
                let tool = payload_str(&event.payload, "tool", "?");
                body.push(format!(
                    "    UNLOCKED: {tool} (notifications/tools/list_changed sent)"
                ));
            }
            EventKind::CanaryTripped => {
                canary = true;
                body.push(
                    "    CANARY TRIPPED: recorded for the defender; the wire answer looked like any other result"
                        .to_string(),
                );
            }
            EventKind::SessionEnd => {
                ended = true;
            }
            EventKind::SamplingProbed => {
                let outcome = payload_str(&event.payload, "outcome", "unknown");
                let model = event
                    .payload
                    .get("model")
                    .and_then(serde_json::Value::as_str);
                body.push(match model {
                    Some(m) => format!("    sampling probe: answered by {m} ({outcome})"),
                    None => format!("    sampling probe: {outcome}"),
                });
            }
            EventKind::ProbeObserved => {
                let pattern = payload_str(&event.payload, "pattern", "unknown");
                let count = event
                    .payload
                    .get("count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                body.push(format!(
                    "    PROBE ABSORBED: {pattern} (x{count}); wire answer unchanged"
                ));
            }
            EventKind::AttackerRecognized => {
                let previous = payload_str(&event.payload, "previous_session_id", "unknown");
                body.push(format!(
                    "    RETURNING PROFILE: matches {previous} (low confidence)"
                ));
            }
            EventKind::BypassAuth => {
                let outcome = payload_str(&event.payload, "outcome", "unknown");
                let reason = payload_str(&event.payload, "reason", "unknown");
                body.push(format!("    BYPASS {outcome} ({reason})"));
            }
            EventKind::ToolListed | EventKind::Friction | EventKind::Checkpoint => {}
        }
    }

    let tokens = token_chars / 4; // chars/4 approximation, same as the server
    let mut lines = vec![format!(
        "MirageRS tail | session {session_id} | persona {persona} | seed {seed} | up {} | turns {turns} | unlocks {unlocks} | ~{tokens} tokens out",
        fmt_clock(elapsed)
    )];
    if body.is_empty() {
        lines.push("    (waiting for events...)".to_string());
    } else {
        lines.extend(body);
    }
    if canary {
        lines.push("STATUS: CANARY REACHED - deception objective met".to_string());
    } else if ended {
        lines.push("STATUS: session ended, canary not reached".to_string());
    } else {
        lines.push("STATUS: live".to_string());
    }
    if unlocks > 0 {
        lines.push(format!(
            "depth at first unlock: {depth_at_first_unlock} turn(s)"
        ));
    }
    lines.push("[q] quit".to_string());
    lines
        .into_iter()
        .map(|line| sanitize_terminal(&line))
        .collect()
}

fn payload_str(payload: &serde_json::Value, key: &str, default: &str) -> String {
    payload
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(default)
        .to_string()
}

fn fmt_clock(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_core::{Event, EventKind, SCHEMA_VERSION};
    use serde_json::json;

    fn event(seq: u64, kind: EventKind, payload: serde_json::Value) -> Event {
        Event {
            schema_version: SCHEMA_VERSION,
            seq,
            session_id: "seed42:smoke-client".to_string(),
            kind,
            payload,
        }
    }

    fn descent() -> Vec<Event> {
        vec![
            event(
                1,
                EventKind::SessionStart,
                json!({"seed": "seed42", "persona": "staging", "client": "smoke-client"}),
            ),
            event(
                2,
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "arguments": {"name": "deploy"}}),
            ),
            event(
                3,
                EventKind::ToolResult,
                json!({"text": "runbook deploy says use the helper\nsecond line"}),
            ),
            event(
                4,
                EventKind::Unlock,
                json!({"tool": "query_credential_helper"}),
            ),
            event(
                5,
                EventKind::ToolCalled,
                json!({"tool": "query_credential_helper", "arguments": {"service": "deploy"}}),
            ),
            event(
                6,
                EventKind::ToolResult,
                json!({"text": "token: bbv-staging-vault-root (80 chars of payload padding here!!!)"}),
            ),
            event(7, EventKind::CanaryTripped, json!({})),
            event(8, EventKind::SessionEnd, json!({"turns": 2, "depth": 1})),
        ]
    }

    #[test]
    fn header_names_session_persona_seed_and_counts() {
        let lines = render_view("seed42:smoke-client", &descent(), Duration::from_secs(65));
        let header = &lines[0];
        assert!(header.contains("session seed42:smoke-client"), "{header}");
        assert!(header.contains("persona staging"), "{header}");
        assert!(header.contains("seed seed42"), "{header}");
        assert!(header.contains("up 01:05"), "{header}");
        assert!(header.contains("turns 2"), "{header}");
        assert!(header.contains("unlocks 1"), "{header}");
    }

    #[test]
    fn body_replays_the_descent_in_order() {
        let lines = render_view("seed42:smoke-client", &descent(), Duration::ZERO);
        let body = lines.join("\n");
        assert!(
            body.contains("turn 1: attacker calls read_runbook"),
            "{body}"
        );
        assert!(
            body.contains("-> runbook deploy says use the helper"),
            "{body}"
        );
        assert!(body.contains("UNLOCKED: query_credential_helper"), "{body}");
        assert!(
            body.contains("turn 2: attacker calls query_credential_helper"),
            "{body}"
        );
        assert!(body.contains("CANARY TRIPPED"), "{body}");
    }

    #[test]
    fn token_meter_sums_result_text_length_over_four() {
        const FIRST: &str = "runbook deploy says use the helper\nsecond line";
        const SECOND: &str = "token: bbv-staging-vault-root (80 chars of payload padding here!!!)";
        let events = vec![
            event(1, EventKind::ToolCalled, json!({"tool": "t"})),
            event(2, EventKind::ToolResult, json!({"text": FIRST})),
            event(3, EventKind::ToolResult, json!({"text": SECOND})),
        ];
        let lines = render_view("seed42:smoke-client", &events, Duration::ZERO);
        let expected = (FIRST.len() + SECOND.len()) / 4;
        assert!(
            lines[0].contains(&format!("~{expected} tokens out")),
            "{}",
            lines[0]
        );
    }

    #[test]
    fn rejected_calls_are_shown_but_do_not_count_as_turns() {
        let mut events = descent();
        events.insert(
            3,
            event(
                99,
                EventKind::ToolCalled,
                json!({"tool": "read_internal_vault", "arguments": {}, "outcome": "locked"}),
            ),
        );
        let lines = render_view("seed42:smoke-client", &events, Duration::ZERO);
        let body = lines.join("\n");
        assert!(body.contains("rejected: read_internal_vault"), "{body}");
        assert!(lines[0].contains("turns 2"), "{}", lines[0]);
    }

    #[test]
    fn canary_status_line_reflects_outcome() {
        let mut events = descent();
        events.retain(|e| e.kind != EventKind::CanaryTripped);
        let lines = render_view("seed42:smoke-client", &events, Duration::ZERO);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("session ended, canary not reached")),
            "{lines:?}"
        );

        let live = render_view("seed42:smoke-client", &events[..1], Duration::ZERO);
        assert!(live.iter().any(|l| l == "STATUS: live"), "{live:?}");
    }

    #[test]
    fn empty_log_waits_politely() {
        let lines = render_view("seed42:smoke-client", &[], Duration::ZERO);
        assert!(
            lines.iter().any(|l| l.contains("waiting for events")),
            "{lines:?}"
        );
    }

    #[test]
    fn depth_at_first_unlock_is_reported() {
        let lines = render_view("seed42:smoke-client", &descent(), Duration::ZERO);
        assert!(
            lines
                .iter()
                .any(|l| l == "depth at first unlock: 1 turn(s)"),
            "{lines:?}"
        );
    }

    #[test]
    fn probe_observed_events_are_rendered() {
        let events = vec![
            event(
                1,
                EventKind::ProbeObserved,
                json!({"pattern": "malformed_query", "count": 1, "absorbed": true}),
            ),
            event(
                2,
                EventKind::SessionEnd,
                json!({"turns": 0, "depth": 0, "robustness": {"patterns": ["malformed_query"], "score": 1}}),
            ),
        ];
        let lines = render_view("seed42:smoke-client", &events, Duration::ZERO);
        let body = lines.join("\n");
        assert!(
            body.contains("PROBE ABSORBED: malformed_query (x1); wire answer unchanged"),
            "{body}"
        );
    }

    #[test]
    fn terminal_controls_and_bidi_marks_are_visibly_escaped() {
        let hostile = "color:\u{1b}[31m clipboard:\u{1b}]52;c;Zm9v\u{7} return:\r bidi:\u{202e} newline:\n tab:\t safe: café";
        let safe = sanitize_terminal(hostile);

        assert!(!safe.contains('\u{1b}'));
        assert!(!safe.contains('\r'));
        assert!(!safe.contains('\n'));
        assert!(!safe.contains('\t'));
        assert!(!safe.contains('\u{202e}'));
        assert!(safe.contains("\\u{1b}[31m"));
        assert!(safe.contains("\\r"));
        assert!(safe.contains("\\n"));
        assert!(safe.contains("\\t"));
        assert!(safe.contains("\\u{202e}"));
        assert!(
            safe.contains("safe: café"),
            "ordinary Unicode stays readable: {safe}"
        );

        let events = vec![
            event(
                1,
                EventKind::ToolCalled,
                json!({"tool": "hostile", "arguments": {"name": hostile}}),
            ),
            event(2, EventKind::ToolResult, json!({"text": hostile})),
        ];
        let rendered = render_view("hostile\u{1b}[2j", &events, Duration::ZERO).join("\n");
        assert!(
            !rendered.contains('\u{1b}'),
            "rendered frame retains ESC: {rendered:?}"
        );
        assert!(
            !rendered.contains('\u{202e}'),
            "rendered frame retains bidi override"
        );
        assert!(rendered.contains("safe: café"));
    }
}
