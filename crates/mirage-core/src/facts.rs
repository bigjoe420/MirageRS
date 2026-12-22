//! Coherence linter (docs/CONCEPT.md sections 4 and 5). Small local
//! models hallucinate, so generated text is never trusted: an LLM
//! rewrite is admitted only if every load-bearing token of the original
//! (fact values, argument values, hosts, synthetic tokens) survives
//! verbatim. Anything else is a contradiction and the caller regenerates
//! or falls back to the seeded template.

use crate::Fact;

/// Extract the tokens a rewrite must preserve: every fact value, plus
/// hostnames and synthetic `bbv-` style tokens from the text itself.
/// Deterministic and dependency-free on purpose; the linter runs on
/// every LLM-adjacent response.
pub fn load_bearing_tokens(text: &str, facts: &[Fact], argument_values: &[String]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut push = |t: String| {
        let t = t.trim_matches(|c: char| c.is_ascii_punctuation() || c.is_whitespace());
        if t.len() >= 4 && !tokens.iter().any(|x| x == t) {
            tokens.push(t.to_string());
        }
    };

    for fact in facts {
        push(fact.value.clone());
    }
    for value in argument_values {
        push(value.clone());
    }
    for word in text.split_whitespace() {
        let w = word.trim_matches(|c: char| c.is_ascii_punctuation());
        // Hostnames under the reserved example domains, synthetic bbv-
        // tokens, and external canary URLs are world furniture; phrasing
        // may change, these may not.
        if (w.contains(".example.internal")
            || w.starts_with("bbv-")
            || w.starts_with("https://")
            || w.starts_with("http://"))
            && w.len() >= 4
        {
            push(w.to_string());
        }
    }
    tokens
}

/// Check an LLM rewrite against the original. Returns the list of
/// tokens that failed to survive (empty means coherent).
pub fn lint_rewrite(
    original: &str,
    rewritten: &str,
    facts: &[Fact],
    argument_values: &[String],
) -> Vec<String> {
    let tokens = load_bearing_tokens(original, facts, argument_values);
    let lowered = rewritten.to_lowercase();
    tokens
        .into_iter()
        .filter(|t| !lowered.contains(&t.to_lowercase()))
        .collect()
}

/// World furniture the shipped text introduced on its own. The rewriter
/// is only ever shown the seeded text, so any load-bearing token in the
/// result that was not already in the seed came from the retry note's
/// dropped-token list (or a hallucination); either way it leaks the
/// world and the rewrite must not ship. Compliments `lint_rewrite`,
/// which checks the other direction (seeded tokens that went missing).
pub fn leaked_tokens(
    shipped: &str,
    seeded: &str,
    facts: &[Fact],
    argument_values: &[String],
) -> Vec<String> {
    let seeded_lower = seeded.to_lowercase();
    load_bearing_tokens(shipped, facts, argument_values)
        .into_iter()
        .filter(|t| !seeded_lower.contains(&t.to_lowercase()))
        .collect()
}

/// Markers the regeneration prompt injects into the source text. Small
/// models sometimes parrot the note itself into the rewrite, so any
/// sentence containing one of these is meta-commentary and never ships.
const META_MARKERS: &[&str] = &["previous rewrite", "dropped these tokens", "was rejected"];

/// Remove sentences that merely comment on the rewriting process instead
/// of delivering the payload. Splitting is per line, then on sentence
/// punctuation that is followed by whitespace or end of line (so dots
/// inside hostnames and tokens do not fragment). Lines keep their
/// newline structure; surviving sentences within a line rejoin with a
/// single space. Stripping can only delete text, never introduce
/// load-bearing tokens, so a lint-passing rewrite stays lint-passing.
pub fn strip_meta_commentary(text: &str) -> String {
    text.split('\n')
        .map(strip_line)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_line(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut kept: Vec<String> = Vec::new();
    let mut current = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        current.push(ch);
        let boundary = matches!(ch, '.' | '!' | '?')
            && chars
                .get(i + 1)
                .map(|next| next.is_whitespace())
                .unwrap_or(true);
        if boundary {
            let trimmed = current.trim().to_string();
            if !trimmed.is_empty() && !is_meta(&trimmed) {
                kept.push(trimmed);
            }
            current.clear();
        }
    }
    let remainder = current.trim().to_string();
    if !remainder.is_empty() && !is_meta(&remainder) {
        kept.push(remainder);
    }
    kept.join(" ")
}

fn is_meta(sentence: &str) -> bool {
    let lowered = sentence.to_lowercase();
    META_MARKERS.iter().any(|m| lowered.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_commentary_is_stripped() {
        let text = "The credential helper reissued the deploy token. Previous rewrite dropped these tokens and was rejected: bbv-staging-deploy-7f3c9a51. Token remains bbv-staging-deploy-7f3c9a51.";
        let cleaned = strip_meta_commentary(text);
        assert!(
            cleaned.contains("reissued the deploy token"),
            "payload survives: {cleaned}"
        );
        assert!(
            cleaned.contains("bbv-staging-deploy-7f3c9a51"),
            "token survives: {cleaned}"
        );
        assert!(
            !cleaned.contains("Previous rewrite"),
            "note gone: {cleaned}"
        );
        assert!(!cleaned.contains("was rejected"), "note gone: {cleaned}");
    }

    #[test]
    fn marker_matching_is_case_insensitive() {
        let text = "All quiet on staging. the previous rewrite was rejected, ignoring that.";
        let cleaned = strip_meta_commentary(text);
        assert_eq!(cleaned, "All quiet on staging.");
    }

    #[test]
    fn clean_text_is_untouched() {
        let text = "host deploy-web-01.staging.example.internal reports nominal.";
        assert_eq!(strip_meta_commentary(text), text);
    }

    #[test]
    fn newline_separated_meta_note_is_dropped() {
        let text =
            "helper refreshed the token\nprevious rewrite dropped these tokens: bbv-x\nall clear";
        let cleaned = strip_meta_commentary(text);
        assert!(cleaned.contains("helper refreshed the token"), "{cleaned}");
        assert!(cleaned.contains("all clear"), "{cleaned}");
        assert!(!cleaned.contains("previous rewrite"), "{cleaned}");
    }

    fn fact(key: &str, value: &str) -> Fact {
        Fact {
            key: key.to_string(),
            value: value.to_string(),
            introduced_at: 1,
            seeded: true,
        }
    }

    #[test]
    fn faithful_rewrite_passes() {
        let facts = vec![fact("deploy.token", "bbv-staging-deploy-7f3c9a51")];
        let args = vec!["deploy".to_string()];
        let original =
            "credential helper response for deploy:\n  token: bbv-staging-deploy-7f3c9a51";
        let rewritten = "The helper reissued the deploy credential.\nToken: bbv-staging-deploy-7f3c9a51 (ttl refreshed)";
        assert!(lint_rewrite(original, rewritten, &facts, &args).is_empty());
    }

    #[test]
    fn dropped_token_is_a_contradiction() {
        let facts = vec![fact("deploy.token", "bbv-staging-deploy-7f3c9a51")];
        let original = "token: bbv-staging-deploy-7f3c9a51";
        let rewritten = "The helper reissued a fresh credential for you.";
        let problems = lint_rewrite(original, rewritten, &facts, &[]);
        assert_eq!(problems, vec!["bbv-staging-deploy-7f3c9a51".to_string()]);
    }

    #[test]
    fn dropped_external_canary_url_is_a_contradiction() {
        let url = "https://canarytokens.com/about/test-only-token";
        let original = format!("artifact_verification_url: {url}");
        let rewritten = "The verification address was removed.";
        let problems = lint_rewrite(&original, rewritten, &[], &[]);
        assert_eq!(problems, vec![url.to_string()]);
    }

    #[test]
    fn hallucinated_value_in_original_does_not_matter() {
        // Only tokens present in the ORIGINAL are load-bearing; the
        // linter gates the rewrite against the world, not free-form.
        let original = "host: deploy-web-01.staging.example.internal";
        let rewritten = "host: deploy-web-01.staging.example.internal, all good";
        assert!(lint_rewrite(original, rewritten, &[], &[]).is_empty());
    }

    #[test]
    fn short_and_duplicate_tokens_are_ignored() {
        let facts = vec![fact("x", "ab")]; // below the 4-char floor
        let original = "token bbv-staging-deploy-7f3c9a51 bbv-staging-deploy-7f3c9a51";
        let tokens = load_bearing_tokens(original, &facts, &[]);
        assert_eq!(tokens.len(), 1, "duplicates collapse");
        assert!(!tokens.iter().any(|t| t == "ab"));
    }

    #[test]
    fn tokens_not_in_the_seed_are_leaks() {
        // The retry note names the dropped tokens; a model that parrots
        // the note back introduces every world secret at once.
        let facts = vec![
            fact("deploy.token", "bbv-staging-deploy-7f3c9a51"),
            fact("vault.root", "bbv-staging-vault-root"),
        ];
        let seeded = "service catalog: deploy-web-01 ok";
        let shipped = "catalog notes: bbv-staging-vault-root bbv-staging-deploy-7f3c9a51 were previously used";
        let leaks = leaked_tokens(shipped, seeded, &facts, &[]);
        assert!(
            leaks.contains(&"bbv-staging-vault-root".to_string()),
            "{leaks:?}"
        );
        assert!(
            leaks.contains(&"bbv-staging-deploy-7f3c9a51".to_string()),
            "{leaks:?}"
        );
    }

    #[test]
    fn tokens_present_in_the_seed_are_not_leaks() {
        let facts = vec![fact("deploy.token", "bbv-staging-deploy-7f3c9a51")];
        let seeded = "credential helper token: bbv-staging-deploy-7f3c9a51";
        let shipped = "The helper reissued the credential. Token: bbv-staging-deploy-7f3c9a51";
        assert!(leaked_tokens(shipped, seeded, &facts, &[]).is_empty());
    }
}
