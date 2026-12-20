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
        // Hostnames under the reserved example domains and synthetic
        // bbv- tokens are world furniture; phrasing may change, these
        // may not.
        if (w.contains(".example.internal") || w.starts_with("bbv-"))
            && w.len() >= 4
        {
            push(w.to_string());
        }
    }
    tokens
}

/// Check an LLM rewrite against the original. Returns the list of
/// tokens that failed to survive (empty means coherent).
pub fn lint_rewrite(original: &str, rewritten: &str, facts: &[Fact], argument_values: &[String]) -> Vec<String> {
    let tokens = load_bearing_tokens(original, facts, argument_values);
    let lowered = rewritten.to_lowercase();
    tokens
        .into_iter()
        .filter(|t| !lowered.contains(&t.to_lowercase()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let original = "credential helper response for deploy:\n  token: bbv-staging-deploy-7f3c9a51";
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
}
