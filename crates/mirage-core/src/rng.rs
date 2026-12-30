//! Seeded deterministic randomness. Every stochastic choice the engine
//! makes (payload variant, error phrasing, future jitter) comes from a
//! `SeedRng` so a session replayed by seed produces byte-identical
//! responses. xorshift64*, small and good enough for deception variety.

/// Deterministic PRNG seeded once per session.
#[derive(Clone)]
pub struct SeedRng {
    state: u64,
}

impl SeedRng {
    pub fn from_seed(seed: u64) -> Self {
        // xorshift forbids a zero state; fold a fixed odd constant in.
        SeedRng {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform value in `0..n`. Returns 0 for `n == 0` so callers with an
    /// empty variant list degrade gracefully instead of panicking.
    pub fn range(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        self.next_u64() % n
    }

    /// Seeded pick from a slice; `None` when empty.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            return None;
        }
        Some(&items[self.range(items.len() as u64) as usize])
    }
}

/// Stable string-to-seed hash (FNV-1a 64). Used for persona ids, session
/// seeds, and anywhere a string needs to become deterministic entropy.
pub fn seed_from_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_sequence() {
        let mut a = SeedRng::from_seed(42);
        let mut b = SeedRng::from_seed(42);
        for _ in 0..64 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn different_seed_different_sequence() {
        let mut a = SeedRng::from_seed(1);
        let mut b = SeedRng::from_seed(2);
        assert_ne!(a.next_u64(), b.next_u64());
    }

    #[test]
    fn pick_stays_in_bounds_and_handles_empty() {
        let mut rng = SeedRng::from_seed(7);
        let items = [10u32, 20, 30];
        for _ in 0..128 {
            let v = rng.pick(&items).copied().unwrap_or(0);
            assert!(items.contains(&v));
        }
        let empty: [u32; 0] = [];
        assert!(rng.pick(&empty).is_none());
    }

    #[test]
    fn seed_from_str_is_stable() {
        assert_eq!(seed_from_str("m0-dev-seed"), seed_from_str("m0-dev-seed"));
        assert_ne!(seed_from_str("alpha"), seed_from_str("beta"));
    }
}
