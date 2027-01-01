use std::collections::BTreeMap;
use std::fmt;

use crate::SignedRootCert;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochPolicyError {
    EpochOutOfRange,
    EpochBelowMinimum,
    EpochRegression,
    RootMismatch,
    SameEpochKeyConflict,
    CrossEpochKeyReuse,
}

impl fmt::Display for EpochPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EpochOutOfRange => "epoch_out_of_range",
            Self::EpochBelowMinimum => "epoch_below_minimum",
            Self::EpochRegression => "epoch_regression",
            Self::RootMismatch => "root_mismatch",
            Self::SameEpochKeyConflict => "same_epoch_key_conflict",
            Self::CrossEpochKeyReuse => "cross_epoch_key_reuse",
        })
    }
}

impl std::error::Error for EpochPolicyError {}

pub fn validate_epoch(epoch: u64) -> Result<(), EpochPolicyError> {
    if epoch == 0 || epoch > i64::MAX as u64 {
        Err(EpochPolicyError::EpochOutOfRange)
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CertBinding {
    root_key_id: String,
    epoch: u64,
    ed25519_pub: String,
    ml_dsa_65_pub: String,
}

#[derive(Debug, Default)]
pub struct EpochTracker {
    stores: BTreeMap<String, Vec<CertBinding>>,
}

impl EpochTracker {
    pub fn accept(
        &mut self,
        store_id: &str,
        cert: &SignedRootCert,
        min_epoch: u64,
    ) -> Result<(), EpochPolicyError> {
        let candidate = &cert.cert;
        validate_epoch(candidate.key_epoch)?;
        validate_epoch(min_epoch)?;
        if candidate.key_epoch < min_epoch {
            return Err(EpochPolicyError::EpochBelowMinimum);
        }
        let candidate_binding = CertBinding {
            root_key_id: candidate.root_key_id.clone(),
            epoch: candidate.key_epoch,
            ed25519_pub: candidate.ed25519_pub.clone(),
            ml_dsa_65_pub: candidate.ml_dsa_65_pub.clone(),
        };
        let history = self.stores.entry(store_id.to_string()).or_default();
        if let Some(latest) = history.last() {
            if candidate_binding.root_key_id != latest.root_key_id {
                return Err(EpochPolicyError::RootMismatch);
            }
            if candidate_binding.epoch < latest.epoch {
                return Err(EpochPolicyError::EpochRegression);
            }
            if candidate_binding.epoch == latest.epoch {
                if candidate_binding.ed25519_pub != latest.ed25519_pub
                    || candidate_binding.ml_dsa_65_pub != latest.ml_dsa_65_pub
                {
                    return Err(EpochPolicyError::SameEpochKeyConflict);
                }
                return Ok(());
            }
        }
        if history.iter().any(|previous| {
            previous.ed25519_pub == candidate_binding.ed25519_pub
                || previous.ml_dsa_65_pub == candidate_binding.ml_dsa_65_pub
        }) {
            return Err(EpochPolicyError::CrossEpochKeyReuse);
        }
        history.push(candidate_binding);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{OfflineRootKeypair, OnlineSigningKeys, SignedRootCert};

    use super::{validate_epoch, EpochPolicyError, EpochTracker};

    fn cert(root: &OfflineRootKeypair, online: &OnlineSigningKeys, epoch: u64) -> SignedRootCert {
        root.issue_root_cert(
            &online.verifying_keys(),
            epoch,
            1_700_000_000,
            1_900_000_000,
            "epoch-test",
        )
        .expect("certificate")
    }

    #[test]
    fn validates_epoch_bounds_and_minimum() {
        assert_eq!(validate_epoch(0), Err(EpochPolicyError::EpochOutOfRange));
        assert_eq!(
            validate_epoch(i64::MAX as u64 + 1),
            Err(EpochPolicyError::EpochOutOfRange)
        );
        assert_eq!(validate_epoch(1), Ok(()));
        assert_eq!(validate_epoch(i64::MAX as u64), Ok(()));

        let root = OfflineRootKeypair::generate().expect("root");
        let online = OnlineSigningKeys::generate().expect("online");
        let mut tracker = EpochTracker::default();
        assert_eq!(
            tracker.accept("store-a", &cert(&root, &online, 1), 2),
            Err(EpochPolicyError::EpochBelowMinimum)
        );
    }

    #[test]
    fn accepts_renewal_and_rotation_but_rejects_regression() {
        let root = OfflineRootKeypair::generate().expect("root");
        let first = OnlineSigningKeys::generate().expect("first");
        let second = OnlineSigningKeys::generate().expect("second");
        let first_cert = cert(&root, &first, 2);
        let renewal = cert(&root, &first, 2);
        let rotated = cert(&root, &second, 3);
        let mut tracker = EpochTracker::default();

        assert_eq!(tracker.accept("store-a", &first_cert, 2), Ok(()));
        assert_eq!(tracker.accept("store-a", &renewal, 2), Ok(()));
        assert_eq!(tracker.accept("store-a", &rotated, 2), Ok(()));
        assert_eq!(
            tracker.accept("store-a", &first_cert, 1),
            Err(EpochPolicyError::EpochRegression)
        );
    }

    #[test]
    fn rejects_key_conflicts_reuse_and_root_changes() {
        let root = OfflineRootKeypair::generate().expect("root");
        let other_root = OfflineRootKeypair::generate().expect("other root");
        let first = OnlineSigningKeys::generate().expect("first");
        let second = OnlineSigningKeys::generate().expect("second");
        let third = OnlineSigningKeys::generate().expect("third");
        let first_cert = cert(&root, &first, 1);
        let second_cert = cert(&root, &second, 1);
        let mut tracker = EpochTracker::default();
        tracker
            .accept("store-a", &first_cert, 1)
            .expect("initial binding");

        assert_eq!(
            tracker.accept("store-a", &second_cert, 1),
            Err(EpochPolicyError::SameEpochKeyConflict)
        );
        let mut reused_ed = cert(&root, &first, 2);
        reused_ed.cert.ml_dsa_65_pub = second_cert.cert.ml_dsa_65_pub.clone();
        assert_eq!(
            tracker.accept("store-a", &reused_ed, 1),
            Err(EpochPolicyError::CrossEpochKeyReuse)
        );
        let mut reused_ml = cert(&root, &third, 2);
        reused_ml.cert.ml_dsa_65_pub = first_cert.cert.ml_dsa_65_pub.clone();
        assert_eq!(
            tracker.accept("store-a", &reused_ml, 1),
            Err(EpochPolicyError::CrossEpochKeyReuse)
        );
        assert_eq!(
            tracker.accept("store-a", &cert(&other_root, &third, 2), 1),
            Err(EpochPolicyError::RootMismatch)
        );
    }

    #[test]
    fn store_histories_are_independent() {
        let root = OfflineRootKeypair::generate().expect("root");
        let online = OnlineSigningKeys::generate().expect("online");
        let certificate = cert(&root, &online, 1);
        let mut tracker = EpochTracker::default();
        tracker
            .accept("store-a", &certificate, 1)
            .expect("first store");
        assert_eq!(tracker.accept("store-b", &certificate, 1), Ok(()));
    }
}
