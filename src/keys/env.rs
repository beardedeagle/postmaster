//! Process-environment key source (external provisioning).

use zeroize::Zeroizing;

use super::KeyRing;
use crate::adapter::KeyNaming;

/// True for exactly `PREFIX` or `PREFIX_<nonempty suffix>`. A bare
/// prefix match would slurp unrelated variables like
/// `DOTENV_PRIVATE_KEYFOO` as key material.
pub(crate) fn is_key_var_name(prefix: &str, name: &str) -> bool {
    name == prefix
        || name
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.len() > 1 && rest.starts_with('_'))
}

/// Whether `name` is a private-key variable for any supported adapter.
pub(crate) fn is_private_key_var_name(name: &str) -> bool {
    [KeyNaming::Env, KeyNaming::Bundle]
        .into_iter()
        .any(|n| is_key_var_name(n.key_prefix(), name))
}

/// Implementation of [`KeyRing::from_env`]; the contract is documented on
/// the method.
pub(super) fn from_env(namings: &[KeyNaming]) -> Result<KeyRing, String> {
    // vars_os + skip non-UTF-8 names/values: std::env::vars() PANICS during iteration
    // if any inherited entry is not valid Unicode, which under panic=abort aborts the
    // whole launcher on an arbitrary inherited variable. Key-var names match
    // [A-Za-z0-9_] and key values are hex, so nothing admissible is lost.
    KeyRing::from_pairs(
        std::env::vars_os().filter_map(|(name, value)| {
            let value = Zeroizing::new(value.into_encoded_bytes());
            let name = name.into_string().ok()?;
            if !namings
                .iter()
                .any(|n| is_key_var_name(n.key_prefix(), &name))
            {
                return None;
            }
            let value = std::str::from_utf8(&value).ok()?;
            Some((name, Zeroizing::new(value.to_owned())))
        }),
        namings,
    )
    .map_err(|e| format!("environment: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, unused_qualifications)]
mod tests {
    use super::*;
    use crate::test_util::{env_case, run_env_case};

    #[test]
    fn is_key_var_name_rules() {
        // Only `PREFIX` or `PREFIX_<suffix>` match; prefix-substring collisions are
        // rejected.
        let p = "DOTENV_PRIVATE_KEY";
        assert!(is_key_var_name(p, "DOTENV_PRIVATE_KEY"));
        assert!(is_key_var_name(p, "DOTENV_PRIVATE_KEY_PRODUCTION"));
        assert!(!is_key_var_name(p, "DOTENV_PRIVATE_KEYFOO"));
        assert!(!is_key_var_name(p, "DOTENV_PRIVATE_KEY_")); // empty suffix
        assert!(!is_key_var_name(p, "DOTENV_PRIVATE_KE"));
        assert!(!is_key_var_name(p, "XDOTENV_PRIVATE_KEY"));
    }

    #[test]
    fn from_env_loads_and_fails_closed() {
        const NAME: &str = "DOTENV_PRIVATE_KEY_TESTFROMENV";
        if let Some(case) = env_case() {
            let ring = KeyRing::from_env(&[KeyNaming::Env]);
            if case == "valid" {
                let ring = ring.expect("from_env should succeed with a valid key set");
                let candidates = ring
                    .candidates(NAME)
                    .expect("ring should contain the key we set");
                assert_eq!(candidates.len(), 1, "exactly one candidate expected");
                assert_eq!(&candidates[0][..], &[0xaa; 32]);
            } else {
                assert_eq!(case, "invalid");
                let err = ring.expect_err("from_env should fail on invalid hex");
                assert!(err.starts_with("environment:"), "{err}");
            }
            return;
        }
        run_env_case("valid", |command| {
            command.env(NAME, "aa".repeat(32));
        });
        run_env_case("invalid", |command| {
            command.env(NAME, "not-valid-hex-at-all");
        });

        assert!(
            KeyRing::from_pairs(
                [(
                    "NOT_A_DOTENV_KEY".to_string(),
                    Zeroizing::new("x".to_string())
                )],
                &[KeyNaming::Env],
            )
            .is_err()
        );
    }

    #[test]
    fn from_env_admits_only_the_required_namings() {
        const DOTENV: &str = "DOTENV_PRIVATE_KEY_TESTNAMINGS";
        const BUNDLE: &str = "POSTMASTER_KEY_TESTNAMINGS";
        if env_case().is_none() {
            run_env_case("both namespaces", |command| {
                let key = "aa".repeat(32);
                command.env(DOTENV, &key).env(BUNDLE, &key);
            });
            return;
        }
        let both = KeyRing::from_env(&[KeyNaming::Env, KeyNaming::Bundle])
            .expect("both namings should load");
        assert!(both.candidates(DOTENV).is_some());
        assert!(both.candidates(BUNDLE).is_some());

        let bundle_only =
            KeyRing::from_env(&[KeyNaming::Bundle]).expect("bundle naming should load");
        assert!(
            bundle_only.candidates(DOTENV).is_none(),
            "an unrequired naming must not enter the ring"
        );
        assert!(bundle_only.candidates(BUNDLE).is_some());
    }
}
