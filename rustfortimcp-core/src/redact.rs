//! The FortiOS redaction profile over [`mecmcp_redact`].
//!
//! The shared scan already catches most FortiOS secrets by name (`password`,
//! `psksecret`, `passwd`, `auth-pwd`, `key`, `community`, ...) and by value
//! shape (`ENC ...` ciphertext, PEM blocks, password hashes).
//!
//! Written from FortiOS field names, not from captured device output.

use mecmcp_redact::{Profile, redact_json_value_with_profile};
use serde_json::Value;

/// Secret fields the shared denylist misses.
const WHOLESALE: &[&str] = &["ddnskey", "enckey"];

/// Settings that match the denylist by substring (`session`, `cookie`) but
/// hold no secret. Their values are still scanned.
const EXEMPT: &[&str] = &["authcookie", "sessionttl", "tcpsessionwithoutsyn"];

/// FortiOS extensions to the shared redaction scan.
pub const FORTIOS_PROFILE: Profile = Profile::new(WHOLESALE, EXEMPT).with_session_config_values();

/// Redact a FortiOS JSON reply in place.
pub fn redact(value: &mut Value) {
    redact_json_value_with_profile(value, &FORTIOS_PROFILE);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn withholds_secrets_and_keeps_policy_settings() {
        let secrets = [
            "password",
            "passwd",
            "psksecret",
            "psksecret-remote",
            "ppk-secret",
            "secondary-secret",
            "passphrase",
            "sae-password",
            "private-key",
            "auth-pwd",
            "priv-pwd",
            "key",
            "key-string",
            "authkey",
            "enckey",
            "ddns-key",
            "community",
        ];
        let mut value = json!({ "results": [
            secrets.iter().map(|name| ((*name).to_owned(), json!("FAKEvalue1"))).collect::<serde_json::Map<_, _>>(),
            { "comments": "ENC FAKEFAKEFAKEFAKE==" },
        ]});
        redact(&mut value);
        assert!(!value.to_string().contains("FAKE"), "{value}");

        let mut policy = json!({
            "policyid": 1, "session-ttl": "0", "auth-cookie": "disable",
            "tcp-session-without-syn": "disable", "action": "accept", "logtraffic": "all",
        });
        let before = policy.clone();
        redact(&mut policy);
        assert_eq!(policy, before);
    }

    #[test]
    fn exemptions_do_not_name_a_secret_field() {
        assert_eq!(FORTIOS_PROFILE.check_exemptions(), Ok(()));
    }
}
