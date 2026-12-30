//! What every text passes before it goes into a pack.
use super::secrets::{self, Place};
use crate::types::FenceResult;
use std::collections::BTreeSet;

pub struct Screen {
    allowed: BTreeSet<String>,
    /// Values of the environment that are logins by their name. The others, such as `/bin/bash`, stand in ordinary code.
    logins: Vec<Vec<u8>>,
}

impl Screen {
    pub fn open() -> FenceResult<Self> {
        let logins = std::env::vars_os()
            .filter(|(name, _)| names_a_login(&name.to_string_lossy()))
            .map(|(_, value)| value.into_encoded_bytes())
            .collect();
        Ok(Self { allowed: secrets::allowed()?, logins })
    }

    /// `Err` with the code `secrets::REFUSED` if `data` must not leave this computer.
    pub fn pass(&self, data: &[u8], place: impl Into<Place>) -> FenceResult<()> {
        let place = place.into();
        secrets::clear(data, place, &self.allowed)?;
        secrets::check_no_env_leak(data, &self.logins, place)
    }

    #[cfg(test)]
    pub fn with_logins(logins: &[&str]) -> Self {
        Self { allowed: BTreeSet::new(), logins: logins.iter().map(|value| value.as_bytes().to_vec()).collect() }
    }
}

fn names_a_login(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    // `AWS_WEB_IDENTITY_TOKEN_FILE` says where a login is, and that place may stand in a script.
    if ["_FILE", "_PATH", "_DIR"].iter().any(|end| name.ends_with(end)) {
        return false;
    }
    ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL"].iter().any(|word| name.contains(word))
        || ["_KEY", "APIKEY", "_PAT"].iter().any(|end| name.ends_with(end))
}

#[test]
fn a_login_is_known_by_the_name_of_its_variable() {
    for name in ["GITHUB_TOKEN", "aws_secret_access_key", "OPENAI_API_KEY", "PGPASSWORD", "AZURE_PAT"] {
        assert!(names_a_login(name), "{name}");
    }
    for name in ["PATH", "HOME", "SHELL", "SSH_AUTH_SOCK", "GIT_ASKPASS", "XKB_KEYMAP", "TOKEN_FILE"] {
        assert!(!names_a_login(name), "{name}");
    }
}

#[test]
fn a_login_of_the_environment_does_not_pass() {
    let screen = Screen::with_logins(&["plainwords-of-mine"]);
    screen.pass(b"nothing to see\n", "patch").unwrap();
    let error = screen.pass(b"one\nuse plainwords-of-mine here\n", "patch").unwrap_err();
    assert_eq!(error.code, secrets::REFUSED);
    assert!(error.message.contains("env-leak in patch:2 ") && !error.message.contains("plainwords"), "{}", error.message);
}
