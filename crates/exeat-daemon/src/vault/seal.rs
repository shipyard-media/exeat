//! A value sealed by the app the person typed it in, opened only here.
//!
//! What carries the message in between (planloopd, a paired phone's
//! connection) sees sealed bytes. The app seals the value together with what
//! its card said, so a value typed for one site can't be opened for another.
//!
//! X25519 with a key pair made for one value, HKDF-SHA256 with no salt and
//! `kip-vault-1`, the daemon's public key and the app's public key as info,
//! then ChaCha20-Poly1305 with an all-zero nonce (each key seals one value)
//! and [`context`] as the additional data.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf;
use ring::rand::SystemRandom;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const INFO: &[u8] = b"kip-vault-1";
const KEY_LIFE: Duration = Duration::from_secs(600);
const MOST_KEYS: usize = 64;

/// A value on its way in, as the API takes it. Base64 fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    /// The id from `POST /v1/vault/key`.
    pub key: String,
    /// The app's own public key for this value.
    pub sender: String,
    pub sealed: String,
}

/// The key pairs handed out and not used yet.
#[derive(Default)]
pub struct Keys(BTreeMap<String, (Instant, EphemeralPrivateKey, Vec<u8>)>);

impl Keys {
    /// A new key for one value: its id and public half.
    pub fn offer(&mut self) -> Result<(String, Vec<u8>), String> {
        let broken = |_| "no randomness".to_string();
        self.0.retain(|_, (made, _, _)| made.elapsed() < KEY_LIFE);
        while self.0.len() >= MOST_KEYS {
            let oldest = self
                .0
                .iter()
                .min_by_key(|(_, (made, _, _))| *made)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => self.0.remove(&id),
                None => break,
            };
        }
        let private =
            EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).map_err(broken)?;
        let public = private
            .compute_public_key()
            .map_err(broken)?
            .as_ref()
            .to_vec();
        let id = exeat_core::policy::random_token(12).map_err(|err| err.to_string())?;
        self.0
            .insert(id.clone(), (Instant::now(), private, public.clone()));
        Ok((id, public))
    }

    /// Opens a value sealed to a key handed out here. The key is used up,
    /// whether it worked or not.
    pub fn open(&mut self, sealed: &Sealed, context: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let bad = || "this couldn't be read; type it again".to_string();
        let (made, private, public) = self.0.remove(&sealed.key).ok_or_else(bad)?;
        if made.elapsed() >= KEY_LIFE {
            return Err(bad());
        }
        let sender = exeat_core::b64::decode(&sealed.sender).ok_or_else(bad)?;
        let bytes = exeat_core::b64::decode(&sealed.sealed).ok_or_else(bad)?;
        agreement::agree_ephemeral(
            private,
            &UnparsedPublicKey::new(&X25519, sender.clone()),
            |shared| open_with(shared, &public, &sender, &bytes, context),
        )
        .map_err(|_| bad())?
        .ok_or_else(bad)
    }
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn key(shared: &[u8], daemon: &[u8], sender: &[u8]) -> Option<LessSafeKey> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(shared)
        .expand(&[INFO, daemon, sender], Len32)
        .ok()?
        .fill(key.as_mut())
        .ok()?;
    Some(LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key.as_ref()).ok()?,
    ))
}

fn open_with(
    shared: &[u8],
    daemon: &[u8],
    sender: &[u8],
    sealed: &[u8],
    context: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(sealed.to_vec());
    let length = key(shared, daemon, sender)?
        .open_in_place(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::from(context),
            &mut bytes,
        )
        .ok()?
        .len();
    bytes.truncate(length);
    Some(bytes)
}

/// What a value is sealed with: each field as its length in bytes, a colon
/// and the field, so no field can run into the next.
pub fn context(fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(format!("{}:{field}", field.len()).as_bytes());
    }
    out
}

/// What an app does, for tests.
#[cfg(any(test, feature = "test-harness"))]
pub fn seal_for_tests(daemon: &[u8], context: &[u8], plain: &[u8]) -> (String, String) {
    let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
    let sender = private.compute_public_key().unwrap().as_ref().to_vec();
    let sealed = agreement::agree_ephemeral(
        private,
        &UnparsedPublicKey::new(&X25519, daemon.to_vec()),
        |shared| {
            let mut bytes = plain.to_vec();
            key(shared, daemon, &sender)
                .unwrap()
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key([0; 12]),
                    Aad::from(context),
                    &mut bytes,
                )
                .unwrap();
            bytes
        },
    )
    .unwrap();
    (
        exeat_core::b64::encode(&sender),
        exeat_core::b64::encode(&sealed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Made with Python's `cryptography`; Kip's tests seal the same case and
    /// expect the same bytes, so the two sides agree.
    #[test]
    fn it_opens_what_the_app_seals() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/data/vault-seal.json")).unwrap();
        let hex = |name: &str| unhex(vector[name].as_str().unwrap());
        let fields: Vec<&str> = vector["context"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect();
        let opened = open_with(
            &hex("shared"),
            &hex("daemon_public"),
            &hex("sender_public"),
            &hex("sealed"),
            &context(&fields),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&opened),
            vector["plain"].as_str().unwrap()
        );
    }

    #[test]
    fn a_value_opens_once_and_only_for_what_the_card_said() {
        let mut keys = Keys::default();
        let sealed = |keys: &mut Keys, said: &[&str]| {
            let (id, public) = keys.offer().unwrap();
            let (sender, sealed) = seal_for_tests(&public, &context(said), b"value");
            Sealed {
                key: id,
                sender,
                sealed,
            }
        };
        let good = sealed(&mut keys, &["ask", "api.example.com"]);
        assert_eq!(
            keys.open(&good, &context(&["ask", "api.example.com"]))
                .unwrap()
                .as_slice(),
            b"value"
        );
        assert!(
            keys.open(&good, &context(&["ask", "api.example.com"]))
                .is_err(),
            "a key opens one value"
        );
        let other = sealed(&mut keys, &["ask", "api.example.com"]);
        assert!(keys
            .open(&other, &context(&["ask", "evil.example"]))
            .is_err());
        assert_ne!(context(&["ab", "c"]), context(&["a", "bc"]));
    }
}
