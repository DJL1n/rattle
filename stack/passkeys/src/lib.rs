// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! Passkeys from the request to the session: the challenges, the routes and the storage around the checks of
//! `auth::passkey` (WebAuthn Level 3). <https://www.w3.org/TR/webauthn-3/>
//!
//! `Passkeys` has two questions and their answers. `ask_new` and `take_new` add a passkey to an account that is signed
//! in; `ask` and `take` sign somebody in. `routes` serves the four over HTTP, `store` keeps the passkeys, and
//! `ui_web::passkey` is the page's side.
//!
//! What it keeps, tested in `tests.rs`:
//!
//! - a challenge is 32 random bytes, belongs to one browser and one of the two ceremonies, and is forgotten at the
//!   first answer, right or wrong, or after five minutes;
//! - a passkey belongs to one account, and it is the account that asked for it;
//! - a sign-in is for the account that the passkey was stored with, and the device has to name that account too;
//! - a passkey whose counter did not go up signs nobody in, since it may be a copy;
//! - the number of challenges that wait and of passkeys that an account has is bounded.

pub mod routes;
pub mod store;
mod waiting;

use auth::passkey::{self, Credential, Expected, Refused, ALGORITHMS};
use json::Value;
use session::base64url;
use std::sync::Arc;
use store::Store;
use waiting::{For, Waiting};

/// How many seconds a person has to answer.
pub const LIFETIME: u64 = 300;
/// The most challenges that wait at once. One more takes the place of the oldest.
pub const MAX_WAITING: usize = 10_000;
/// The most passkeys of one account.
pub const MAX_PER_ACCOUNT: usize = 20;

/// The site that the passkeys are for.
#[derive(Clone, Debug)]
pub struct Site {
    /// What the device may show for it.
    pub name: String,
    /// The domain that the passkeys belong to, `example.com`: that of the pages or one above it. It can never change
    /// without losing every passkey.
    pub rp_id: String,
    /// Where the pages are, `https://example.com`, compared byte for byte.
    pub origins: Vec<String>,
}

/// Who adds a passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Your own name for the account, which never goes to somebody else.
    pub id: String,
    /// What the person knows the account by, such as an e-mail address. Their device shows it, and it is not stored
    /// here.
    pub name: String,
}

/// A stored passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    /// The `id` of its `Account`.
    pub account: String,
    /// What the device knows the account by: random bytes, the same for every passkey of the account.
    pub handle: Vec<u8>,
    pub credential: Credential,
    /// When it was added, in seconds since 1970.
    pub added: u64,
    /// When it last signed somebody in.
    pub used: Option<u64>,
}

/// Why there is no question, or why an answer was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Only somebody who is signed in can add a passkey, and only to their own account.
    NotSignedIn,
    /// The answer is not what a browser sends.
    Malformed,
    /// No such challenge waits for this browser: it was answered, it is too old, or it was for the other ceremony.
    NoChallenge,
    /// A check of `auth::passkey` failed.
    Refused(Refused),
    /// No account has this passkey, perhaps not any more.
    Unknown,
    /// The device named another account than the one the passkey was stored with, or none.
    OtherAccount,
    /// The counter did not go up, or another answer was faster. The passkey may have been copied.
    Copied,
    /// An account has this passkey already.
    Taken,
    /// The account has `MAX_PER_ACCOUNT` passkeys.
    Full,
    /// The random source gave no bytes.
    Random,
    /// The store failed, with its reason.
    Store(String),
}

impl From<Refused> for Error {
    fn from(why: Refused) -> Error {
        Error::Refused(why)
    }
}

/// A question for the browser.
#[derive(Clone, Debug, PartialEq)]
pub struct Asked {
    /// Has to come back with the answer, from this browser and out of reach of its scripts: `routes` keeps it in a
    /// cookie.
    pub ticket: String,
    /// The `PublicKeyCredentialCreationOptionsJSON` or `PublicKeyCredentialRequestOptionsJSON` of WebAuthn.
    pub options: Value,
}

/// The two ceremonies of one site.
pub struct Passkeys {
    site: Site,
    store: Arc<dyn Store>,
    waiting: Waiting,
    clock: fn() -> u64,
}

impl Passkeys {
    /// `clock` gives the seconds since 1970.
    pub fn new(site: Site, store: Arc<dyn Store>, clock: fn() -> u64) -> Passkeys {
        Passkeys { site, store, waiting: Waiting::new(MAX_WAITING), clock }
    }

    /// Asks for a new passkey of `account`, which has to be signed in. A device that has one of this account already
    /// makes no second.
    pub fn ask_new(&self, account: &Account) -> Result<Asked, Error> {
        let passkeys = self.store.of(&account.id)?;
        if passkeys.len() >= MAX_PER_ACCOUNT {
            return Err(Error::Full);
        }
        let handle = match passkeys.first() {
            Some(passkey) => passkey.handle.clone(),
            None => random()?.to_vec(),
        };
        let challenge = random()?;
        let known = passkeys.iter().map(|passkey| object(vec![("type", text("public-key")), ("id", bytes(&passkey.credential.id))]));
        let algorithms = ALGORITHMS.iter().map(|number| object(vec![("type", text("public-key")), ("alg", Value::Number((*number).into()))]));
        let options = object(vec![
            ("rp", object(vec![("id", text(&self.site.rp_id)), ("name", text(&self.site.name))])),
            ("user", object(vec![("id", bytes(&handle)), ("name", text(&account.name)), ("displayName", text(&account.name))])),
            ("challenge", bytes(&challenge)),
            ("pubKeyCredParams", Value::Array(algorithms.collect())),
            ("timeout", milliseconds()),
            ("excludeCredentials", Value::Array(known.collect())),
            ("authenticatorSelection", object(vec![
                ("residentKey", text("required")),
                ("requireResidentKey", Value::Bool(true)),
                ("userVerification", text("required")),
            ])),
            ("attestation", text("none")),
        ]);
        let ticket = self.waiting.put(For::New { account: account.id.clone(), handle }, challenge, (self.clock)())?;
        Ok(Asked { ticket, options })
    }

    /// Takes the browser's answer to `ask_new`, a `RegistrationResponseJSON`, and stores the passkey. `account` is
    /// who is signed in now.
    pub fn take_new(&self, account: Option<&Account>, ticket: &str, answer: &str) -> Result<Passkey, Error> {
        let now = (self.clock)();
        let Some((For::New { account: asked, handle }, challenge)) = self.waiting.take(ticket, now) else {
            return Err(Error::NoChallenge);
        };
        if account.is_none_or(|account| account.id != asked) {
            return Err(Error::NotSignedIn);
        }
        let answer = Answer::read(answer)?;
        let (client_data, attestation) = (answer.bytes("clientDataJSON")?, answer.bytes("attestationObject")?);
        let credential = self.expecting(&challenge, |expected| passkey::register(&client_data, &attestation, expected))?;
        let passkey = Passkey { account: asked, handle, credential, added: now, used: None };
        self.store.add(&passkey)?;
        Ok(passkey)
    }

    /// Asks for a sign-in with any passkey of this site. It says nothing about which accounts there are.
    pub fn ask(&self) -> Result<Asked, Error> {
        let challenge = random()?;
        let options = object(vec![
            ("challenge", bytes(&challenge)),
            ("timeout", milliseconds()),
            ("rpId", text(&self.site.rp_id)),
            ("allowCredentials", Value::Array(vec![])),
            ("userVerification", text("required")),
        ]);
        Ok(Asked { ticket: self.waiting.put(For::SignIn, challenge, (self.clock)())?, options })
    }

    /// Takes the browser's answer to `ask`, an `AuthenticationResponseJSON`. The passkey's `account` has signed in.
    pub fn take(&self, ticket: &str, answer: &str) -> Result<Passkey, Error> {
        let now = (self.clock)();
        let Some((For::SignIn, challenge)) = self.waiting.take(ticket, now) else {
            return Err(Error::NoChallenge);
        };
        let answer = Answer::read(answer)?;
        let mut passkey = self.store.find(&answer.id)?.ok_or(Error::Unknown)?;
        // Section 7.2: the question named no account, so the device has to.
        if answer.bytes("userHandle") != Ok(passkey.handle.clone()) {
            return Err(Error::OtherAccount);
        }
        let (client_data, data, signature) = (answer.bytes("clientDataJSON")?, answer.bytes("authenticatorData")?, answer.bytes("signature")?);
        let signed = self.expecting(&challenge, |expected| passkey::sign_in(&passkey.credential, &client_data, &data, &signature, expected))?;
        // The store looks at the counter again, since another answer may have changed it by now.
        if signed.counter_stuck || !self.store.used(&passkey.credential, signed.sign_count, signed.backed_up, now)? {
            return Err(Error::Copied);
        }
        passkey.credential.sign_count = signed.sign_count;
        passkey.credential.backed_up = signed.backed_up;
        passkey.used = Some(now);
        Ok(passkey)
    }

    fn expecting<T>(&self, challenge: &[u8], check: impl FnOnce(&Expected) -> Result<T, Refused>) -> Result<T, Error> {
        let origins: Vec<&str> = self.site.origins.iter().map(String::as_str).collect();
        Ok(check(&Expected::new(challenge, &origins, &self.site.rp_id))?)
    }
}

/// What `PublicKeyCredential.toJSON` gives. Other members are not looked at.
struct Answer {
    id: Vec<u8>,
    response: Value,
}

impl Answer {
    fn read(answer: &str) -> Result<Answer, Error> {
        let answer = json::decode(answer).map_err(|_| Error::Malformed)?;
        if answer.get("type").and_then(Value::as_str) != Some("public-key") {
            return Err(Error::Malformed);
        }
        Ok(Answer { id: read_bytes(&answer, "id")?, response: answer.get("response").cloned().ok_or(Error::Malformed)? })
    }

    fn bytes(&self, member: &str) -> Result<Vec<u8>, Error> {
        read_bytes(&self.response, member)
    }
}

fn read_bytes(value: &Value, member: &str) -> Result<Vec<u8>, Error> {
    let text = value.get(member).and_then(Value::as_str).ok_or(Error::Malformed)?;
    base64url::decode(text).map_err(|_| Error::Malformed)
}

fn random() -> Result<[u8; 32], Error> {
    crypto::random::array().map_err(|_| Error::Random)
}

fn milliseconds() -> Value {
    Value::Number(LIFETIME as f64 * 1000.0)
}

fn text(text: &str) -> Value {
    Value::String(text.to_string())
}

fn bytes(bytes: &[u8]) -> Value {
    Value::String(base64url::encode(bytes))
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(members.into_iter().map(|(name, value)| (name.to_string(), value)).collect())
}

#[cfg(test)]
mod tests;
