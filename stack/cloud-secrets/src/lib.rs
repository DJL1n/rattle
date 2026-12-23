// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//! `cloud_secrets`: reads a secret, such as the password of a database, from the secret store of a cloud, by its
//! name and version. See issue #1425. So far AWS Secrets Manager (`aws`) and Google Cloud Secret Manager (`google`).
//!
//! Owns: `Secret`, `Version`, `Error`, and one module for each cloud. Never absorbs: writing or changing a secret,
//! or keeping one for later: the caller reads it when the app starts and decides when to read it again.
//!
//! The properties it keeps, tested in `tests.rs`: a secret, a key or a session token is never in `Debug` output or
//! in an error, also when the answer that holds it cannot be read; requests go out over TLS or to this machine only;
//! each is signed, with its body and the session token, or has the account's access token; the answer to a request for one version is that version; an
//! answer has a size limit.

use std::fmt;

pub mod aws;
pub mod google;
#[cfg(test)]
mod tests;

/// A secret. It has no `Display` and its `Debug` shows only the version, so it does not end up in a log by accident.
#[derive(Clone)]
pub struct Secret {
    value: Vec<u8>,
    version: String,
}

impl Secret {
    pub fn bytes(&self) -> &[u8] {
        &self.value
    }

    /// The secret as text, if it is UTF-8.
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    /// The service's own name for this version.
    pub fn version(&self) -> &str {
        &self.version
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(hidden, version {:?})", self.version)
    }
}

/// Which version of a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version<'a> {
    /// The one in use now.
    Current,
    /// The one with this name, which never changes.
    Id(&'a str),
    /// The one with this label, which moves from version to version, such as `AWSPREVIOUS`.
    Label(&'a str),
}

/// Why a secret was not read. No text in it is or holds a secret or a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The address, the region or the name of the secret is not one that is used here. Says why.
    BadName(&'static str),
    /// The account's key is missing or cannot be used. Says why.
    BadKey(&'static str),
    /// No access token could be had, or the service takes none that the account gets. Says why.
    NoToken(String),
    /// There is no such secret, or it has no such version.
    NotFound,
    /// The account may not read this secret.
    Forbidden,
    /// Any other refusal: its status, and the service's word for it if there is one.
    Service(u16, String),
    /// No answer.
    Connection(client::Error),
    /// The answer is not what the service sends.
    Unreadable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadName(why) | Error::BadKey(why) => f.write_str(why),
            Error::NoToken(why) => f.write_str(why),
            Error::NotFound => f.write_str("no such secret or version"),
            Error::Forbidden => f.write_str("the account may not read this secret"),
            Error::Service(status, word) => write!(f, "the service answered {status} {word}"),
            Error::Connection(error) => write!(f, "no answer: {error:?}"),
            Error::Unreadable => f.write_str("the answer cannot be read"),
        }
    }
}

impl std::error::Error for Error {}
