// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! Google Cloud Secret Manager: `projects.secrets.versions.access`.

use crate::{Error, Secret, Version};
use ::aws::base64;
use client::request::Request;
use client::url::Url;
use client::{Options, Response, Roots};
use google_storage::checksum::crc32c;
use google_storage::storage::safe;
use json::Value;
use std::sync::Arc;
use std::time::Duration;

pub use google_storage::Tokens;

const SERVICE: &str = "https://secretmanager.googleapis.com";

/// What a token has to be good for, for `Tokens::of_key_file_for`. The service takes no narrower one: give the account
/// the role for its secrets alone.
pub const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// The longest answer. A secret has at most 65536 bytes, which are 87384 in base64.
const MAX_ANSWER: usize = 128 * 1024;

/// The secrets of one project.
#[derive(Clone, Debug)]
pub struct SecretManager {
    address: String,
    project: String,
    tokens: Arc<Tokens>,
    options: Options,
}

impl SecretManager {
    /// Of the `project` with this id or number. The service's certificate has to chain to one of `roots`.
    pub fn new(project: &str, tokens: Arc<Tokens>, roots: Arc<Roots>) -> Result<SecretManager, Error> {
        SecretManager::at(SERVICE, project, tokens, roots)
    }

    /// The same at another address: a private endpoint, or an emulator on this machine. A plain `http` address of
    /// another machine is refused, since the secret would cross the network for all to read.
    pub fn at(address: &str, project: &str, tokens: Arc<Tokens>, roots: Arc<Roots>) -> Result<SecretManager, Error> {
        let url = Url::parse(address).map_err(|_| Error::BadName("the address is not a URL"))?;
        if !safe(&url) {
            return Err(Error::BadName("another machine is reached over https only"));
        }
        if url.target != "/" {
            return Err(Error::BadName("the address has a path"));
        }
        if !is_word(project, 63) {
            return Err(Error::BadName("not the id or the number of a project"));
        }
        let options = Options { timeout: Duration::from_secs(10), max_body: MAX_ANSWER, tls: Some(roots), ..Options::default() };
        Ok(SecretManager { address: address.trim_end_matches('/').to_string(), project: project.to_string(), tokens, options })
    }

    /// The secret called `name`: one request, and one more if the service refuses the token. `Version::Id` is the number
    /// of a version, `Version::Label` its alias, and `Version::Current` the version that was made last.
    pub fn get(&self, name: &str, version: Version<'_>) -> Result<Secret, Error> {
        if !is_word(name, 255) {
            return Err(Error::BadName("the name of a secret has 1 to 255 letters, digits, - and _"));
        }
        let asked = match version {
            Version::Current => "latest",
            Version::Id(id) if is_number(id) => id,
            Version::Label(label) if is_word(label, 63) && !label.starts_with(|c: char| c.is_ascii_digit()) => label,
            _ => return Err(Error::BadName("a version is a number from 1 on, and a label does not begin with a digit")),
        };
        let url = format!("{}/v1/projects/{}/secrets/{name}/versions/{asked}:access", self.address, self.project);
        let secret = read(&self.send(&url)?, name).ok_or(Error::Unreadable)?;
        // Another version than the one that was asked for could be an old password, or one that is not in use yet.
        if matches!(version, Version::Id(id) if id != secret.version) {
            return Err(Error::Unreadable);
        }
        Ok(secret)
    }

    /// Sends the request, and once more with a new token if the service refuses the first.
    fn send(&self, url: &str) -> Result<Response, Error> {
        for _ in 0..2 {
            let token = self.tokens.get().map_err(|error| Error::NoToken(error.to_string()))?;
            let request = Request::new("GET", url).and_then(|r| r.header("Authorization", &token.header()));
            let response = client::send(&request.map_err(Error::Connection)?, &self.options).map_err(Error::Connection)?;
            match response.status {
                200 => return Ok(response),
                401 => self.tokens.forget(&token),
                403 => return Err(Error::Forbidden),
                404 => return Err(Error::NotFound),
                status => return Err(Error::Service(status, reason(&response))),
            }
        }
        Err(Error::NoToken("the service refused the access token, and a new one too".to_string()))
    }
}

/// Such a name stays one part of the path: it has no `/`, `.`, `:`, `?` or `%`.
fn is_word(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_number(text: &str) -> bool {
    !text.starts_with('0') && !text.is_empty() && text.len() <= 19 && text.bytes().all(|b| b.is_ascii_digit())
}

fn json(response: &Response) -> Option<Value> {
    json::decode(std::str::from_utf8(&response.body).ok()?).ok()
}

/// `{"name": "projects/NUMBER/secrets/NAME/versions/NUMBER", "payload": {"data": BASE64, "dataCrc32c": "NUMBER"}}`
fn read(response: &Response, name: &str) -> Option<Secret> {
    let answer = json(response)?;
    let (rest, version) = answer.get("name")?.as_str()?.rsplit_once("/versions/")?;
    if !is_number(version) || rest.rsplit_once("/secrets/")?.1 != name {
        return None;
    }
    let payload = answer.get("payload")?;
    let value = base64::decode(payload.get("data")?.as_str()?)?;
    // The service has a checksum for each version, but its reference does not promise to send it.
    if let Some(sum) = payload.get("dataCrc32c") {
        if sum.as_str()?.parse() != Ok(crc32c(&value)) {
            return None;
        }
    }
    Some(Secret { value, version: version.to_string() })
}

/// The service's word, such as `FAILED_PRECONDITION`. The message next to it is left out: it may repeat what was sent.
fn reason(response: &Response) -> String {
    let answer = json(response);
    let word = answer.as_ref().and_then(|a| a.get("error")).and_then(|e| e.get("status")).and_then(|s| s.as_str()).unwrap_or("");
    if word.len() <= 64 && word.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') { word.to_string() } else { String::new() }
}
