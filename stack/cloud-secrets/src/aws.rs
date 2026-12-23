// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//! AWS Secrets Manager: `GetSecretValue`, signed with Signature Version 4 (`object_store::sigv4`).

use crate::{base64, Error, Secret, Version};
use client::request::Request;
use client::url::Url;
use client::{Options, Response, Roots};
use json::Value;
use object_store::sigv4;
use object_store::{Credentials, Date, Header};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The longest name or ARN of a secret, by the service's reference.
const MAX_NAME: usize = 2048;

/// The longest answer. A secret has at most 65536 bytes, and each can take six in JSON.
const MAX_ANSWER: usize = 512 * 1024;

const TYPE: &str = "application/x-amz-json-1.1";

/// The keys of an AWS account or role.
#[derive(Clone)]
pub struct Keys {
    credentials: Credentials,
    session: Option<String>,
}

impl Keys {
    /// `session` is the session token that comes with temporary keys.
    pub fn new(access_key: &str, secret_key: &str, session: Option<&str>) -> Result<Keys, Error> {
        // Both of these stand in a header.
        let fits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic());
        if !fits(access_key) || !session.is_none_or(fits) {
            return Err(Error::BadKey("the access key or the session token is empty or has characters that none has"));
        }
        if secret_key.is_empty() {
            return Err(Error::BadKey("the secret key is empty"));
        }
        Ok(Keys { credentials: Credentials::new(access_key, secret_key), session: session.map(str::to_string) })
    }

    /// From `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and, for temporary keys, `AWS_SESSION_TOKEN`, which a
    /// function on AWS Lambda has.
    pub fn from_env() -> Result<Keys, Error> {
        Keys::from(|name| std::env::var(name).ok())
    }

    pub(crate) fn from(variable: impl Fn(&str) -> Option<String>) -> Result<Keys, Error> {
        let access = variable("AWS_ACCESS_KEY_ID").ok_or(Error::BadKey("AWS_ACCESS_KEY_ID is not set"))?;
        let secret = variable("AWS_SECRET_ACCESS_KEY").ok_or(Error::BadKey("AWS_SECRET_ACCESS_KEY is not set"))?;
        // Set but empty is how some tools say that there is none.
        let session = variable("AWS_SESSION_TOKEN").filter(|token| !token.is_empty());
        Keys::new(&access, &secret, session.as_deref())
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys(hidden)")
    }
}

/// The secrets of one account in one region.
#[derive(Clone, Debug)]
pub struct SecretsManager {
    /// With no `/` at the end.
    address: String,
    /// The value of `Host`, which is signed.
    host: String,
    region: String,
    keys: Keys,
    options: Options,
    pub(crate) now: fn() -> Date,
}

impl SecretsManager {
    /// The service in `region`, such as `eu-central-1`. Its certificate has to chain to one of `roots`.
    pub fn new(region: &str, keys: Keys, roots: Arc<Roots>) -> Result<SecretsManager, Error> {
        SecretsManager::at(&format!("https://secretsmanager.{region}.amazonaws.com"), region, keys, roots)
    }

    /// The same at another address: a private endpoint, or an emulator on this machine. A plain `http` address of
    /// another machine is refused, since the secret would cross the network for all to read.
    pub fn at(address: &str, region: &str, keys: Keys, roots: Arc<Roots>) -> Result<SecretsManager, Error> {
        if region.is_empty() || !region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(Error::BadName("not the name of a region"));
        }
        let url = Url::parse(address).map_err(|_| Error::BadName("the address is not a URL"))?;
        let here = url.host == "localhost" || url.host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !url.secure && !here {
            return Err(Error::BadName("a secret is read over https only"));
        }
        if url.target != "/" {
            return Err(Error::BadName("the address has a path"));
        }
        let options = Options { timeout: Duration::from_secs(10), max_body: MAX_ANSWER, tls: Some(roots), ..Options::default() };
        let address = address.trim_end_matches('/').to_string();
        Ok(SecretsManager { address, host: url.authority(), region: region.to_string(), keys, options, now })
    }

    /// The secret called `name`, or with that ARN: one request.
    pub fn get(&self, name: &str, version: Version<'_>) -> Result<Secret, Error> {
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(Error::BadName("the name of a secret has 1 to 2048 bytes"));
        }
        let text = |s: &str| Value::String(s.to_string());
        let mut asked = vec![("SecretId".to_string(), text(name))];
        match version {
            Version::Current => {}
            Version::Id(id) => asked.push(("VersionId".to_string(), text(id))),
            Version::Label(label) => asked.push(("VersionStage".to_string(), text(label))),
        }
        let response = self.send(json::encode(&Value::Object(asked)).as_bytes())?;
        if response.status != 200 {
            return Err(refusal(&response));
        }
        let secret = read(&response.body).ok_or(Error::Unreadable)?;
        // Another version than the one that was asked for could be an old password, or one that is not in use yet.
        if matches!(version, Version::Id(id) if id != secret.version) {
            return Err(Error::Unreadable);
        }
        Ok(secret)
    }

    fn send(&self, body: &[u8]) -> Result<Response, Error> {
        let mut headers = vec![Header::new("Content-Type", TYPE), Header::new("X-Amz-Target", "secretsmanager.GetSecretValue")];
        headers.extend(self.keys.session.iter().map(|token| Header::new("X-Amz-Security-Token", token)));
        let keys = &self.keys.credentials;
        let signed = sigv4::sign(keys, "POST", "/", "", &headers, body, &(self.now)(), &self.region, "secretsmanager", &self.host);
        headers.push(Header::new("X-Amz-Date", &signed.amz_date));
        headers.push(Header::new("X-Amz-Content-Sha256", &signed.content_sha256));
        headers.push(Header::new("Authorization", &signed.authorization));
        let mut request = Request::new("POST", &format!("{}/", self.address)).map_err(Error::Connection)?.body(body);
        for header in &headers {
            request = request.header(&header.name, &header.value).map_err(Error::Connection)?;
        }
        client::send(&request, &self.options).map_err(Error::Connection)
    }
}

/// The time of this machine, in UTC. The service refuses one that is more than 15 minutes off.
fn now() -> Date {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (day, rest) = (datetime::calendar::Date::from_days((seconds / 86400) as i64), (seconds % 86400) as u32);
    Date { year: day.year(), month: day.month(), day: day.day(), hour: rest / 3600, minute: rest / 60 % 60, second: rest % 60 }
}

fn json(body: &[u8]) -> Option<Value> {
    json::decode(std::str::from_utf8(body).ok()?).ok()
}

/// `{"SecretString": .., "VersionId": ..}`, or `SecretBinary` in base64. Exactly one of the two.
fn read(body: &[u8]) -> Option<Secret> {
    let answer = json(body)?;
    let value = match (answer.get("SecretString"), answer.get("SecretBinary")) {
        (Some(text), None) => text.as_str()?.as_bytes().to_vec(),
        (None, Some(bytes)) => base64::decode(bytes.as_str()?)?,
        _ => return None,
    };
    Some(Secret { value, version: answer.get("VersionId")?.as_str()?.to_string() })
}

/// The word is in `__type`, after a `#` if there is one. The message next to it is left out: it may repeat what was sent.
fn refusal(response: &Response) -> Error {
    let answer = json(&response.body);
    let word = answer.as_ref().and_then(|a| a.get("__type")).and_then(|t| t.as_str()).unwrap_or("");
    let word = word.rsplit('#').next().unwrap_or("");
    match word {
        "ResourceNotFoundException" => Error::NotFound,
        "AccessDeniedException" | "NotAuthorized" => Error::Forbidden,
        _ if word.len() <= 64 && word.bytes().all(|b| b.is_ascii_alphanumeric()) => Error::Service(response.status, word.to_string()),
        _ => Error::Service(response.status, String::new()),
    }
}
