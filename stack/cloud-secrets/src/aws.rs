// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! AWS Secrets Manager: `GetSecretValue`.

use crate::{Error, Secret, Version};
use ::aws::{base64, Api};
use client::Roots;
use json::Value;
use std::sync::Arc;
use std::time::Duration;

pub use ::aws::Keys;

/// The longest name or ARN of a secret, by the service's reference.
const MAX_NAME: usize = 2048;

/// The longest answer. A secret has at most 65536 bytes, and each can take six in JSON.
const MAX_ANSWER: usize = 512 * 1024;

const TYPE: &str = "application/x-amz-json-1.1";

/// The secrets of one account in one region.
#[derive(Clone, Debug)]
pub struct SecretsManager {
    api: Api,
}

impl SecretsManager {
    /// The service in `region`, such as `eu-central-1`. Its certificate has to chain to one of `roots`.
    pub fn new(region: &str, keys: Keys, roots: Arc<Roots>) -> Result<SecretsManager, Error> {
        Ok(SecretsManager::over(Api::new("secretsmanager", TYPE, region, keys, roots)?))
    }

    /// The same at another address: a private endpoint, or an emulator on this machine. A plain `http` address of
    /// another machine is refused, since the secret would cross the network for all to read.
    pub fn at(address: &str, region: &str, keys: Keys, roots: Arc<Roots>) -> Result<SecretsManager, Error> {
        Ok(SecretsManager::over(Api::at(address, "secretsmanager", TYPE, region, keys, roots)?))
    }

    fn over(api: Api) -> SecretsManager {
        SecretsManager { api: api.limits(Duration::from_secs(10), MAX_ANSWER) }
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
        let answer = self.api.call("secretsmanager.GetSecretValue", &Value::Object(asked))?;
        let secret = read(&answer).ok_or(Error::Unreadable)?;
        // Another version than the one that was asked for could be an old password, or one that is not in use yet.
        if matches!(version, Version::Id(id) if id != secret.version) {
            return Err(Error::Unreadable);
        }
        Ok(secret)
    }
}

/// `{"SecretString": .., "VersionId": ..}`, or `SecretBinary` in base64. Exactly one of the two.
fn read(answer: &Value) -> Option<Secret> {
    let value = match (answer.get("SecretString"), answer.get("SecretBinary")) {
        (Some(text), None) => text.as_str()?.as_bytes().to_vec(),
        (None, Some(bytes)) => base64::decode(bytes.as_str()?)?,
        _ => return None,
    };
    Some(Secret { value, version: answer.get("VersionId")?.as_str()?.to_string() })
}

impl From<::aws::Error> for Error {
    fn from(error: ::aws::Error) -> Error {
        match error {
            ::aws::Error::BadAddress(why) => Error::BadName(why),
            ::aws::Error::BadKey(why) => Error::BadKey(why),
            ::aws::Error::Refused(status, word) => match word.as_str() {
                "ResourceNotFoundException" => Error::NotFound,
                "AccessDeniedException" | "NotAuthorized" => Error::Forbidden,
                _ => Error::Service(status, word),
            },
            ::aws::Error::Connection(error) => Error::Connection(error),
            ::aws::Error::Unreadable => Error::Unreadable,
        }
    }
}
