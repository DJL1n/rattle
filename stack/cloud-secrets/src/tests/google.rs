// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//! The same properties for Google Cloud. The answers have the form of the service's own reference
//! (`projects.secrets.versions.access`).

use super::{serve, Got};
use crate::google::{SecretManager, Tokens};
use crate::{Error, Secret, Version};
use client::Roots;
use google_storage::Token;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// "hello" with its CRC32C, 0x9a71bb4c.
const HELLO: &str = r#"{"data":"aGVsbG8=","dataCrc32c":"2591144780"}"#;

fn answer(payload: &str) -> String {
    format!(r#"{{"name":"projects/123456789012/secrets/db_password/versions/7","payload":{payload}}}"#)
}

/// `token-1`, then `token-2` and so on.
fn tokens() -> Arc<Tokens> {
    let count = AtomicU64::new(0);
    Arc::new(Tokens::new(move || {
        let token = Token::new(&format!("token-{}", count.fetch_add(1, Ordering::SeqCst) + 1))?;
        Ok((token, Duration::from_secs(3600)))
    }))
}

fn at(address: &str, project: &str) -> Result<SecretManager, Error> {
    SecretManager::at(address, project, tokens(), Arc::new(Roots::new()))
}

/// Asks a service that gives these answers one after the other, and returns the requests with the result.
fn ask(answers: &[(u16, &str)], version: Version<'_>) -> (Vec<Got>, Result<Secret, Error>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let manager = at(&format!("http://{address}"), "my-project").unwrap();
    std::thread::scope(|scope| {
        let served = scope.spawn(|| answers.iter().map(|(status, answer)| serve(&listener, *status, answer)).collect());
        let result = manager.get("db_password", version);
        // Ends the wait for a request that did not come.
        drop(TcpStream::connect(address));
        (served.join().unwrap(), result)
    })
}

fn current(status: u16, answer: &str) -> Result<Secret, Error> {
    ask(&[(status, answer)], Version::Current).1
}

#[test]
fn a_google_secret_is_read_by_name_and_version() {
    for (version, asked) in [(Version::Current, "latest"), (Version::Id("7"), "7"), (Version::Label("in-use_1"), "in-use_1")] {
        let (got, secret) = ask(&[(200, &answer(HELLO))], version);
        let secret = secret.unwrap();
        assert_eq!((secret.text(), secret.version()), (Some("hello"), "7"));
        assert_eq!(got[0].first, format!("GET /v1/projects/my-project/secrets/db_password/versions/{asked}:access HTTP/1.1"));
        assert_eq!((got[0].field("authorization"), got[0].body.as_str()), (Some("Bearer token-1"), ""));
    }
}

#[test]
fn an_answer_that_is_not_what_was_asked_for_is_an_error() {
    let good = answer(HELLO);
    assert_eq!(ask(&[(200, &good)], Version::Id("6")).1.unwrap_err(), Error::Unreadable);
    for bad in [
        good.replace("db_password", "db_password2"),
        good.replace("secrets/db_password", "secrets/x/db_password"),
        good.replace("versions/7", "versions/latest"),
        good.replace("aGVsbG8=", "aGVsbG9="),
        good.replace("2591144780", "2591144781"),
        good.replace(r#""2591144780""#, "2591144780"),
        good.replace("aGVsbG8=", "aGVsbG8 aGVsbG8"),
        good.replace(r#""data":"aGVsbG8=","#, ""),
        good.replace("name", "nam"),
        good[..good.len() - 1].to_string(),
    ] {
        let error = current(200, &bad).unwrap_err();
        assert_eq!(error, Error::Unreadable, "{bad}");
    }
}

#[test]
fn a_refused_token_is_replaced_once() {
    let good = answer(HELLO);
    let (got, secret) = ask(&[(401, "{}"), (200, &good)], Version::Current);
    assert_eq!(secret.unwrap().text(), Some("hello"));
    assert_eq!((got[0].field("authorization"), got[1].field("authorization")), (Some("Bearer token-1"), Some("Bearer token-2")));
    let error = ask(&[(401, "{}"), (401, "{}")], Version::Current).1.unwrap_err();
    assert_eq!(error.to_string(), "the service refused the access token, and a new one too");
}

#[test]
fn without_a_google_token_nothing_is_asked() {
    let none = Tokens::new(|| Err(google_storage::Error::NoToken("no account here".to_string())));
    // Nothing listens there: a request would end in another error.
    let manager = SecretManager::at("http://127.0.0.1:1", "p", Arc::new(none), Arc::new(Roots::new())).unwrap();
    assert_eq!(manager.get("db", Version::Current).unwrap_err(), Error::NoToken("no access token: no account here".to_string()));
}

#[test]
fn google_refusals_are_told_apart() {
    let refused = |status, word: &str| {
        current(status, &format!(r#"{{"error":{{"code":{status},"message":"EXAMPLE-PASSWORD","status":"{word}"}}}}"#)).unwrap_err()
    };
    assert_eq!(refused(404, "NOT_FOUND"), Error::NotFound);
    assert_eq!(refused(403, "PERMISSION_DENIED"), Error::Forbidden);
    // A version that was turned off or destroyed.
    assert_eq!(refused(400, "FAILED_PRECONDITION"), Error::Service(400, "FAILED_PRECONDITION".to_string()));
    assert_eq!(refused(429, "RESOURCE_EXHAUSTED"), Error::Service(429, "RESOURCE_EXHAUSTED".to_string()));
    for other in ["EXAMPLE-PASSWORD", &"A".repeat(65)] {
        assert_eq!(refused(400, other), Error::Service(400, String::new()));
    }
    assert_eq!(current(204, "").unwrap_err(), Error::Service(204, String::new()));
}

#[test]
fn a_google_token_is_never_printed() {
    let manager = at("https://secrets.example", "my-project").unwrap();
    assert!(manager.get("n/a", Version::Current).is_err());
    assert!(!format!("{manager:?}").contains("token-"), "{manager:?}");
    let secret = current(200, &answer(HELLO)).unwrap();
    assert_eq!(format!("{secret:?}"), r#"Secret(hidden, version "7")"#);
}

#[test]
fn a_google_answer_has_a_size_limit() {
    // The longest secret. This answer has no checksum.
    let longest = answer(&format!(r#"{{"data":"{}AA=="}}"#, "A".repeat(87380)));
    assert_eq!(current(200, &longest).unwrap().bytes().len(), 65536);
    let over = " ".repeat(128 * 1024 + 1);
    assert!(matches!(current(200, &over), Err(Error::Connection(client::Error::TooLarge(_)))));
}

#[test]
fn a_google_secret_is_asked_for_over_https_only() {
    let reached = |address: &str| at(address, "my-project").map(|_| ());
    assert_eq!(reached("https://secrets.example"), Ok(()));
    assert_eq!(reached("http://10.0.0.1"), Err(Error::BadName("another machine is reached over https only")));
    assert_eq!(reached("https://secrets.example/x"), Err(Error::BadName("the address has a path")));
    let manager = SecretManager::new("my-project", tokens(), Arc::new(Roots::new())).unwrap();
    assert!(format!("{manager:?}").contains(r#""https://secretmanager.googleapis.com""#), "{manager:?}");
}

#[test]
fn a_google_name_cannot_reach_something_else() {
    for project in ["", "..", "a/b", &"p".repeat(64)] {
        assert_eq!(at("http://127.0.0.1:1", project).map(|_| ()), Err(Error::BadName("not the id or the number of a project")));
    }
    // Nothing listens there: a name that is let through ends in another error.
    let manager = at("http://127.0.0.1:1", "123456789012").unwrap();
    for name in ["", "..", "a/versions/1", "a?b", "a%2Fb", "a:b", &"n".repeat(256)] {
        assert!(matches!(manager.get(name, Version::Current), Err(Error::BadName(_))), "{name}");
    }
    for version in ["", "0", "07", "+7", "latest", "7/x", &"1".repeat(20)] {
        assert!(matches!(manager.get("db", Version::Id(version)), Err(Error::BadName(_))), "{version}");
    }
    for label in ["", "7", "a/b", &"n".repeat(64)] {
        assert!(matches!(manager.get("db", Version::Label(label)), Err(Error::BadName(_))), "{label}");
    }
    assert!(matches!(manager.get(&"n".repeat(255), Version::Id("7")), Err(Error::Connection(_))));
}
