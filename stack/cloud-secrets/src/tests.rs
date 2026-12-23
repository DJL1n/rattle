// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//! The properties the module docs claim, over a socket on this machine. The answers are those of the service's own
//! reference (`GetSecretValue`).

use crate::aws::{Keys, SecretsManager};
use crate::{Error, Secret, Version};
use client::Roots;
use object_store::Header;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

mod google;

const ID: &str = "EXAMPLE1-90ab-cdef-fedc-ba987SECRET1";
// The example key of the AWS documentation.
const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const SESSION: &str = "SESSION/token+EXAMPLE==";

/// The answer of the reference, with `field` as the part that holds the secret.
fn answer(field: &str) -> String {
    let arn = "arn:aws:secretsmanager:us-west-2:123456789012:secret:MyTestDatabaseSecret-a1b2c3"; // not-a-secret: the example name of the reference
    format!(r#"{{"ARN":"{arn}","CreatedDate":1.523477145713E9,"Name":"MyTestDatabaseSecret",{field},"VersionId":"{ID}"}}"#)
}

fn keys(session: Option<&str>) -> Keys {
    Keys::new("AKIDEXAMPLE", SECRET_KEY, session).unwrap()
}

/// What arrived at the service.
struct Got {
    first: String,
    fields: Vec<Header>,
    body: String,
}

impl Got {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|h| h.name == name).map(|h| h.value.as_str())
    }
}

/// Answers one request on `listener` and gives it back.
fn serve(listener: &TcpListener, status: u16, answer: &str) -> Got {
    let (mut stream, _) = listener.accept().unwrap();
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let first = lines.next().unwrap().to_string();
    let fields = lines.map(|line| line.split_once(':').unwrap()).map(|(n, v)| Header::new(n, v)).collect();
    let mut got = Got { first, fields, body: String::new() };
    let mut body = vec![0; got.field("content-length").map_or(0, |n| n.parse().unwrap())];
    stream.read_exact(&mut body).unwrap();
    got.body = String::from_utf8(body).unwrap();
    // The client may have closed already, when the answer is over its limit.
    let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
    got
}

/// Asks a service that gives this answer, and returns the request with the result.
fn ask(status: u16, answer: &str, name: &str, version: Version<'_>) -> (Got, Result<Secret, Error>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let manager = SecretsManager::at(&address, "eu-central-1", keys(None), Arc::new(Roots::new())).unwrap();
    std::thread::scope(|scope| {
        let served = scope.spawn(move || serve(&listener, status, answer));
        let result = manager.get(name, version);
        (served.join().unwrap(), result)
    })
}

fn current(status: u16, answer: &str) -> Result<Secret, Error> {
    ask(status, answer, "db", Version::Current).1
}

#[test]
fn a_secret_is_read_by_name_and_version() {
    let text = answer(r#""SecretString":"{\"password\":\"EXAMPLE-PASSWORD\"}""#);
    for (version, body) in [
        (Version::Current, r#"{"SecretId":"prod/db \"1\""}"#.to_string()),
        (Version::Id(ID), format!(r#"{{"SecretId":"prod/db \"1\"","VersionId":"{ID}"}}"#)),
        (Version::Label("AWSPREVIOUS"), r#"{"SecretId":"prod/db \"1\"","VersionStage":"AWSPREVIOUS"}"#.to_string()),
    ] {
        let (got, secret) = ask(200, &text, "prod/db \"1\"", version);
        let secret = secret.unwrap();
        assert_eq!((secret.text(), secret.version()), (Some(r#"{"password":"EXAMPLE-PASSWORD"}"#), ID));
        assert_eq!((got.first.as_str(), got.body.as_str()), ("POST / HTTP/1.1", body.as_str()));
        assert_eq!(got.field("content-type"), Some("application/x-amz-json-1.1"));
        assert_eq!(got.field("x-amz-target"), Some("secretsmanager.GetSecretValue"));
        // The rest of the signature is tested in `aws`.
        assert!(got.field("authorization").unwrap().contains("/eu-central-1/secretsmanager/aws4_request"));
    }
}

#[test]
fn a_secret_of_bytes_is_decoded() {
    let secret = current(200, &answer(r#""SecretBinary":"AP/+AQ==""#)).unwrap();
    assert_eq!((secret.bytes(), secret.text()), (&[0, 255, 254, 1][..], None));
}

#[test]
fn a_secret_or_a_key_is_never_printed() {
    let secret = current(200, &answer(r#""SecretString":"EXAMPLE-PASSWORD""#)).unwrap();
    assert_eq!(format!("{secret:?}"), format!("Secret(hidden, version {ID:?})"));
    let manager = SecretsManager::new("eu-central-1", keys(Some(SESSION)), Arc::new(Roots::new())).unwrap();
    let printed = format!("{manager:?}");
    for hidden in ["AKIDEXAMPLE", SECRET_KEY, SESSION] {
        assert!(!printed.contains(hidden), "{printed}");
    }
    // Answers that hold the secret and cannot be read, and a refusal that repeats it.
    let cut = answer(r#""SecretString":"EXAMPLE-PASSWORD""#);
    let both = answer(r#""SecretString":"EXAMPLE-PASSWORD","SecretBinary":"Zm9v""#);
    let bad = answer(r#""SecretBinary":"EXAMPLE PASSWORD""#);
    let refused = r#"{"__type":"EXAMPLE-PASSWORD","Message":"EXAMPLE-PASSWORD"}"#;
    for (status, text) in [(200, &cut[..cut.len() - 1]), (200, &both), (200, &bad), (400, refused)] {
        let error = current(status, text).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("PASSWORD"), "{error:?}");
        assert_eq!(error, if status == 200 { Error::Unreadable } else { Error::Service(400, String::new()) });
    }
}

#[test]
fn refusals_are_told_apart() {
    let refused = |status, word: &str| current(status, &format!(r#"{{"__type":"{word}","message":"no"}}"#)).unwrap_err();
    assert_eq!(refused(400, "ResourceNotFoundException"), Error::NotFound);
    assert_eq!(refused(400, "com.amazonaws.secretsmanager#ResourceNotFoundException"), Error::NotFound);
    assert_eq!(refused(400, "AccessDeniedException"), Error::Forbidden);
    assert_eq!(refused(400, "NotAuthorized"), Error::Forbidden);
    assert_eq!(refused(400, "ThrottlingException"), Error::Service(400, "ThrottlingException".to_string()));
    assert_eq!(refused(400, &"A".repeat(65)), Error::Service(400, String::new()));
    assert_eq!(current(503, "<html>").unwrap_err(), Error::Service(503, String::new()));
}

#[test]
fn another_version_than_the_one_asked_for_is_an_error() {
    let text = answer(r#""SecretString":"old""#);
    assert_eq!(ask(200, &text, "db", Version::Id(&"0".repeat(32))).1.unwrap_err(), Error::Unreadable);
}

#[test]
fn an_answer_has_a_size_limit() {
    // The longest secret, each byte as six.
    let longest = answer(&format!(r#""SecretString":"{}""#, "\\u0001".repeat(65536)));
    assert_eq!(current(200, &longest).unwrap().bytes().len(), 65536);
    let over = " ".repeat(512 * 1024 + 1);
    assert!(matches!(current(200, &over), Err(Error::Connection(client::Error::TooLarge(_)))));
}

#[test]
fn a_secret_is_asked_for_over_https_only() {
    let at = |address: &str| SecretsManager::at(address, "eu-central-1", keys(None), Arc::new(Roots::new())).map(|_| ());
    assert_eq!(at("https://vpce-1.example"), Ok(()));
    assert_eq!(at("http://10.0.0.1"), Err(Error::BadName("another machine is reached over https only")));
    let manager = SecretsManager::new("eu-central-1", keys(None), Arc::new(Roots::new())).unwrap();
    assert!(format!("{manager:?}").contains(r#""https://secretsmanager.eu-central-1.amazonaws.com""#), "{manager:?}");
}

#[test]
fn names_that_the_service_would_refuse_are_not_sent() {
    // Nothing listens there: a name that is let through ends in another error.
    let manager = SecretsManager::at("http://127.0.0.1:1", "eu-central-1", keys(None), Arc::new(Roots::new())).unwrap();
    for name in [String::new(), "n".repeat(2049)] {
        assert!(matches!(manager.get(&name, Version::Current), Err(Error::BadName(_))), "{}", name.len());
    }
    assert!(matches!(manager.get(&"n".repeat(2048), Version::Current), Err(Error::Connection(_))));
}
