// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//! The properties the module docs claim, over a socket on this machine. The answers are those of the service's own
//! reference (`GetSecretValue`), and each signature is computed again from what arrived.

use crate::aws::{Keys, SecretsManager};
use crate::{base64, Error, Secret, Version};
use client::Roots;
use object_store::{sigv4, Credentials, Date, Header};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

const ID: &str = "EXAMPLE1-90ab-cdef-fedc-ba987SECRET1";
const DATE: Date = Date { year: 2026, month: 12, day: 23, hour: 9, minute: 30, second: 0 };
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

/// Asks a service that gives this answer, and returns the request with the result.
fn ask(status: u16, answer: &str, session: Option<&str>, name: &str, version: Version<'_>) -> (Got, Result<Secret, Error>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let mut manager = SecretsManager::at(&address, "eu-central-1", keys(session), Arc::new(Roots::new())).unwrap();
    manager.now = || DATE;
    std::thread::scope(|scope| {
        let served = scope.spawn(move || {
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
            let mut body = vec![0; got.field("content-length").unwrap().parse().unwrap()];
            stream.read_exact(&mut body).unwrap();
            got.body = String::from_utf8(body).unwrap();
            // The client may have closed already, when the answer is over its limit.
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
            got
        });
        let result = manager.get(name, version);
        (served.join().unwrap(), result)
    })
}

fn current(status: u16, answer: &str) -> Result<Secret, Error> {
    ask(status, answer, None, "db", Version::Current).1
}

#[test]
fn a_secret_is_read_by_name_and_version() {
    let text = answer(r#""SecretString":"{\"password\":\"EXAMPLE-PASSWORD\"}""#);
    for (version, body) in [
        (Version::Current, r#"{"SecretId":"prod/db \"1\""}"#.to_string()),
        (Version::Id(ID), format!(r#"{{"SecretId":"prod/db \"1\"","VersionId":"{ID}"}}"#)),
        (Version::Label("AWSPREVIOUS"), r#"{"SecretId":"prod/db \"1\"","VersionStage":"AWSPREVIOUS"}"#.to_string()),
    ] {
        let (got, secret) = ask(200, &text, None, "prod/db \"1\"", version);
        let secret = secret.unwrap();
        assert_eq!((secret.text(), secret.version()), (Some(r#"{"password":"EXAMPLE-PASSWORD"}"#), ID));
        assert_eq!((got.first.as_str(), got.body.as_str()), ("POST / HTTP/1.1", body.as_str()));
        assert_eq!(got.field("content-type"), Some("application/x-amz-json-1.1"));
        assert_eq!(got.field("x-amz-target"), Some("secretsmanager.GetSecretValue"));
        assert_eq!(got.field("x-amz-security-token"), None);
    }
}

#[test]
fn a_secret_of_bytes_is_decoded() {
    let secret = current(200, &answer(r#""SecretBinary":"AP/+AQ==""#)).unwrap();
    assert_eq!((secret.bytes(), secret.text()), (&[0, 255, 254, 1][..], None));
}

#[test]
fn base64_is_read_strictly() {
    // RFC 4648 section 10.
    for (text, bytes) in [("", ""), ("Zg==", "f"), ("Zm8=", "fo"), ("Zm9v", "foo"), ("Zm9vYg==", "foob"), ("Zm9vYmFy", "foobar")] {
        assert_eq!(base64::decode(text).as_deref(), Some(bytes.as_bytes()), "{text}");
    }
    assert_eq!(base64::decode("+/09"), Some(vec![0xfb, 0xfd, 0x3d]));
    for text in ["Zg=", "Zg", "Z===", "====", "Zh==", "Zm9=", "Zg==Zg==", "Zm-v", "Zm_v", "Zm9 ", "Zm9v\n"] {
        assert_eq!(base64::decode(text), None, "{text:?}");
    }
}

#[test]
fn the_signature_covers_the_body_and_every_field_of_ours() {
    for (session, covered) in [
        (None, "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target"),
        (Some(SESSION), "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target"),
    ] {
        let (got, _) = ask(200, "", session, "db", Version::Current);
        assert_eq!(got.field("x-amz-security-token"), session);
        let own: Vec<Header> = ["content-type", "x-amz-target", "x-amz-security-token"]
            .iter()
            .filter_map(|name| Some(Header::new(name, got.field(name)?)))
            .collect();
        let credentials = Credentials::new("AKIDEXAMPLE", SECRET_KEY);
        let host = got.field("host").unwrap();
        let signed = sigv4::sign(&credentials, "POST", "/", "", &own, got.body.as_bytes(), &DATE, "eu-central-1", "secretsmanager", host);
        assert_eq!(got.field("authorization"), Some(signed.authorization.as_str()));
        assert_eq!(got.field("x-amz-date"), Some("20261223T093000Z"));
        assert_eq!(got.field("x-amz-content-sha256"), Some(signed.content_sha256.as_str()));
        assert!(signed.authorization.contains(&format!("SignedHeaders={covered},")), "{}", signed.authorization);
    }
}

#[test]
fn the_signature_is_the_one_another_program_computes() {
    // Computed with Python's `hmac` and `hashlib` from the steps in the AWS documentation.
    let own = [
        Header::new("Content-Type", "application/x-amz-json-1.1"),
        Header::new("X-Amz-Target", "secretsmanager.GetSecretValue"),
        Header::new("X-Amz-Security-Token", SESSION),
    ];
    let (credentials, host) = (Credentials::new("AKIDEXAMPLE", SECRET_KEY), "secretsmanager.eu-central-1.amazonaws.com");
    let body = br#"{"SecretId":"db"}"#;
    let signed = sigv4::sign(&credentials, "POST", "/", "", &own, body, &DATE, "eu-central-1", "secretsmanager", host);
    let expected = "Signature=a65b1691e0ebbfe981bb7657e1cd013c27b1115217b111c31ee413d11031ec88";
    assert!(signed.authorization.ends_with(expected), "{}", signed.authorization);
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
    assert_eq!(ask(200, &text, None, "db", Version::Id(&"0".repeat(32))).1.unwrap_err(), Error::Unreadable);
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
fn only_https_leaves_this_machine() {
    let at = |address: &str, region: &str| SecretsManager::at(address, region, keys(None), Arc::new(Roots::new())).map(|_| ());
    for address in ["http://127.0.0.1:4566", "http://localhost:4566/", "http://[::1]:4566", "https://vpce-1.example"] {
        assert_eq!(at(address, "eu-central-1"), Ok(()), "{address}");
    }
    for address in ["http://secretsmanager.eu-central-1.amazonaws.com", "http://localhost.example", "http://10.0.0.1"] {
        assert_eq!(at(address, "eu-central-1"), Err(Error::BadName("a secret is read over https only")), "{address}");
    }
    assert_eq!(at("https://a.example/path", "eu-central-1"), Err(Error::BadName("the address has a path")));
    assert_eq!(at("a.example", "eu-central-1"), Err(Error::BadName("the address is not a URL")));
    // The region is a part of the address.
    for region in ["", "eu.example/", "EU", "a@b"] {
        assert!(SecretsManager::new(region, keys(None), Arc::new(Roots::new())).is_err(), "{region}");
    }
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

#[test]
fn keys_come_from_the_environment() {
    let from = |list: &[(&str, &str)]| Keys::from(|name| list.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string())).map(|_| ());
    let (access, secret) = (("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE"), ("AWS_SECRET_ACCESS_KEY", SECRET_KEY));
    assert_eq!(from(&[access, secret]), Ok(()));
    assert_eq!(from(&[access, secret, ("AWS_SESSION_TOKEN", "")]), Ok(()));
    assert_eq!(from(&[secret]), Err(Error::BadKey("AWS_ACCESS_KEY_ID is not set")));
    assert_eq!(from(&[access]), Err(Error::BadKey("AWS_SECRET_ACCESS_KEY is not set")));
    assert_eq!(from(&[access, ("AWS_SECRET_ACCESS_KEY", "")]), Err(Error::BadKey("the secret key is empty")));
    // A line break would end the header.
    for bad in [[("AWS_ACCESS_KEY_ID", "A\nB"), secret, secret], [access, secret, ("AWS_SESSION_TOKEN", "a b")]] {
        assert!(matches!(from(&bad), Err(Error::BadKey(_))), "{bad:?}");
    }
}
