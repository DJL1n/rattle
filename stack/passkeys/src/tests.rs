// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

use crate::routes::{routes, Enter, Sessions, Who};
use crate::store::{Store, Table};
use crate::waiting::{For, Waiting};
use crate::{Account, Asked, Error, Passkey, Passkeys, Site, LIFETIME, MAX_PER_ACCOUNT};
use auth::passkey::Refused;
use crypto::{p256, sha256};
use http::router::Router;
use json::Value;
use server::Handler;
use session::base64url;
use session::signed::{Keys, Policy};
use session::store::Memory;
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const START: u64 = 1_800_000_000;
const ORIGIN: &str = "https://example.org";

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(START) };
}

fn now() -> u64 {
    NOW.get()
}

/// A new file that goes away with the test.
struct File(PathBuf);

impl File {
    fn new() -> File {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        File(std::env::temp_dir().join(format!("passkeys-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))))
    }

    fn open(&self) -> Arc<Table> {
        Arc::new(Table::open(&self.0).unwrap())
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct World {
    passkeys: Arc<Passkeys>,
    store: Arc<Table>,
    file: File,
}

impl World {
    fn new() -> World {
        let file = File::new();
        let store = file.open();
        let site = Site { name: "Example".into(), rp_id: "example.org".into(), origins: vec![ORIGIN.into(), "https://www.example.org".into()] };
        World { passkeys: Arc::new(Passkeys::new(site, store.clone(), now)), store, file }
    }

    fn add(&self, account: &Account, device: &mut Device) -> Result<Passkey, Error> {
        let asked = self.passkeys.ask_new(account).unwrap();
        self.passkeys.take_new(Some(account), &asked.ticket, &device.create(&asked.options))
    }

    fn sign_in(&self, device: &mut Device) -> Result<Passkey, Error> {
        let asked = self.passkeys.ask().unwrap();
        self.passkeys.take(&asked.ticket, &device.get(&asked.options))
    }
}

fn account(name: &str) -> Account {
    Account { id: format!("account {name}"), name: name.into() }
}

/// An authenticator with one passkey, and the browser around it.
#[derive(Clone)]
struct Device {
    secret: [u8; 32],
    id: Vec<u8>,
    handle: Option<Vec<u8>>,
    count: u32,
    /// Present, verified, may be backed up.
    flags: u8,
    origin: &'static str,
    rp_id: &'static str,
}

impl Device {
    fn new(number: u8) -> Device {
        Device { secret: [number; 32], id: vec![number; 16], handle: None, count: 0, flags: 0b1101, origin: ORIGIN, rp_id: "example.org" }
    }

    fn client_data(&self, ceremony: &str, options: &Value) -> Vec<u8> {
        let challenge = member(options, &["challenge"]).as_str().unwrap();
        format!(r#"{{"type":"webauthn.{ceremony}","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#, self.origin).into_bytes()
    }

    fn data(&self, flags: u8) -> Vec<u8> {
        [&sha256(self.rp_id.as_bytes())[..], &[self.flags | flags], &self.count.to_be_bytes()].concat()
    }

    /// The answer to a registration, with the attestation `none`.
    fn create(&mut self, options: &Value) -> String {
        self.handle = Some(base64url::decode(member(options, &["user", "id"]).as_str().unwrap()).unwrap());
        let point = p256::SigningKey::from_bytes(&self.secret).unwrap().public_key();
        let key = [&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32], &point[1..33], &[0x22, 0x58, 32], &point[33..]].concat();
        let data = [&self.data(0x40)[..], &[9; 16], &(self.id.len() as u16).to_be_bytes(), &self.id, &key].concat();
        assert!((24..256).contains(&data.len()));
        let object = [b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".as_slice(), &[data.len() as u8], &data].concat();
        self.answer(vec![("clientDataJSON", self.client_data("create", options)), ("attestationObject", object)])
    }

    /// The answer to a sign-in.
    fn get(&mut self, options: &Value) -> String {
        let (client, data) = (self.client_data("get", options), self.data(0));
        let signed = [&data[..], &sha256(&client)].concat();
        let signature = p256::SigningKey::from_bytes(&self.secret).unwrap().sign(&signed).to_der().to_vec();
        let mut members = vec![("clientDataJSON", client), ("authenticatorData", data), ("signature", signature)];
        members.extend(self.handle.clone().map(|handle| ("userHandle", handle)));
        self.answer(members)
    }

    fn answer(&self, members: Vec<(&str, Vec<u8>)>) -> String {
        let members: Vec<String> = members.iter().map(|(name, bytes)| format!(r#""{name}":"{}""#, base64url::encode(bytes))).collect();
        format!(r#"{{"type":"public-key","id":"{}","response":{{{}}}}}"#, base64url::encode(&self.id), members.join(","))
    }
}

fn member<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(value, |value, name| value.get(name).unwrap_or_else(|| panic!("no {name}")))
}

#[test]
fn a_passkey_is_added_and_signs_its_account_in() {
    let world = World::new();
    let (ann, ben) = (account("Ann"), account("Ben"));
    let (mut phone, mut key) = (Device::new(1), Device::new(2));
    phone.count = 5;
    let added = world.add(&ann, &mut phone).unwrap();
    assert_eq!((&added.account, added.added, added.used), (&ann.id, START, None));
    assert_eq!((&added.credential.id, added.credential.sign_count, added.credential.backed_up), (&phone.id, 5, false));
    assert_eq!(world.store.of(&ann.id), Ok(vec![added.clone()]));
    world.add(&ben, &mut key).unwrap();

    NOW.set(START + 60);
    phone.count = 6;
    // It was copied to the person's other devices in the meantime.
    phone.flags |= 0b10000;
    let entered = world.sign_in(&mut phone).unwrap();
    let mut wanted = added;
    (wanted.credential.sign_count, wanted.credential.backed_up, wanted.used) = (6, true, Some(START + 60));
    assert_eq!(entered, wanted);
    assert_eq!(world.store.find(&phone.id), Ok(Some(wanted)));
    // This one does not count, as many do not.
    for _ in 0..2 {
        assert_eq!(world.sign_in(&mut key).unwrap().account, ben.id);
    }
}

#[test]
fn a_question_says_what_the_browser_needs() {
    let world = World::new();
    let ann = account("Ann");
    let first = world.passkeys.ask_new(&ann).unwrap().options;
    let bytes = |options: &Value, path: &[&str]| base64url::decode(member(options, path).as_str().unwrap()).unwrap();
    let wanted = r#"{"rp":{"id":"example.org","name":"Example"},"user":{"id":"HANDLE","name":"Ann","displayName":"Ann"},"challenge":"CHALLENGE","pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],"timeout":300000,"excludeCredentials":[],"authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"attestation":"none"}"#;
    let filled = |text: &str, options: &Value| {
        let handle = options.get("user").map_or("", |_| member(options, &["user", "id"]).as_str().unwrap());
        text.replace("HANDLE", handle).replace("CHALLENGE", member(options, &["challenge"]).as_str().unwrap())
    };
    assert_eq!(json::encode(&first), filled(wanted, &first));
    let again = world.passkeys.ask_new(&ann).unwrap().options;
    for path in [&["challenge"][..], &["user", "id"]] {
        assert_eq!(bytes(&first, path).len(), 32);
        assert_ne!(bytes(&first, path), bytes(&again, path));
    }

    // The next one is for the same account on the device, and not on the same device again.
    let mut phone = Device::new(1);
    world.add(&ann, &mut phone).unwrap();
    let second = world.passkeys.ask_new(&ann).unwrap().options;
    assert_eq!(bytes(&second, &["user", "id"]), phone.handle.clone().unwrap());
    let known = format!(r#"[{{"type":"public-key","id":"{}"}}]"#, base64url::encode(&phone.id));
    assert_eq!(json::encode(member(&second, &["excludeCredentials"])), known);
    assert_ne!(bytes(&world.passkeys.ask_new(&account("Ben")).unwrap().options, &["user", "id"]), phone.handle.unwrap());

    // A sign-in names no account and no passkey.
    let sign_in = world.passkeys.ask().unwrap().options;
    let wanted = r#"{"challenge":"CHALLENGE","timeout":300000,"rpId":"example.org","allowCredentials":[],"userVerification":"required"}"#;
    assert_eq!(json::encode(&sign_in), filled(wanted, &sign_in));
    assert_ne!(bytes(&sign_in, &["challenge"]), bytes(&world.passkeys.ask().unwrap().options, &["challenge"]));
}

#[test]
fn an_answer_is_taken_once() {
    let world = World::new();
    let ann = account("Ann");
    let mut phone = Device::new(1);
    let asked = world.passkeys.ask_new(&ann).unwrap();
    let answer = phone.create(&asked.options);
    assert!(world.passkeys.take_new(Some(&ann), &asked.ticket, &answer).is_ok());
    assert_eq!(world.passkeys.take_new(Some(&ann), &asked.ticket, &answer), Err(Error::NoChallenge));

    let asked = world.passkeys.ask().unwrap();
    let answer = phone.get(&asked.options);
    assert!(world.passkeys.take(&asked.ticket, &answer).is_ok());
    assert_eq!(world.passkeys.take(&asked.ticket, &answer), Err(Error::NoChallenge));

    // A wrong answer is an answer.
    let asked = world.passkeys.ask().unwrap();
    assert_eq!(world.passkeys.take(&asked.ticket, "{}"), Err(Error::Malformed));
    assert_eq!(world.passkeys.take(&asked.ticket, &phone.get(&asked.options)), Err(Error::NoChallenge));
}

#[test]
fn a_challenge_is_for_one_browser_and_one_ceremony() {
    let world = World::new();
    let ann = account("Ann");
    let mut phone = Device::new(1);
    world.add(&ann, &mut phone).unwrap();
    let (mine, theirs) = (world.passkeys.ask().unwrap(), world.passkeys.ask().unwrap());
    for guess in ["", &mine.ticket[..42]] {
        assert_eq!(world.passkeys.take(guess, &phone.get(&mine.options)), Err(Error::NoChallenge));
    }
    assert_eq!(world.passkeys.take(&theirs.ticket, &phone.get(&mine.options)), Err(Error::Refused(Refused::Challenge)));
    assert!(world.passkeys.take(&mine.ticket, &phone.get(&mine.options)).is_ok());

    let Asked { ticket, options } = world.passkeys.ask_new(&ann).unwrap();
    assert_eq!(world.passkeys.take(&ticket, &phone.get(&options)), Err(Error::NoChallenge));
    let Asked { ticket, .. } = world.passkeys.ask().unwrap();
    assert_eq!(world.passkeys.take_new(Some(&ann), &ticket, &Device::new(2).create(&options)), Err(Error::NoChallenge));
}

#[test]
fn a_challenge_ends_after_five_minutes() {
    let world = World::new();
    let mut phone = Device::new(1);
    world.add(&account("Ann"), &mut phone).unwrap();
    let (first, second) = (world.passkeys.ask().unwrap(), world.passkeys.ask().unwrap());
    NOW.set(START + LIFETIME);
    assert!(world.passkeys.take(&first.ticket, &phone.get(&first.options)).is_ok());
    NOW.set(START + LIFETIME + 1);
    assert_eq!(world.passkeys.take(&second.ticket, &phone.get(&second.options)), Err(Error::NoChallenge));
}

#[test]
fn few_challenges_wait_and_the_oldest_makes_room() {
    let waiting = Waiting::new(2);
    let tickets: Vec<String> = (0..3).map(|i| waiting.put(For::SignIn, [i; 32], 10).unwrap()).collect();
    assert_eq!(waiting.len(), 2);
    assert!(waiting.take(&tickets[0], 10).is_none());
    assert_eq!(waiting.take(&tickets[2], 10).unwrap().1, [2; 32]);
    assert_eq!(waiting.take(&tickets[1], 10).unwrap().1, [1; 32]);
    // The old ones go by themselves.
    let many = Waiting::new(100);
    for _ in 0..50 {
        many.put(For::SignIn, [0; 32], 10).unwrap();
    }
    many.put(For::SignIn, [0; 32], 11 + LIFETIME).unwrap();
    assert_eq!(many.len(), 1);
}

#[test]
fn a_passkey_is_added_only_to_the_account_that_asked() {
    let world = World::new();
    let (ann, ben) = (account("Ann"), account("Ben"));
    for now_signed_in in [Some(&ben), None] {
        let asked = world.passkeys.ask_new(&ann).unwrap();
        let answer = Device::new(1).create(&asked.options);
        assert_eq!(world.passkeys.take_new(now_signed_in, &asked.ticket, &answer), Err(Error::NotSignedIn));
    }
    assert_eq!(world.store.find(&Device::new(1).id), Ok(None));
}

#[test]
fn a_passkey_has_one_account() {
    let world = World::new();
    let (ann, ben) = (account("Ann"), account("Ben"));
    let mut phone = Device::new(1);
    let added = world.add(&ann, &mut phone).unwrap();
    // The ID of Ann's passkey with a key of somebody else's.
    let mut thief = Device { id: phone.id.clone(), ..Device::new(2) };
    assert_eq!(world.add(&ben, &mut thief), Err(Error::Taken));
    assert_eq!(world.add(&ann, &mut thief), Err(Error::Taken));
    assert_eq!(world.store.find(&phone.id), Ok(Some(added)));
}

#[test]
fn an_account_has_so_many_passkeys_and_no_more() {
    let world = World::new();
    let ann = account("Ann");
    let early = world.passkeys.ask_new(&ann).unwrap();
    for number in 1..=MAX_PER_ACCOUNT {
        world.add(&ann, &mut Device::new(number as u8)).unwrap();
    }
    assert_eq!(world.passkeys.ask_new(&ann), Err(Error::Full));
    // This one asked while there was room.
    let answer = Device::new(99).create(&early.options);
    assert_eq!(world.passkeys.take_new(Some(&ann), &early.ticket, &answer), Err(Error::Full));
    assert!(world.add(&account("Ben"), &mut Device::new(99)).is_ok());
}

#[test]
fn the_device_has_to_name_the_account() {
    let world = World::new();
    let (mut phone, mut other) = (Device::new(1), Device::new(2));
    world.add(&account("Ann"), &mut phone).unwrap();
    world.add(&account("Ben"), &mut other).unwrap();
    for handle in [None, Some(vec![]), other.handle.clone()] {
        assert_eq!(world.sign_in(&mut Device { handle, ..phone.clone() }), Err(Error::OtherAccount));
    }
    assert!(world.sign_in(&mut phone).is_ok());
}

#[test]
fn a_removed_passkey_signs_nobody_in() {
    let world = World::new();
    let (ann, ben) = (account("Ann"), account("Ben"));
    let mut phone = Device::new(1);
    world.add(&ann, &mut phone).unwrap();
    assert_eq!(world.store.remove(&ben.id, &phone.id), Ok(false));
    assert!(world.sign_in(&mut phone).is_ok());
    assert_eq!(world.store.remove(&ann.id, &phone.id), Ok(true));
    assert_eq!(world.sign_in(&mut phone), Err(Error::Unknown));
}

#[test]
fn a_copied_passkey_signs_nobody_in() {
    let world = World::new();
    let mut phone = Device::new(1);
    phone.count = 7;
    let was = world.add(&account("Ann"), &mut phone).unwrap().credential;
    assert_eq!(world.sign_in(&mut phone), Err(Error::Copied));
    phone.count = 8;
    let now_is = world.sign_in(&mut phone).unwrap().credential;
    phone.count = 7;
    assert_eq!(world.sign_in(&mut phone), Err(Error::Copied));
    // Two answers were checked against the same counter: only the first is noted.
    assert_eq!(world.store.used(&was, 9, false, START), Ok(false));
    assert_eq!(world.store.find(&phone.id).unwrap().unwrap().credential, now_is);
    assert_eq!(world.store.used(&now_is, 9, false, START), Ok(true));
}

/// Forgets the passkey, or changes its counter, between the check and the note.
struct Hasty(Arc<Table>);

impl Store for Hasty {
    fn add(&self, passkey: &Passkey) -> Result<(), Error> {
        self.0.add(passkey)
    }
    fn find(&self, id: &[u8]) -> Result<Option<Passkey>, Error> {
        let found = self.0.find(id)?;
        if let Some(passkey) = &found {
            self.0.used(&passkey.credential, passkey.credential.sign_count + 1, false, START)?;
        }
        Ok(found)
    }
    fn of(&self, account: &str) -> Result<Vec<Passkey>, Error> {
        self.0.of(account)
    }
    fn used(&self, was: &auth::passkey::Credential, sign_count: u32, backed_up: bool, now: u64) -> Result<bool, Error> {
        self.0.used(was, sign_count, backed_up, now)
    }
    fn remove(&self, account: &str, id: &[u8]) -> Result<bool, Error> {
        self.0.remove(account, id)
    }
}

#[test]
fn of_two_answers_at_once_one_signs_in() {
    let world = World::new();
    let mut phone = Device::new(1);
    world.add(&account("Ann"), &mut phone).unwrap();
    let site = Site { name: String::new(), rp_id: "example.org".into(), origins: vec![ORIGIN.into()] };
    let passkeys = Passkeys::new(site, Arc::new(Hasty(world.store.clone())), now);
    phone.count = 5;
    let asked = passkeys.ask().unwrap();
    assert_eq!(passkeys.take(&asked.ticket, &phone.get(&asked.options)), Err(Error::Copied));
}

#[test]
fn every_check_of_an_answer_is_made() {
    let world = World::new();
    let ann = account("Ann");
    let mut phone = Device::new(1);
    world.add(&ann, &mut phone).unwrap();
    let wrong = [
        (Device { origin: "https://example.org.evil.test", ..phone.clone() }, Refused::Origin),
        (Device { rp_id: "evil.test", ..phone.clone() }, Refused::RelyingParty),
        (Device { flags: 0b1001, ..phone.clone() }, Refused::UserNotVerified),
    ];
    for (device, why) in wrong {
        assert_eq!(world.sign_in(&mut device.clone()), Err(Error::Refused(why)));
        assert_eq!(world.add(&ann, &mut Device { id: vec![3; 16], ..device }), Err(Error::Refused(why)));
    }
    assert_eq!(world.sign_in(&mut Device { secret: [2; 32], ..phone.clone() }), Err(Error::Refused(Refused::BadSignature)));
    // The second origin of the site is as good as the first.
    assert!(world.sign_in(&mut Device { origin: "https://www.example.org", ..phone }).is_ok());
}

#[test]
fn what_is_no_answer_is_refused() {
    let world = World::new();
    let ann = account("Ann");
    let mut phone = Device::new(1);
    world.add(&ann, &mut phone).unwrap();
    for (from, to) in [
        ("{", "["),
        ("public-key", "password"),
        (r#""type":"public-key","#, ""),
        (r#""id":""#, r#""id":"=""#),
        (r#""id""#, r#""rawId""#),
        ("response", "answer"),
        ("clientDataJSON", "clientData"),
        ("signature", "sig"),
        ("authenticatorData", "data"),
        (r#""signature":""#, r#""signature":"*"#),
    ] {
        let asked = world.passkeys.ask().unwrap();
        let answer = phone.get(&asked.options);
        assert!(answer.contains(from), "{from}");
        assert_eq!(world.passkeys.take(&asked.ticket, &answer.replacen(from, to, 1)), Err(Error::Malformed), "{from}");
    }
    for member in ["clientDataJSON", "attestationObject"] {
        let asked = world.passkeys.ask_new(&ann).unwrap();
        let answer = Device::new(2).create(&asked.options).replace(member, "other");
        assert_eq!(world.passkeys.take_new(Some(&ann), &asked.ticket, &answer), Err(Error::Malformed), "{member}");
    }
}

#[test]
fn passkeys_are_there_after_a_restart() {
    let world = World::new();
    let ann = account("Ann");
    let (mut phone, mut key) = (Device::new(2), Device::new(1));
    let first = world.add(&ann, &mut phone).unwrap();
    NOW.set(START + 1);
    let second = world.add(&ann, &mut key).unwrap();
    phone.count = 3;
    world.sign_in(&mut phone).unwrap();
    let again = world.file.open();
    let mut wanted = first;
    (wanted.credential.sign_count, wanted.used) = (3, Some(START + 1));
    // The oldest first, though its ID is the later one.
    assert_eq!(again.of(&ann.id), Ok(vec![wanted, second]));
    assert_eq!(again.of("account"), Ok(vec![]));
}

#[test]
fn a_file_with_something_else_is_refused() {
    let file = File::new();
    std::fs::write(&file.0, "not a database").unwrap();
    assert!(matches!(Table::open(&file.0), Err(Error::Store(_))));
    std::fs::remove_file(&file.0).unwrap();
    let mut database = db::store::Database::open(&file.0).unwrap();
    database.execute("CREATE TABLE passkey (id TEXT PRIMARY KEY)", &[]).unwrap();
    assert!(matches!(Table::open(&file.0), Err(Error::Store(_))));

    // A row that no passkey can be is an error, and not nobody.
    let world = World::new();
    world.add(&account("Ann"), &mut Device::new(1)).unwrap();
    let mut database = db::store::Database::open(&world.file.0).unwrap();
    database.execute("UPDATE passkey SET backed_up = 2", &[]).unwrap();
    assert!(matches!(world.file.open().find(&Device::new(1).id), Err(Error::Store(_))));
}

// ---- over HTTP ----

const COOKIE: &str = "__Host-session";

/// One request, and what was answered.
struct Wire {
    request: io::Cursor<Vec<u8>>,
    answer: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.request.read(into)
    }
}

impl Write for Wire {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.answer.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Web {
    world: World,
    router: Router<Handler>,
    sessions: Arc<Sessions>,
    reported: Arc<Mutex<Vec<Error>>>,
}

struct Got {
    status: u16,
    head: String,
    body: String,
}

impl Got {
    /// `NAME=VALUE` of a cookie that the answer sets.
    fn cookie(&self, name: &str) -> String {
        let field = self.head.lines().find(|line| line.starts_with(&format!("Set-Cookie: {name}="))).unwrap_or_else(|| panic!("{}", self.head));
        field["Set-Cookie: ".len()..].split(';').next().unwrap().to_string()
    }

    fn refused(&self) -> (u16, &str) {
        (self.status, self.body.strip_prefix(r#"{"error":""#).and_then(|rest| rest.strip_suffix(r#""}"#)).unwrap_or(&self.body))
    }
}

impl Web {
    fn new() -> Web {
        let world = World::new();
        let sessions = Arc::new(Sessions {
            keys: Keys::new(&[&[7; 32]]).unwrap(),
            cookie: COOKIE.into(),
            policy: Policy::new(3600),
            live: Arc::new(Memory::new(10)),
            clock: now,
        });
        let (asking, entering, reported) = (sessions.clone(), sessions.clone(), Arc::new(Mutex::new(vec![])));
        let who: Who = Arc::new(move |call| asking.account(call).map(|id| Account { name: id.replace("account ", ""), id }));
        let enter: Enter = Arc::new(move |call, account| entering.enter(call, account));
        let log = reported.clone();
        let router = routes(Router::new(), "/passkeys", world.passkeys.clone(), who, enter, Arc::new(move |error| log.lock().unwrap().push(error.clone())));
        Web { world, router, sessions, reported }
    }

    fn post(&self, step: &str, cookie: &str, body: &str) -> Got {
        let request = format!(
            "POST /passkeys/{step} HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut wire = Wire { request: io::Cursor::new(request.into_bytes()), answer: vec![] };
        server::handle(&mut wire, &self.router).unwrap();
        let answer = String::from_utf8(wire.answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        Got { status: head[9..12].parse().unwrap(), head: head.into(), body: body.into() }
    }

    /// The cookie of a new session.
    fn session(&self, account: &Account) -> String {
        let id = self.sessions.live.create(&account.id, now(), 3600).unwrap();
        format!("{COOKIE}={}", session::signed::sign(&self.sessions.keys, COOKIE, id.as_bytes(), now()).unwrap())
    }

    fn whose(&self, cookie: &str) -> (u16, String) {
        let got = self.post("register/start", cookie, "");
        let name = json::decode(&got.body).unwrap().get("user").map_or(String::new(), |user| member(user, &["name"]).as_str().unwrap().into());
        (got.status, name)
    }

    fn register(&self, session: &str, device: &mut Device) -> Got {
        let start = self.post("register/start", session, "");
        let answer = device.create(&json::decode(&start.body).unwrap());
        self.post("register/finish", &format!("{session}; {}", start.cookie("__Host-passkey")), &answer)
    }
}

#[test]
fn over_http_a_passkey_is_added_and_starts_a_session() {
    let web = Web::new();
    let mut phone = Device::new(1);
    let session = web.session(&account("Ann"));
    let added = web.register(&session, &mut phone);
    assert_eq!((added.status, &*added.body), (200, "{}"));

    let start = web.post("sign-in/start", "", "");
    assert_eq!(start.status, 200);
    for field in ["Content-Type: application/json", "Cache-Control: no-store", "X-Content-Type-Options: nosniff"] {
        assert!(start.head.contains(field), "{field}");
    }
    let cookie = start.cookie("__Host-passkey");
    let attributes = start.head.lines().find(|line| line.contains(&cookie)).unwrap().split_once("; ").unwrap().1;
    let mut attributes: Vec<&str> = attributes.split("; ").collect();
    attributes.sort();
    assert_eq!(attributes, ["HttpOnly", "Max-Age=300", "Path=/", "SameSite=Strict", "Secure"]);

    let answer = phone.get(&json::decode(&start.body).unwrap());
    let entered = web.post("sign-in/finish", &format!("{session}; {cookie}"), &answer);
    assert_eq!((entered.status, &*entered.body), (200, "{}"));
    assert_eq!(entered.cookie("__Host-passkey"), "__Host-passkey=");
    assert_eq!(web.whose(&entered.cookie(COOKIE)), (200, "Ann".into()));
    // The session that the browser came with has ended.
    assert_eq!(web.whose(&session).0, 401);

    // The same answer again, by somebody who kept the cookie.
    assert_eq!(web.post("sign-in/finish", &cookie, &answer).refused(), (403, "challenge"));
    assert_eq!(*web.reported.lock().unwrap(), [Error::NotSignedIn, Error::NoChallenge]);
}

#[test]
fn over_http_every_refusal_has_its_code() {
    let web = Web::new();
    let ann = account("Ann");
    let session = web.session(&ann);
    let mut phone = Device::new(1);
    assert_eq!(web.post("register/start", "", "").refused(), (401, "sign-in"));
    assert_eq!(web.register(&session, &mut phone).status, 200);
    assert_eq!(web.register(&session, &mut phone).refused(), (409, "taken"));

    let start = web.post("sign-in/start", "", "");
    let (cookie, options) = (start.cookie("__Host-passkey"), json::decode(&start.body).unwrap());
    let answer = phone.get(&options);
    // Without the cookie, and with two of them, the challenge stays: this browser did not get it.
    assert_eq!(web.post("sign-in/finish", "", &answer).refused(), (403, "challenge"));
    assert_eq!(web.post("sign-in/finish", &format!("{cookie}; __Host-passkey=x"), &answer).refused(), (403, "challenge"));
    assert_eq!(web.post("sign-in/finish", &cookie, &answer).status, 200);

    let finish = |device: &mut Device, change: fn(String) -> String| {
        let start = web.post("sign-in/start", "", "");
        let answer = change(device.get(&json::decode(&start.body).unwrap()));
        let got = web.post("sign-in/finish", &start.cookie("__Host-passkey"), &answer);
        assert!(!got.head.contains(COOKIE), "{}", got.head);
        (got.status, got.refused().1.to_string())
    };
    assert_eq!(finish(&mut phone, |_| "{}".into()), (400, "request".into()));
    assert_eq!(finish(&mut Device { id: vec![5], ..phone.clone() }, |same| same), (403, "unknown".into()));
    assert_eq!(finish(&mut Device { handle: None, ..phone.clone() }, |same| same), (403, "refused".into()));
    assert_eq!(finish(&mut Device { secret: [5; 32], ..phone.clone() }, |same| same), (403, "refused".into()));

    for number in 2..=MAX_PER_ACCOUNT {
        web.world.add(&ann, &mut Device::new(number as u8)).unwrap();
    }
    assert_eq!(web.post("register/start", &session, "").refused(), (409, "full"));
}

#[test]
fn nothing_here_can_panic() {
    for (name, source) in [
        ("lib.rs", include_str!("lib.rs")),
        ("routes.rs", include_str!("routes.rs")),
        ("store.rs", include_str!("store.rs")),
        ("waiting.rs", include_str!("waiting.rs")),
    ] {
        let sites: Vec<String> = no_panic::sites(source).iter().map(|site| format!("{name}:{}: {}", site.line, site.text)).collect();
        assert!(sites.is_empty(), "{sites:?}");
    }
}
