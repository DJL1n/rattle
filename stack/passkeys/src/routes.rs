// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! The two ceremonies over HTTP, two requests each.
//!
//! | Request | Answer |
//! |---|---|
//! | `POST /passkeys/register/start` | The options for `navigator.credentials.create`, for whoever is signed in |
//! | `POST /passkeys/register/finish` | `{}`: the passkey in the body is stored |
//! | `POST /passkeys/sign-in/start` | The options for `navigator.credentials.get`, for anybody |
//! | `POST /passkeys/sign-in/finish` | What your `Enter` answers: the session of the account in the body |
//!
//! A start sets the cookie `__Host-passkey`, out of reach of scripts and of other sites, and the finish has to bring it
//! back. So the answer that somebody made for a challenge of their own signs nobody else in. The first finish forgets the
//! challenge on the server too, whatever comes of it.
//!
//! A refusal is `{"error": CODE}`: 400 `request`, 401 `sign-in`, 403 `challenge` (start again), `unknown` (no account has
//! this passkey) or `refused`, 409 `taken` or `full`, 500 `server`. `Report` hears the exact reason, and the client
//! does not.

use crate::{Account, Asked, Error, Passkeys, LIFETIME};
use http::response::Response;
use http::router::Router;
use json::Value;
use server::{Call, Handler};
use session::cookie::{Cookies, SameSite, SetCookie};
use session::signed::{self, Keys, Policy};
use std::sync::Arc;

/// Holds the ticket of the challenge that this browser has to answer.
const TICKET: &str = "__Host-passkey";

/// Says who sent a request, or `None` when nobody is signed in.
pub type Who = Arc<dyn Fn(&Call) -> Option<Account> + Send + Sync>;
/// Signs in the account with this ID: the answer that sets its cookie, or that asks for more.
pub type Enter = Arc<dyn Fn(&Call, &str) -> Response + Send + Sync>;
/// Is told of each refusal and of each failure of the server itself.
pub type Report = Arc<dyn Fn(&Error) + Send + Sync>;

/// Adds the routes at `prefix`, such as `/passkeys`.
pub fn routes(router: Router<Handler>, prefix: &str, passkeys: Arc<Passkeys>, who: Who, enter: Enter, report: Report) -> Router<Handler> {
    let handler = |answer: Box<dyn Fn(&Passkeys, &Call) -> Result<Response, Error> + Send + Sync>| -> Handler {
        let (passkeys, report) = (passkeys.clone(), report.clone());
        Box::new(move |call| {
            let response = answer(&passkeys, call).unwrap_or_else(|error| {
                report(&error);
                refuse(&error)
            });
            // No cache keeps an answer, and no browser guesses that it is a page.
            with(with(response, "Cache-Control", "no-store"), "X-Content-Type-Options", "nosniff")
        })
    };
    let asking = who.clone();
    router
        .route("POST", &format!("{prefix}/register/start"), handler(Box::new(move |passkeys, call| {
            ask(passkeys.ask_new(&asking(call).ok_or(Error::NotSignedIn)?)?)
        })))
        .route("POST", &format!("{prefix}/register/finish"), handler(Box::new(move |passkeys, call| {
            passkeys.take_new(who(call).as_ref(), &ticket(call)?, body(call)?)?;
            Ok(done(answer(200, &Value::Object(vec![]))))
        })))
        .route("POST", &format!("{prefix}/sign-in/start"), handler(Box::new(|passkeys, _| ask(passkeys.ask()?))))
        .route("POST", &format!("{prefix}/sign-in/finish"), handler(Box::new(move |passkeys, call| {
            let passkey = passkeys.take(&ticket(call)?, body(call)?)?;
            Ok(done(enter(call, &passkey.account)))
        })))
}

/// The sessions of the `session` crate: a signed cookie holds the ID of one, and `live` knows whose it is and whether it
/// has ended.
pub struct Sessions {
    pub keys: Keys,
    /// The cookie's name, such as `__Host-session`.
    pub cookie: String,
    pub policy: Policy,
    pub live: Arc<dyn session::store::Store>,
    pub clock: fn() -> u64,
}

impl Sessions {
    /// Whose session a request belongs to.
    pub fn account(&self, call: &Call) -> Option<String> {
        let now = (self.clock)();
        self.live.get(&self.id(call, now)?, now).map(|session| session.user)
    }

    /// Starts a session of `account` and answers `{}` with its cookie. A session that the browser had ends.
    pub fn enter(&self, call: &Call, account: &str) -> Response {
        let now = (self.clock)();
        if let Some(earlier) = self.id(call, now) {
            self.live.delete(&earlier);
        }
        let session = self.live.create(account, now, self.policy.max_age).ok();
        let cookie = session.and_then(|id| signed::issue(&self.keys, &self.cookie, id.as_bytes(), now, &self.policy).ok());
        let entered = cookie.and_then(|cookie| cookie.add_to(answer(200, &Value::Object(vec![]))).ok());
        entered.unwrap_or_else(|| problem(500, "server"))
    }

    fn id(&self, call: &Call, now: u64) -> Option<String> {
        let cookie = signed::read(&self.keys, &self.cookie, &Cookies::from_request(call.request), now, &self.policy).ok()?;
        String::from_utf8(cookie.payload).ok()
    }
}

fn ask(asked: Asked) -> Result<Response, Error> {
    let cookie = SetCookie::new(TICKET, &asked.ticket).max_age(LIFETIME).same_site(SameSite::Strict);
    cookie.add_to(answer(200, &asked.options)).map_err(|_| Error::Store("the cookie".into()))
}

/// The browser need not send the ticket again.
fn done(response: Response) -> Response {
    SetCookie::delete(TICKET).same_site(SameSite::Strict).add_to(response).unwrap_or_else(|_| problem(500, "server"))
}

fn ticket(call: &Call) -> Result<String, Error> {
    match Cookies::from_request(call.request).all(TICKET).as_slice() {
        [ticket] => Ok(ticket.to_string()),
        // Two: another site on the domain may have planted one.
        _ => Err(Error::NoChallenge),
    }
}

fn body<'a>(call: &'a Call) -> Result<&'a str, Error> {
    std::str::from_utf8(call.body).map_err(|_| Error::Malformed)
}

fn refuse(error: &Error) -> Response {
    let (status, code) = match error {
        Error::Malformed => (400, "request"),
        Error::NotSignedIn => (401, "sign-in"),
        Error::NoChallenge => (403, "challenge"),
        Error::Unknown => (403, "unknown"),
        Error::Refused(_) | Error::OtherAccount | Error::Copied => (403, "refused"),
        Error::Taken => (409, "taken"),
        Error::Full => (409, "full"),
        Error::Random | Error::Store(_) => (500, "server"),
    };
    problem(status, code)
}

fn problem(status: u16, code: &str) -> Response {
    answer(status, &Value::Object(vec![("error".into(), Value::String(code.into()))]))
}

fn answer(status: u16, value: &Value) -> Response {
    let mut response = Response::new(status);
    response.body = json::encode(value).into_bytes();
    with(response, "Content-Type", "application/json")
}

/// Adds a field that is written in this file, and so is one that `Response` takes.
fn with(response: Response, name: &str, value: &str) -> Response {
    response.header(name, value).unwrap_or_else(|_| Response::new(500))
}
