//! Passkeys, over `script`: add one to the account that is signed in
//! (`register`), or sign in with one (`sign_in`). Each asks the server for a
//! challenge, has the browser ask the person, and sends the answer back.
//!
//! Owns: the snippets that talk to the browser and to the routes of
//! `stack/passkeys`, and reading their answers. Never absorbs: the channel
//! rules and running a snippet, which stay `script`'s, or any check of an
//! answer, which only the server can make.
//!
//! The property it keeps, tested in `tests/passkey.rs`: `Done` is read only
//! from an answer that the server gave with a status of success.

use crate::js::Answer;
use crate::script::{ScriptError, run};
use json::{Value, encode};

/// What came back on the channel: one per call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update {
    /// The server took it, and this is the body of its answer.
    Done(String),
    /// The person said no, took too long, or has no passkey for this site;
    /// browsers do not say which.
    Cancelled,
    /// This device has a passkey of the account already.
    AlreadyAdded,
    /// This browser, or a page without HTTPS, has no passkeys.
    Unsupported,
    /// The server said no, with its code, such as `sign-in` or `challenge`.
    Refused(String),
    /// It could not be done, as when the network is gone, with the reason.
    Failed(String),
}

impl Update {
    /// Reads the detail of a custom event on the channel. `None` when it is
    /// not one that these snippets send.
    pub fn read(detail: &str) -> Option<Update> {
        match Answer::read(detail)? {
            Answer::Done(Value::String(word)) => match word.as_str() {
                "cancelled" => Some(Update::Cancelled),
                "exists" => Some(Update::AlreadyAdded),
                "unsupported" => Some(Update::Unsupported),
                _ => None,
            },
            Answer::Done(value) => match (value.get("done"), value.get("refused")) {
                (Some(body), None) => Some(Update::Done(body.as_str()?.to_owned())),
                (None, Some(code)) => Some(Update::Refused(code.as_str()?.to_owned())),
                _ => None,
            },
            Answer::Failed(why) => Some(Update::Failed(why)),
            Answer::Message(_) => None,
        }
    }
}

/// A snippet that asks at `{prefix}/{step}/start`, calls `method` of
/// `navigator.credentials` and answers at `{prefix}/{step}/finish`. `prepare`
/// turns what is text in `options` into bytes. The conversions are written out
/// because not every browser with passkeys has `toJSON` and its opposites.
fn snippet(prefix: &str, step: &str, method: &str, prepare: &str) -> String {
    format!(
        r#"const keys = globalThis.PublicKeyCredential && globalThis.navigator?.credentials;
if (!keys) return "unsupported";
const post = (step, body) => fetch({} + step, {{method: "POST", body, signal: channel.signal}});
const refused = async response => {{
    const text = await response.text();
    try {{ return {{refused: String(JSON.parse(text).error)}}; }} catch {{ return {{refused: String(response.status)}}; }}
}};
const read = text => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
const write = bytes => btoa(Array.from(new Uint8Array(bytes), b => String.fromCharCode(b)).join(""))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const start = await post("start");
if (!start.ok) return refused(start);
const options = await start.json();
options.challenge = read(options.challenge);
{prepare}
let made;
try {{
    made = await keys.{method}({{publicKey: options, signal: channel.signal}});
}} catch (error) {{
    if (error.name === "NotAllowedError" || error.name === "AbortError") return "cancelled";
    if (error.name === "InvalidStateError") return "exists";
    throw error;
}}
if (!made) return "cancelled";
const response = {{}};
for (const name of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {{
    if (made.response[name]) response[name] = write(made.response[name]);
}}
const id = write(made.rawId);
const finish = await post("finish", JSON.stringify({{type: made.type, id, rawId: id, response}}));
return finish.ok ? {{done: await finish.text()}} : refused(finish);"#,
        encode(&Value::String(format!("{prefix}/{step}/")))
    )
}

/// The snippet `register` sends.
pub fn register_snippet(prefix: &str) -> String {
    snippet(prefix, "register", "create", "options.user.id = read(options.user.id);
for (const known of options.excludeCredentials) known.id = read(known.id);")
}

/// The snippet `sign_in` sends.
pub fn sign_in_snippet(prefix: &str) -> String {
    snippet(prefix, "sign-in", "get", "for (const known of options.allowCredentials) known.id = read(known.id);")
}

/// Adds a passkey to the account that is signed in. `prefix` is where the
/// server has its passkey routes, such as `/passkeys`. Call it from a click:
/// browsers want one. One `Update` comes back on `channel`.
pub fn register(channel: &str, prefix: &str) -> Result<(), ScriptError> {
    run(channel, &register_snippet(prefix))
}

/// Signs in with a passkey that the person picks. When `Done` comes back, the
/// browser has the session's cookie.
pub fn sign_in(channel: &str, prefix: &str) -> Result<(), ScriptError> {
    run(channel, &sign_in_snippet(prefix))
}
