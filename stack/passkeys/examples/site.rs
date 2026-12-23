// A site on this machine whose people sign in with passkeys. stack/passkeys/test.py builds it with its page (page.rs) and
// uses it in a real browser:
//
//     site FOLDER       serves index.html, ui.js and page.wasm of FOLDER, and prints its address
//
// Browsers treat http://localhost as safe, so passkeys work there without a certificate. A site for other people needs
// HTTPS, and then `Site` has its domain and https:// origin.

use http::response::Response;
use http::router::Router;
use passkeys::routes::{routes, Sessions};
use passkeys::store::Table;
use passkeys::{Account, Passkeys, Site};
use server::Handler;
use session::cookie::SetCookie;
use session::signed::{Keys, Policy};
use session::store::Memory;
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION: &str = "__Host-session";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn text(body: &str) -> Response {
    let mut response = Response::new(200).header("Content-Type", "text/plain").unwrap();
    response.body = body.as_bytes().to_vec();
    response
}

fn main() {
    let folder = PathBuf::from(std::env::args_os().nth(1).expect("site FOLDER"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://localhost:{}", listener.local_addr().unwrap().port());

    let mut key = [0; 32];
    crypto::random::fill(&mut key).unwrap();
    let sessions = Arc::new(Sessions {
        // A real site keeps its key, or every restart signs everybody out.
        keys: Keys::new(&[&key]).unwrap(),
        cookie: SESSION.into(),
        policy: Policy::new(3600),
        live: Arc::new(Memory::with_default_max()),
        clock: now,
    });
    // The accounts: ID to name.
    let accounts = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let site = Site { name: "Tea shop".into(), rp_id: "localhost".into(), origins: vec![address.clone()] };
    let store = Table::open(&folder.join("passkeys.db")).unwrap();
    let passkeys = Arc::new(Passkeys::new(site, Arc::new(store), now));

    let mut router: Router<Handler> = Router::new();
    for (path, name, kind) in [
        ("/", "index.html", "text/html; charset=utf-8"),
        ("/ui.js", "ui.js", "text/javascript; charset=utf-8"),
        ("/page.wasm", "page.wasm", "application/wasm"),
    ] {
        let body = std::fs::read(folder.join(name)).unwrap();
        router = router.route("GET", path, Box::new(move |_| {
            let mut response = Response::new(200).header("Content-Type", kind).unwrap();
            response.body = body.clone();
            response
        }));
    }

    // A new account with a session, so that it can add its first passkey.
    let (made, entering) = (accounts.clone(), sessions.clone());
    router = router.route("POST", "/account", Box::new(move |call| {
        let id = {
            let mut made = made.lock().unwrap();
            let number = made.len() + 1;
            made.insert(format!("account-{number}"), format!("Visitor {number}"));
            format!("account-{number}")
        };
        entering.enter(call, &id)
    }));
    let whose = {
        let (accounts, sessions) = (accounts.clone(), sessions.clone());
        Arc::new(move |call: &server::Call| {
            let id = sessions.account(call)?;
            let name = accounts.lock().unwrap().get(&id)?.clone();
            Some(Account { id, name })
        })
    };
    let asked = whose.clone();
    router = router.route("POST", "/me", Box::new(move |call| {
        text(&asked(call).map_or("nobody".into(), |account| account.name))
    }));
    router = router.route("POST", "/leave", Box::new(|_| SetCookie::delete(SESSION).add_to(text("signed out")).unwrap()));
    router = routes(
        router,
        "/passkeys",
        passkeys,
        whose,
        Arc::new(move |call, account| sessions.enter(call, account)),
        Arc::new(|error| eprintln!("passkeys: {error:?}")),
    );

    println!("{address}");
    server::serve(listener, router).unwrap();
}
