# passkeys

Sign in with a passkey, from the button to the session. [`auth`](../auth/README.md#passkeys) checks the answers of the browser; this crate has what is around those checks: the challenges, four routes and the storage. [`ui_web::passkey`](../ui-web/README.md#passkeys) is the page's side.

On the server:

```rust
let site = Site { name: "Tea shop".into(), rp_id: "example.com".into(), origins: vec!["https://example.com".into()] };
let store = Table::open(Path::new("passkeys.db"))?;
let passkeys = Arc::new(Passkeys::new(site, Arc::new(store), now)); // now: fn() -> u64, seconds since 1970

// The sessions of the `session` crate, or two functions of your own.
let sessions = Arc::new(Sessions { keys, cookie: "__Host-session".into(), policy: Policy::new(86_400), live, clock: now });
let who: Who = { let sessions = sessions.clone(); Arc::new(move |call| account_of(&sessions.account(call)?)) };
let enter: Enter = Arc::new(move |call, account| sessions.enter(call, account));
let router = routes(router, "/passkeys", passkeys, who, enter, Arc::new(|error| eprintln!("passkeys: {error:?}")));
```

In the page, each from a click:

```rust
passkey::register("passkey", "/passkeys")?; // adds one to the account that is signed in
passkey::sign_in("passkey", "/passkeys")?;  // Update::Done on the channel: the browser has the session's cookie
```

[The example site](examples/site.rs) and [its page](examples/page.rs) are the whole of it.

## Routes

| Request | Answer |
|---|---|
| `POST /passkeys/register/start` | The options for `navigator.credentials.create`, for whoever is signed in |
| `POST /passkeys/register/finish` | `{}`: the passkey in the body is stored |
| `POST /passkeys/sign-in/start` | The options for `navigator.credentials.get`, for anybody |
| `POST /passkeys/sign-in/finish` | What your `Enter` answers, for the account of the passkey in the body |

A refusal is `{"error": CODE}`:

| Status | Code | Why |
|---|---|---|
| 400 | `request` | The body is not what a browser sends |
| 401 | `sign-in` | Only somebody who is signed in adds a passkey, to the account that asked |
| 403 | `challenge` | The challenge was answered already, is older than five minutes, or belongs to another browser. Start again |
| 403 | `unknown` | No account has this passkey |
| 403 | `refused` | A check failed. `Report` hears which one, and the client does not |
| 409 | `taken`, `full` | The passkey is stored already, or the account has 20 |
| 500 | `server` | The store or the random source failed |

## What it keeps to

- **A challenge works once.** It is 32 random bytes and is forgotten at the first answer, right or wrong. It belongs to one browser, by a cookie that scripts and other sites cannot reach, and to one of the two ceremonies.
- **A passkey has one account,** the one that was signed in when it was asked for and still is when the answer comes. A sign-in is for that account, and the device has to name it too.
- **A counter that did not go up is refused,** since the passkey may be a copy. Most synced passkeys always send 0, which is fine.
- **For each passkey** the store has the public key, the counter, whether it is backed up, when it was added and when it was last used.

## What is yours to do

- **Decide who may add a passkey.** `Who` answers for that. For a new account, start its session first. For an old one, ask for a recent sign-in: whoever takes over a session could otherwise add a passkey of their own and keep it.
- **Never change `rp_id`.** Every passkey is bound to it.
- **Limit the rate** of the start routes with [`middleware`](../middleware/README.md). At most 10,000 challenges wait, and one more takes the place of the oldest, so a flood could push out those of people who are answering.
- **Several servers:** the challenges are in the memory of one. Send a browser to the same server for both requests. After a restart people start again.
- **Many accounts:** `Table` holds every passkey in memory and writes the whole file at each change, which is fine for some thousand accounts. For more, write the five functions of `Store` over your own database.
- **A lost device:** `Store::remove` takes its passkey away. End the sessions yourself, and keep another way in.

There is no route yet to list or remove passkeys, no passkey offered in the autofill of a name field, and no attestation.

Browsers have passkeys only on HTTPS pages and on `http://localhost`. The cookie is `Secure`: Chrome takes it on `http://localhost`, and a browser that does not needs HTTPS there too.

## Tests

```sh
stack/test.sh passkeys
python3 -B stack/controls.py passkeys
python3 -B stack/passkeys/test.py
```

The last one needs Chrome or Chromium and the target `wasm32-unknown-unknown`. It uses the example with the browser's virtual authenticator: it adds a passkey, signs out, signs in with it, and sends each answer a second time with its cookie, which the server refuses.
