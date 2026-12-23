// The page of examples/site.rs: make an account, add a passkey, sign out, sign in with it. Every answer is a line of the
// list, which the browser test (stack/passkeys/test.py) reads.

use ui::element::{Element, Node};
use ui_state::events::{Control, Event};
use ui_state::runtime::{App, Outbox};
use ui_web::js::{self, Answer};
use ui_web::passkey;

struct Page;

const BUTTONS: [(&str, &str); 5] = [
    ("account", "New account"),
    ("add", "Add a passkey"),
    ("leave", "Sign out"),
    ("enter", "Sign in with a passkey"),
    ("me", "Who am I?"),
];

/// What an answer on `channel` says.
fn line(channel: &str, detail: &str) -> Option<String> {
    if channel == "passkey" {
        return passkey::Update::read(detail).map(|update| format!("{update:?}"));
    }
    match Answer::read(detail)? {
        Answer::Done(value) => js::Response::read(&value).map(|response| response.body),
        other => Some(format!("{other:?}")),
    }
}

impl App for Page {
    type State = Vec<String>;
    type Msg = ();

    fn update(_: &mut Vec<String>, _: (), _: &mut Outbox<()>) {}

    fn on_event(log: &mut Vec<String>, name: &str, event: Event<'_>, _: &mut Control, _: &mut Outbox<()>) {
        let queued = match (name, event) {
            ("account" | "leave" | "me", _) => js::fetch("server", &format!("/{name}"), "POST", None).is_ok(),
            ("add", _) => passkey::register("passkey", "/passkeys").is_ok(),
            ("enter", _) => passkey::sign_in("passkey", "/passkeys").is_ok(),
            (_, Event::Custom { name: channel, detail }) => {
                log.push(line(channel, detail).unwrap_or_else(|| format!("unreadable {detail}")));
                true
            }
            _ => true,
        };
        if !queued {
            log.push("not queued".into());
        }
    }

    fn view(log: &Vec<String>) -> Element {
        let mut root = Node::new("div").unwrap();
        for channel in ["server", "passkey"] {
            root = root.attr(&format!("data-on-{channel}"), "answer").unwrap();
        }
        for (name, label) in BUTTONS {
            let button = Node::new("button").unwrap().attr("data-on-click", name).unwrap().attr("id", name).unwrap();
            root = root.child(Element::node(button.child(Element::text(label)).unwrap())).unwrap();
        }
        let mut list = Node::new("ol").unwrap();
        for text in log {
            list = list.child(Element::node(Node::new("li").unwrap().child(Element::text(text)).unwrap())).unwrap();
        }
        Element::node(root.child(Element::node(list)).unwrap())
    }

    fn message(_: &str) -> Option<()> {
        None
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ui_start() -> usize {
    ui_web::start::<Page>(Vec::new())
}
