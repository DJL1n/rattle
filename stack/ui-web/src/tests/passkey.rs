use crate::passkey::{Update, register_snippet, sign_in_snippet};
use json::Value;

#[test]
fn no_prefix_can_add_code() {
    let hostile = "\" + alert(1) + \"\n</script>\u{2028}`${x}`\\";
    for (snippet, step) in [(register_snippet(hostile), "register"), (sign_in_snippet(hostile), "sign-in")] {
        let line = snippet.lines().find_map(|l| l.strip_prefix("const post = (step, body) => fetch(")).unwrap();
        let address = line.strip_suffix(" + step, {method: \"POST\", body, signal: channel.signal});").unwrap();
        assert_eq!(json::decode(address).unwrap(), Value::String(format!("{hostile}/{step}/")));
    }
}

#[test]
fn each_answer_reads_as_one_update() {
    for (detail, update) in [
        (r#"{"result":{"done":"{}"}}"#, Update::Done("{}".into())),
        (r#"{"result":{"refused":"sign-in"}}"#, Update::Refused("sign-in".into())),
        (r#"{"result":"cancelled"}"#, Update::Cancelled),
        (r#"{"result":"exists"}"#, Update::AlreadyAdded),
        (r#"{"result":"unsupported"}"#, Update::Unsupported),
        (r#"{"error":"why"}"#, Update::Failed("why".into())),
    ] {
        assert_eq!(Update::read(detail), Some(update), "{detail}");
    }
    for other in [
        "",
        r#"{"message":{"done":"{}"}}"#,
        r#"{"result":"done"}"#,
        r#"{"result":null}"#,
        r#"{"result":{"done":1}}"#,
        r#"{"result":{"done":"","refused":"x"}}"#,
    ] {
        assert_eq!(Update::read(other), None, "{other:?}");
    }
}
