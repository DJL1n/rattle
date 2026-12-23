# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Passkeys in a real browser: examples/site.rs and examples/page.rs in headless
Chrome, with the browser's own virtual authenticator in place of a finger.

1. a new account adds a passkey and signs out;
2. the passkey signs that account in again;
3. each of the two answers is sent a second time, with the cookie it came with:
   the server refuses both, and the second sign-in answer signs nobody in;
4. a device that has a passkey of the account says so, one without a passkey
   signs nobody in, and nobody adds a passkey without being signed in.

Run: python3 -B stack/passkeys/test.py (CHROME picks the browser).
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
STACK = HERE.parent
sys.path[:0] = [str(STACK), str(STACK / "ui-web")]
from build import build as build_page  # noqa: E402
from chrome import Chrome  # noqa: E402

INDEX = """<!doctype html>
<meta charset="utf-8">
<link rel="icon" href="data:,">
<title>Passkeys</title>
<main></main>
<script type="module">
    import {mount} from "./ui.js";
    const {instance} = await WebAssembly.instantiateStreaming(fetch("./page.wasm"));
    mount(document.querySelector("main"), instance.exports);
</script>
"""

# Keeps each answer that the page sends, and holds it back until release().
HOLD = """
window.sent = [];
const real = window.fetch;
window.again = (url, body) => real(url, {method: "POST", body}).then(async r => r.status + " " + await r.text());
window.fetch = async (url, options) => {
    if (url.endsWith("/finish")) {
        sent.push([url, options.body]);
        await new Promise(resolve => { window.release = resolve; });
    }
    return real(url, options);
};
"""

TICKET = "__Host-passkey"


def build(work):
    out, site = work / "out", work / "site"
    site.mkdir()
    env = {**os.environ, "STACK_OUT": str(out), "STACK_BUILD_ONLY": "1"}
    subprocess.run([STACK / "test.sh", "passkeys"], check=True, env=env, cwd=STACK)
    externs = []
    for name in ["http", "crypto", "session", "server", "passkeys"]:
        externs += ["--extern", f"{name}={out / f'lib{name}.rlib'}"]
    program = work / "program"
    subprocess.run(["rustc", "--edition", "2024", "-D", "warnings", "-L", out, *externs,
                    HERE / "examples/site.rs", "-o", program], check=True)
    build_page(HERE / "examples/page.rs", site / "page.wasm")
    shutil.copyfile(STACK / "ui-web/src/ui.js", site / "ui.js")
    (site / "index.html").write_text(INDEX, encoding="utf-8")
    return program, site


class Page:
    """The page, and the list where it writes each answer."""

    def __init__(self, chrome, address):
        self.chrome, self.address, self.lines = chrome, address, 0
        chrome.page("Runtime.enable")
        chrome.page("Network.enable")
        chrome.page("WebAuthn.enable")
        chrome.page("Page.navigate", {"url": address})
        chrome.wait("document.querySelectorAll('button').length", 5, "the page")
        chrome.evaluate(HOLD + "true")

    def click(self, name):
        # As by a person: browsers ask for a passkey only after a click.
        self.chrome.page("Runtime.evaluate", {
            "expression": f"document.getElementById({name!r}).click()", "userGesture": True})

    def says(self, line):
        self.lines += 1
        self.chrome.wait(f"document.querySelectorAll('li')[{self.lines - 1}]?.textContent", line,
                         f"line {self.lines}")

    def does(self, name, line):
        self.click(name)
        self.says(line)

    def answer(self, name):
        """Click a button that makes the browser answer a challenge, and give that
        answer and its cookie. The answer goes on its way with a cookie that was
        taken away and put back, so that this way to send one is known to work."""
        before = self.chrome.evaluate("sent.length")
        self.click(name)
        self.chrome.wait("sent.length", before + 1, f"{name}: an answer")
        url, body = self.chrome.evaluate("sent.at(-1)")
        ticket = self.ticket()
        assert ticket["httpOnly"] and ticket["secure"] and ticket["sameSite"] == "Strict", ticket
        self.chrome.page("Network.deleteCookies", {"name": TICKET, "url": self.address})
        assert self.ticket() is None
        self.put(ticket)
        self.chrome.evaluate("release(), true")
        self.says('Done("{}")')
        assert self.ticket() is None, "the finish takes the cookie away"
        return url, body, ticket

    def ticket(self):
        cookies = self.chrome.page("Network.getCookies", {"urls": [self.address]})["cookies"]
        return next((cookie for cookie in cookies if cookie["name"] == TICKET), None)

    def put(self, ticket):
        done = self.chrome.page("Network.setCookie", {
            "name": TICKET, "value": ticket["value"], "url": self.address, "path": "/",
            "secure": True, "httpOnly": True, "sameSite": "Strict"})
        assert done["success"]

    def refused_again(self, url, body, ticket):
        self.put(ticket)
        got = self.chrome.evaluate(f"again({json.dumps(url)}, {json.dumps(body)})")
        assert got == '403 {"error":"challenge"}', got

    def authenticator(self):
        return self.chrome.page("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True,
            "automaticPresenceSimulation": True}})["authenticatorId"]


def use(page):
    device = page.authenticator()
    page.does("add", 'Refused("sign-in")')
    page.does("account", "{}")
    page.does("me", "Visitor 1")
    added = page.answer("add")
    keys = page.chrome.page("WebAuthn.getCredentials", {"authenticatorId": device})["credentials"]
    assert len(keys) == 1 and keys[0]["rpId"] == "localhost", keys
    page.does("add", "AlreadyAdded")
    print("ok an account adds a passkey, once per device")

    page.does("leave", "signed out")
    page.does("me", "nobody")
    entered = page.answer("enter")
    page.does("me", "Visitor 1")
    print("ok the passkey signs the account in")

    page.refused_again(*added)
    page.does("leave", "signed out")
    page.refused_again(*entered)
    page.does("me", "nobody")
    print("ok an answer that is sent twice is refused")

    page.chrome.page("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": device})
    page.authenticator()
    page.does("enter", "Cancelled")
    page.does("me", "nobody")
    print("ok a device without a passkey signs nobody in")


def main():
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        program, site = build(work)
        server = subprocess.Popen([program, site], stdout=subprocess.PIPE, text=True)
        chrome = None
        try:
            address = server.stdout.readline().strip()
            assert address.startswith("http://localhost:"), address
            chrome = Chrome(work / "profile")
            use(Page(chrome, address))
        finally:
            if chrome:
                chrome.close()
            server.kill()
            server.wait()


if __name__ == "__main__":
    main()
