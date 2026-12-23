#!/usr/bin/env python3
"""Type an anchor device-flow card's credentials into the shared browser and approve it.

The values arrive as FILES, never as argv and never from a vault read: this
script has no Bitwarden code in it at all (the 2026-12-19 steering rule
`no-bw-read-in-helper` forbids a helper reading the vault). tools/anchor-approve.sh
resolves them through the repo's own tooling (pc-host `tools/pm.sh get ... --to`)
and deletes them when this returns.

  anchor-approve.py --expect-code <USER_CODE> <device-url> <username-file>
                   <password-file> [<totp-file>]

--expect-code is the run's own device user_code. SCP device codes are free to
request, so before ANY credential is typed this reads the landed page and
refuses exit 2 unless the page carries exactly that code - the consent step
may only consent to the run that dispatched it. Neither code is printed in
full; the refusal says only whether they match.

What it prints: the page's own words, the form's character COUNTS, and one
VERDICT line. Never a value, never the code, never a cookie.

The flow is the one proved on 2026-12-18/19 (vault:
personal/reflections/2026-12-18-agents-approve-anchor-device-flow): Keycloak's
login form (#username/#password/#kc-login), an optional TOTP step, and then the
SCP consent card, which asks "Do you grant these access privileges?" with a
plain Yes/No pair -- a matcher looking for "approve" sees neither word, which is
why success is checked FIRST and the Yes control is matched by its label.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
import urllib.parse
import urllib.request

# websocket-client is imported inside Tab, not here: the seed-to-code leg is pure
# stdlib and is exercised on its own (tests/anchor-approve pins the RFC 6238
# vector), and a host without the browser dependency must be able to load the
# module to run that check instead of failing at import (measured on the CI
# runner, where websocket-client is not installed).
BASE = os.environ.get("ANCHOR_APPROVE_CDP_BASE") or "http://127.0.0.1:9333"
READY_TIMEOUT = 30.0
STEP_WAIT = 15.0


def targets():
    with urllib.request.urlopen(BASE + "/json/list", timeout=5) as handle:
        return [t for t in json.load(handle) if t.get("type") == "page"]


class Tab:
    def __init__(self, page):
        import websocket  # the browser dependency, loaded only when a browser is driven

        self.ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=30)
        self.n = 0

    def send(self, method, **params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.n:
                if "error" in msg:
                    raise SystemExit("%s: %s" % (method, msg["error"]))
                return msg.get("result", {})

    def js(self, expression):
        res = self.send("Runtime.evaluate", expression=expression, returnByValue=True,
                        awaitPromise=True)
        return res.get("result", {}).get("value")


def new_tab(url):
    req = urllib.request.Request(BASE + "/json/new?" + urllib.parse.quote(url, safe=""),
                                method="PUT")
    with urllib.request.urlopen(req, timeout=5) as handle:
        return json.load(handle)


def totp_code(seed):
    """The six digits now, from an otpauth:// URI or a bare base32 seed (RFC 6238).

    The item carries a SEED, not a code: typing the seed into the form is what
    "Invalid authenticator code" is (measured 2026-12-19, run 50446864927's first
    approval attempt). Nothing here is printed but the code's length.
    """
    seed = (seed or "").strip()
    if not seed:
        return ""
    if seed.lower().startswith("otpauth://"):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(seed).query)
        seed = (query.get("secret") or [""])[0]
    secret = seed.replace(" ", "").replace("-", "").strip().upper()
    if not secret:
        return ""
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    try:
        key = base64.b32decode(padded, casefold=True)
    except Exception:
        return ""
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (code % 1000000)


USAGE = ("usage: anchor-approve.py --expect-code <USER_CODE> <device-url> "
         "<username-file> <password-file> [<totp-file>]")


def split_args(argv):
    """Peel --expect-code off argv; the credential files stay positional."""
    expect = ""
    rest = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--expect-code":
            if i + 1 >= len(argv):
                return rest, ""
            expect = argv[i + 1]
            i += 2
        elif arg.startswith("--expect-code="):
            expect = arg.split("=", 1)[1]
            i += 1
        else:
            rest.append(arg)
            i += 1
    return rest, expect


def code_on_page(text, expect):
    """True when the page shows THIS code, not a longer code sharing its prefix.

    SCP prints the code hyphenated ("ABCD-EFGH"); the separator is display, so a
    hyphen or space between characters is tolerated. An adjacent alphanumeric is
    not: "XABCD-EFGH" and "ABCD-EFGHX" are somebody else's code.
    """
    chars = [c for c in (expect or "").strip().upper() if c.isalnum()]
    if not chars:
        return False
    body = r"[-\s]?".join(re.escape(c) for c in chars)
    pattern = r"(?<![A-Z0-9-])" + body + r"(?![A-Z0-9-])"
    return re.search(pattern, text or "", re.I) is not None


def read_value(path):
    """One credential from the file pm.sh wrote. "" when the file is absent."""
    if not path:
        return ""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def wait_complete(tab, label):
    deadline = time.time() + READY_TIMEOUT
    while time.time() < deadline:
        time.sleep(0.5)
        if tab.js("document.readyState") == "complete":
            break
    time.sleep(1)
    print("%s: %s" % (label, tab.js("location.pathname")))
    print("%s page: %s" % (label, tab.js("document.title")))


def fill(tab, selector, value):
    tab.js("(() => { const el = document.querySelector(%s); if (!el) return false;"
           " el.focus(); el.value = %s;"
           " el.dispatchEvent(new Event('input', {bubbles:true})); return true; })()"
           % (json.dumps(selector), json.dumps(value)))


def main(argv):
    argv, expect = split_args(argv)
    if len(argv) < 3 or not expect:
        print(USAGE, file=sys.stderr)
        return 2
    url = argv[0]
    user = read_value(argv[1])
    secret = read_value(argv[2])
    totp = totp_code(read_value(argv[3])) if len(argv) > 3 else ""
    if not user or not secret:
        print("REFUSED: no username/password file content - run tools/anchor-approve.sh, "
              "which resolves them through pm.sh", file=sys.stderr)
        return 2

    page = new_tab(url)
    tab = Tab(page)
    tab.send("Page.enable")
    tab.send("Runtime.enable")
    tab.send("Emulation.setDeviceMetricsOverride", width=1280, height=900,
             deviceScaleFactor=1, mobile=False)
    wait_complete(tab, "landed on")

    # BIND THE PAGE TO THE RUN BEFORE ANY CREDENTIAL IS TYPED. The URL came from
    # outside this process; only the code the caller was given says whose run it
    # is. Refuse without naming either code in full.
    landed = tab.js("document.body ? document.body.innerText : ''") or ""
    matched = code_on_page(landed, expect)
    print("device code on the page: %s" % ("matches the run" if matched else "does not match the run"))
    if not matched:
        print("REFUSED: the page does not carry the code this run was given - "
              "not typing a credential for another run's device code",
              file=sys.stderr)
        return 2

    if tab.js("!!document.querySelector('#username')"):
        fill(tab, "#username", user)
        fill(tab, "#password", secret)
        print("form filled: username %d chars, password %d chars" % (len(user), len(secret)))
        tab.js("document.querySelector('#kc-login').click()")
        wait_complete(tab, "after sign-in")
        text = tab.js("document.body ? document.body.innerText : ''") or ""
        if "Invalid username" in text or "Invalid password" in text:
            print("SIGN-IN REFUSED by the page")
            print(text[:600])
            return 1
        if tab.js("!!document.querySelector('input[name=totp], #otp, input[autocomplete=one-time-code]')"):
            if not totp:
                print("REFUSED: a TOTP step is shown and no seed was resolved "
                      "(pm.sh get --item <name> totp)")
                return 1
            fill(tab, "input[name=totp], #otp, input[autocomplete=one-time-code]", totp)
            print("totp filled (%d chars)" % len(totp))
            tab.js("(() => { const b = document.querySelector('#kc-login') ||"
                   " document.querySelector('button[type=submit], input[type=submit]');"
                   " if (b) b.click(); })()")
            time.sleep(4)
            print("after totp:", tab.js("location.pathname"))

    text = tab.js("document.body ? document.body.innerText : ''") or ""
    print("---- page text ----")
    print(text[:1200])
    path_now = tab.js("location.pathname") or ""
    # Success FIRST: the consent page and the status page both say it, and
    # neither uses the word a keyword matcher would look for.
    if "Device Login Successful" in text or "/realms/scp/device/status" in path_now:
        print("consent: already approved (the tab is on the device status page,", path_now, ")")
        print("VERDICT: APPROVED")
        return 0
    if any(word in text for word in ("grant these access privileges", "Grant Access",
                                     "Device login", "Approve", "authorize",
                                     "Do you want to give")):
        clicked = tab.js("(() => {"
                         " const yes = [...document.querySelectorAll('input[type=submit], button, a')]"
                         "   .filter(b => ((b.value || b.innerText || '') + '').trim().toLowerCase() === 'yes');"
                         " const b = yes[yes.length - 1] || document.querySelector('#kc-login')"
                         "   || document.querySelector('button[type=submit], input[type=submit]');"
                         " if (!b) return 'no-button';"
                         " const was = ((b.value || b.innerText || b.tagName) + '').trim();"
                         " b.click(); return 'clicked:' + was; })()")
        print("consent:", clicked)
        time.sleep(4)
        final = tab.js("document.body ? document.body.innerText : ''") or ""
        print("---- after consent ----")
        print(final[:800])
        # The page's exact rendered success string (proved by the browser
        # approver): not "granted", not any sentence containing "successfully".
        ok = "Device Login Successful" in final
        print("VERDICT:", "APPROVED" if ok else "not confirmed")
        return 0 if ok else 1
    print("VERDICT: no consent card on the page (neither the grant card nor the status page)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
