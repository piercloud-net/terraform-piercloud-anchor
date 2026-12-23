#!/usr/bin/env bash
# tests/anchor-approve/run-test.sh — offline harness for tools/anchor-approve.sh.
#
# What it proves, without a browser, a vault read or the network:
#   (a) the usage and URL guards refuse by name, before any resolution;
#   (b) a pc-host copy without pm.sh's names/--item verbs is refused by name;
#   (c) the credential path is pm.sh's (`get --item <name> <field> --to <file>`,
#       mode 0600), the three values reach the approver only as files, and
#       NOTHING of them is printed even when the browser side fails;
#   (d) the temp dir is gone afterwards, and an unresolvable item refuses with
#       the sentence that names `pm.sh names`;
#   (e) the TOTP path computes a code from the seed — an item carries a SEED, and
#       typing it as-is is "Invalid authenticator code" (measured 2026-12-19) —
#       checked against the RFC 6238 vector at a pinned clock;
#   (f) an absent totp seed is not an error (a login without a second factor);
#   (g) the page must carry the exact code the run was given: a matching code
#       proceeds down the same path, a different one refuses BEFORE the password
#       field, and a call path without --expect-code refuses before pm.sh is asked.
#
# The steering rule this exists under (no-bw-read-in-helper, 2026-12-19) forbids
# a helper reading the vault: so the harness proves the VALUES never leave the
# files pm.sh wrote, and that this tree's tooling contains no `bw` call at all.
set -euo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HARNESS_DIR}/../.." && pwd)"
SH="${ROOT}/tools/anchor-approve.sh"
PY="${ROOT}/tools/anchor-approve.py"
CI="${ROOT}/.github/workflows/ci.yml"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1 (missing: $3)" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1 (unexpected: $3)" ;; *) ok "$1" ;; esac; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi; }

[ -f "$SH" ] || { printf 'FAIL %s missing\n' "$SH"; exit 1; }
[ -f "$PY" ] || { printf 'FAIL %s missing\n' "$PY"; exit 1; }
bash -n "$SH" && ok "the tool parses (bash -n)" || bad "the tool parses (bash -n)"
# Compile WITHOUT writing bytecode: tools/ is a production surface and a stray
# __pycache__/*.pyc is a binary in it (measured: the broker-provision-dns pin
# reds "production surface files contain NUL bytes").
export PYTHONDONTWRITEBYTECODE=1
if python3 -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' "$PY"; then
  ok "the approver compiles"
else
  bad "the approver compiles"
fi

# (a) guards
rc=0; out="$("$SH" 2>&1)" || rc=$?
is "no argument is a usage refusal" "2" "$rc"
has "the usage line names the shape" "$out" 'usage: anchor-approve.sh <device-url>'
rc=0; out="$("$SH" "https://www.example.org/realms/scp/device?user_code=X" 2>&1)" || rc=$?
is "a foreign host is refused" "2" "$rc"
has "the refusal says which URL it wanted" "$out" "not the SCP device-flow URL"
rc=0; out="$("$SH" "https://www.servercontrolpanel.de/realms/scp/device?user_code=X" --nope 2>&1)" || rc=$?
is "an unknown flag is refused" "2" "$rc"

# (b) a pm.sh copy without the verbs is refused by name, not tried
FIXTURE="${WORK}/pc-host-old"
mkdir -p "${FIXTURE}/tools"
printf '#!/usr/bin/env bash\n# an older copy: get/fields/merge only\nexit 0\n' >"${FIXTURE}/tools/pm.sh"
rc=0; out="$(PC_HOST_DEV_DIR="$FIXTURE" PC_MERGE_CLONE_ROOT="${WORK}/nope" "$SH" \
  "https://www.servercontrolpanel.de/realms/scp/device?user_code=X" --expect-code X 2>&1)" || rc=$?
is "a pm.sh without names/--item is refused" "2" "$rc"
has "and the refusal names the missing verbs" "$out" "names/--item verbs"

# (c) the happy path down to the browser, with a stubbed store: the values are
# SENTINELS, and none of them may appear in the output even on failure.
STUB="${WORK}/pc-host-dev"
mkdir -p "${STUB}/tools" "${WORK}/records"
cat >"${STUB}/tools/pm.sh" <<'STUBEOF'
#!/usr/bin/env bash
# Test double for pc-host's pm.sh: the verbs the tool greps for are named in
# this comment so the gate passes — names, and --item.
set -euo pipefail
[ "${1:-}" = "get" ] || exit 2
shift
item=""; field=""; to=""
while (( $# )); do
  case "$1" in
    --item) item="$2"; shift 2 ;;
    --to) to="$2"; shift 2 ;;
    *) field="$1"; shift ;;
  esac
done
[ "$item" = "servercontrolpanel.de" ] || { echo "unreadable item" >&2; exit 1; }
case "$field" in
  username) printf '%s\n' "SENTINEL-USER-6ch" >"$to" ;;
  password) printf '%s\n' "SENTINEL-PW" >"$to" ;;
  totp) printf 'otpauth://totp/scp?secret=JBSWY3DPEHPK3PXP\n' >"$to" ;;
  *) exit 1 ;;
esac
chmod 600 "$to"
printf '%s %s\n' "$item" "$field" >>"${PM_STUB_LOG:?}"
STUBEOF
chmod +x "${STUB}/tools/pm.sh"
export PM_STUB_LOG="${WORK}/records/calls.log"
URL="https://www.servercontrolpanel.de/realms/scp/device?user_code=ABCD-EFGH"
mkdir -p "${WORK}/tmpdir"
rc=0; out="$(TMPDIR="${WORK}/tmpdir" PC_HOST_DEV_DIR="$STUB" PC_MERGE_CLONE_ROOT="${WORK}/nope" \
  ANCHOR_APPROVE_CDP_BASE="http://127.0.0.1:1" "$SH" "$URL" --expect-code ABCD-EFGH 2>&1)" || rc=$?
is "the browser being unreachable is a failure, not a silent green" "1" "$rc"
has "the failure names the CDP call it could not make" "$out" "Traceback"
for sentinel in SENTINEL-USER-6ch SENTINEL-PW; do
  lacks "the $sentinel value never reaches the output" "$out" "$sentinel"
done
lacks "the TOTP seed never reaches the output" "$out" "JBSWY3DPEHPK3PXP"
lacks "the device code is not echoed" "$out" "ABCD-EFGH"
is "the store was asked for exactly the three fields, in order" \
  "servercontrolpanel.de username
servercontrolpanel.de password
servercontrolpanel.de totp" "$(cat "$PM_STUB_LOG")"
# The tool mktemp -d's under TMPDIR and traps its removal: after the run the
# private TMPDIR must be empty. (Counting "temp dirs newer than the tool" in the
# shared /tmp would count other processes' — measured, and it did.)
leftovers="$(find "${WORK}/tmpdir" -mindepth 1 -maxdepth 2 2>/dev/null | wc -l || true)"
is "no credential file is left behind (the private TMPDIR is empty)" "0" "$leftovers"

# (g1) a call path without --expect-code is refused by the usage line, and pm.sh
# is never asked for a credential: the check is before every read.
rc=0; out="$(PM_STUB_LOG="${WORK}/records/nocode.log" PC_HOST_DEV_DIR="$STUB" \
  PC_MERGE_CLONE_ROOT="${WORK}/nope" "$SH" "$URL" 2>&1)" || rc=$?
is "a run without --expect-code is refused" "2" "$rc"
has "and the refusal is the usage line naming the flag" "$out" "--expect-code <USER_CODE>"
is "and pm.sh is never asked for a credential" "0" \
  "$(if [ -s "${WORK}/records/nocode.log" ]; then wc -l <"${WORK}/records/nocode.log"; else echo 0; fi)"

# the same flag with the = spelling is the same run.
rc=0; out="$(PM_STUB_LOG="${WORK}/records/equals.log" PC_HOST_DEV_DIR="$STUB" \
  PC_MERGE_CLONE_ROOT="${WORK}/nope" ANCHOR_APPROVE_CDP_BASE="http://127.0.0.1:1" \
  "$SH" "$URL" --expect-code=ABCD-EFGH 2>&1)" || rc=$?
is "the --expect-code= spelling reaches the same browser step" "1" "$rc"

# an absent totp seed is not an error: the same path minus the seed still runs
STUB2="${WORK}/pc-host-dev-noseed"
mkdir -p "${STUB2}/tools"
sed 's|  totp) printf .*||' "${STUB}/tools/pm.sh" >"${STUB2}/tools/pm.sh"
chmod +x "${STUB2}/tools/pm.sh"
rc=0; out="$(PC_HOST_DEV_DIR="$STUB2" PC_MERGE_CLONE_ROOT="${WORK}/nope" \
  ANCHOR_APPROVE_CDP_BASE="http://127.0.0.1:1" "$SH" "$URL" --expect-code ABCD-EFGH 2>&1)" || rc=$?
is "a login without a second factor still reaches the browser step" "1" "$rc"
lacks "and no seed claim is made" "$out" "TOTP seed"
rc=0; out="$(PC_HOST_DEV_DIR="$STUB" PC_MERGE_CLONE_ROOT="${WORK}/nope" \
  ANCHOR_APPROVE_CDP_BASE="http://127.0.0.1:1" "$SH" "$URL" --expect-code ABCD-EFGH \
  --item "other.item" 2>&1)" || rc=$?
is "an item the store does not hold is refused" "1" "$rc"
has "the refusal names 'pm.sh names' as the way to get the exact name" "$out" "pm.sh names"

# (e) the TOTP leg: an item carries a SEED. RFC 6238's SHA-1 vector, pinned clock.
vector="$(python3 - "$PY" <<'PYEOF'
import importlib.util, sys, time
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("approve", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.time.time = lambda: 59        # RFC 6238 appendix B, T=59 -> 94287082
seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # base32 of "12345678901234567890"
uri = "otpauth://totp/scp?secret=%s&issuer=x" % seed
print(mod.totp_code(seed), mod.totp_code(uri), mod.totp_code(""), sep=",")
PYEOF
)"
is "the RFC 6238 vector computes from a bare seed and from an otpauth URI" \
  "287082,287082," "$vector"

# (f) the module loads without the browser dependency, so the seed leg is
# runnable on a host that has python3 and nothing else (the CI runner has no
# websocket-client; importing it at module level failed the job, measured).
if python3 - "$PY" <<'PYEOF'
import sys
sys.modules["websocket"] = None          # any top-level import of it now raises
path = sys.argv[1]
exec(compile(open(path, encoding="utf-8").read(), path, "exec"), {"__name__": "approve"})
PYEOF
then ok "the approver imports without websocket-client (browser dep is lazy)"
else bad "the approver imports without websocket-client (browser dep is lazy)"
fi
# (f2) no vault read in this tree's tooling
lacks "the approver has no Bitwarden call" "$(cat "$PY")" "bw "
lacks "the wrapper never calls bw" "$("$SH" --help 2>&1; cat "$SH")" "bw get"
has "the wrapper resolves through pm.sh get --to" "$(cat "$SH")" 'get --item "$item" username --to'

# (g2) the driver binds the page to the code it was given, BEFORE a credential
# is typed: a matching page proceeds through sign-in and consent; a page carrying
# a different code exits 2 with the password field untouched. The browser is a
# stub, so this needs no websocket-client and no network.
code_receipt="$(python3 - "$PY" "${WORK}" <<'PYEOF'
import contextlib, importlib.util, io, os, sys
sys.dont_write_bytecode = True
path, work = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("approve", path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

password = "SENTINEL-PW-code"
user_file = os.path.join(work, "code-user")
password_file = os.path.join(work, "code-password")
with open(user_file, "w", encoding="utf-8") as handle:
    handle.write("SENTINEL-USER-code\n")
with open(password_file, "w", encoding="utf-8") as handle:
    handle.write(password + "\n")


class FakeTab:
    """The two pages that matter: the landing card, then the consent result."""

    def __init__(self, landing):
        self.text = landing
        self.typed = []

    def send(self, method, **params):
        return {}

    def js(self, expr):
        if expr == "document.readyState":
            return "complete"
        if expr == "location.pathname":
            return "/realms/scp/device"
        if expr == "document.title":
            return "Device Login"
        if "document.body ? document.body.innerText" in expr:
            return self.text
        if "el.value" in expr:                       # fill(): record what was typed
            self.typed.append(expr)
            return True
        if expr.startswith("!!document.querySelector('#username')"):
            return True
        if expr.startswith("!!document.querySelector('input[name=totp]"):
            return False
        if "filter(b =>" in expr:                    # the Yes control
            self.text = "Device Login Successful\nYou may close this window."
            return "clicked:Yes"
        if "querySelector('#kc-login').click()" in expr:
            self.text = "Do you grant these access privileges?\nYes No"
            return True
        return None


def run(landing, expect):
    made = {}

    def factory(_page):
        made["tab"] = FakeTab(landing)
        return made["tab"]

    mod.Tab = factory
    mod.new_tab = lambda _url: {"webSocketDebuggerUrl": "ws://unused"}
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = mod.main(["--expect-code", expect,
                       "https://www.servercontrolpanel.de/realms/scp/device?user_code=" + expect,
                       user_file, password_file])
    tab = made.get("tab")
    typed = bool(tab) and any(password in e for e in tab.typed)
    return rc, typed, out.getvalue() + err.getvalue()


rc, typed, _ = run("Device Login\nDevice code: ABCD-EFGH\n"
                   "Do you grant these access privileges?", "ABCD-EFGH")
print("MATCH rc=%s password_typed=%s" % (rc, int(typed)))
rc, typed, said = run("Device Login\nDevice code: ZZZZ-YYYY\n"
                      "Do you grant these access privileges?", "ABCD-EFGH")
print("MISMATCH rc=%s password_typed=%s names_code=%s"
      % (rc, int(typed), int("ABCD-EFGH" in said or "ZZZZ-YYYY" in said)))
PYEOF
)"
has "a matching code proceeds through sign-in and consent" \
  "$code_receipt" "MATCH rc=0 password_typed=1"
has "a different code refuses with exit 2 before the password field" \
  "$code_receipt" "MISMATCH rc=2 password_typed=0 names_code=0"

# (h) CI wiring
has "CI runs this harness" "$(cat "$CI")" "tests/anchor-approve/run-test.sh"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
