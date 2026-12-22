#!/usr/bin/env bash
# tests/operator-tools/run-test.sh - the operator-side apply tools (#299).
#
# Offline and cred-free:
#   (a) tools/tang-client-check.sh against a stub tang (python http.server)
#       and a stub client (ssh/sudo/cryptsetup on PATH): a bound client
#       passes; a rotated signing key, a dropped exchange key, an unbound
#       device and a dead tang fail; --expect compares the signing-set digest;
#       no thumbprint is printed without --show; bad arguments exit 2.
#   (b) tools/banner-match.sh against a fixture repo (a bare origin with
#       main + dev) and a stub gh: dev ahead by two merged PRs is MATCH; a
#       direct push, a PR file the card lacks, and a wrong --card-count are
#       DIFFER.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TCC="$ROOT/tools/tang-client-check.sh"
BM="$ROOT/tools/banner-match.sh"
CI="$ROOT/.github/workflows/ci.yml"
MIN_CHECKS=47

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }
is()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1 (missing: $3)" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1 (unexpected: $3)" ;; *) ok "$1" ;; esac; }

WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() { [ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

for f in "$TCC" "$BM"; do
  if bash -n "$f"; then ok "$(basename "$f") parses (bash -n)"; else bad "$(basename "$f") fails bash -n"; fi
  if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S warning "$f"; then ok "$(basename "$f") passes shellcheck -S warning"; else bad "$(basename "$f") fails shellcheck -S warning"; fi
  fi
done

# ---- (a) tang-client-check -------------------------------------------------
mkdir -p "$WORK/bin" "$WORK/tang"
# The stub client: ssh drops its options and target and runs the command
# here; sudo -n runs the rest; cryptsetup prints the device's canned header.
cat >"$WORK/bin/ssh" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; -*) shift ;; *) shift; break ;; esac; done
exec "$@"
EOF
cat >"$WORK/bin/sudo" <<'EOF'
#!/usr/bin/env bash
[ "$1" = "-n" ] && shift
exec "$@"
EOF
cat >"$WORK/bin/cryptsetup" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = open ]; then
  # --test-passphrase: accept exactly the key the stub clevis recovers.
  [ "$(cat)" = "stub-recovered-key" ]
  exit $?
fi
dev="${*: -1}"
f="$TCC_FIXTURES/$(printf '%s' "$dev" | tr '/' '_').json"
[ -f "$f" ] || { echo "not a LUKS device" >&2; exit 1; }
cat "$f"
EOF
cat >"$WORK/bin/clevis" <<'EOF'
#!/usr/bin/env bash
# luks pass: the tang recovery; $TCC_FIXTURES/unlock = ok | fail | wrong
[ "$1 $2" = "luks pass" ] || exit 2
case "$(cat "$TCC_FIXTURES/unlock" 2>/dev/null || echo ok)" in
  ok) printf 'stub-recovered-key' ;;
  wrong) printf 'not-the-key' ;;
  *) exit 1 ;;
esac
EOF
cat >"$WORK/bin/jose" <<'EOF'
#!/usr/bin/env bash
# jws ver -i <adv> -k - -a: a forged adv carries the signature "BAD".
[ "$1 $2" = "jws ver" ] || exit 2
cat >/dev/null
case "$4" in *'"BAD"'*) exit 1 ;; esac
exit 0
EOF
chmod +x "$WORK/bin/"*
export TCC_FIXTURES="$WORK/tang"

# Keys, adv and bound headers. EC members are arbitrary base64url (the tool
# hashes them; it never does curve math).
python3 - "$WORK/tang" <<'PY'
import base64, hashlib, json, os, sys
out = sys.argv[1]
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def key(seed, op):
    h = hashlib.sha256(seed.encode()).digest()
    return {"kty": "EC", "crv": "P-521", "x": b64(h * 2), "y": b64(h[::-1] * 2), "alg": "ES512" if op == "verify" else "ECMR", "key_ops": [op]}
def thp(k):
    canon = json.dumps({m: k[m] for m in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return b64(hashlib.sha256(canon.encode()).digest())
sign, derive = key("sign-1", "verify"), key("derive-1", "deriveKey")
sign2, derive2 = key("sign-2", "verify"), key("derive-2", "deriveKey")
def adv(keys, sig="AA"):
    return {"payload": b64(json.dumps({"keys": keys}).encode()), "protected": b64(b'{"alg":"ES512"}'), "signature": sig}
for name, keys in {"adv-good": [sign, derive], "adv-rotated-sign": [sign2, derive], "adv-dropped-derive": [sign, derive2]}.items():
    open(os.path.join(out, name), "w").write(json.dumps(adv(keys)))
open(os.path.join(out, "adv-forged"), "w").write(json.dumps(adv([sign, derive], "BAD")))
def meta(url, kid, keys):
    hdr = {"alg": "ECDH-ES", "enc": "A256GCM", "kid": kid, "clevis": {"pin": "tang", "tang": {"url": url, "adv": {"keys": keys}}}}
    return {"tokens": {"0": {"type": "clevis", "keyslots": ["1"], "jwe": {"protected": b64(json.dumps(hdr).encode()), "ciphertext": "AA", "iv": "AA", "tag": "AA"}}}}
port = open(os.path.join(out, "port")).read().strip() if os.path.exists(os.path.join(out, "port")) else ""
open(os.path.join(out, "thp-sign"), "w").write(thp(sign))
open(os.path.join(out, "meta-args"), "w").write(json.dumps({"kid": thp(derive), "keys": [sign, derive]}))
PY

cat >"$WORK/tang-server.py" <<'PY'
import http.server, os, sys
d = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        mode = open(os.path.join(d, "mode")).read().strip()
        if self.path != "/adv" or mode == "dead":
            self.send_response(503); self.end_headers(); return
        body = open(os.path.join(d, mode), "rb").read()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(os.path.join(d, "port"), "w").write(str(s.server_port))
s.serve_forever()
PY
printf 'adv-good\n' >"$WORK/tang/mode"
python3 "$WORK/tang-server.py" "$WORK/tang" &
SERVER_PID=$!
for _ in $(seq 1 50); do [ -s "$WORK/tang/port" ] && break; sleep 0.1; done
PORT="$(cat "$WORK/tang/port")"
URL="http://127.0.0.1:${PORT}"
python3 - "$WORK/tang" "$URL" <<'PY'
import base64, json, os, sys
d, url = sys.argv[1], sys.argv[2]
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
a = json.load(open(os.path.join(d, "meta-args")))
def meta(u):
    hdr = {"alg": "ECDH-ES", "enc": "A256GCM", "kid": a["kid"], "clevis": {"pin": "tang", "tang": {"url": u, "adv": {"keys": a["keys"]}}}}
    return {"tokens": {"0": {"type": "clevis", "keyslots": ["1"], "jwe": {"protected": b64(json.dumps(hdr).encode()), "ciphertext": "AA"}}}}
json.dump(meta(url), open(os.path.join(d, "_dev_bound1.json"), "w"))
json.dump(meta(url), open(os.path.join(d, "_dev_bound2.json"), "w"))
json.dump(meta("http://elsewhere.invalid"), open(os.path.join(d, "_dev_other.json"), "w"))
PY

tcc() { local rc=0; PATH="$WORK/bin:$PATH" "$TCC" --ssh stub@client --url "$URL" "$@" >"$WORK/tcc.out" 2>&1 || rc=$?; printf '%s' "$rc"; }
rc="$(tcc --device /dev/bound1 --device /dev/bound2)"
is "tang check: a bound client passes" "0" "$rc"
has "tang check: PASS is printed" "$(cat "$WORK/tcc.out")" "PASS"
has "tang check: every device is checked" "$(grep -c '^ok /dev/bound' "$WORK/tcc.out")" "2"
has "tang check: the unlock through tang is tested" "$(cat "$WORK/tcc.out")" "unlock via tang ok"
lacks "tang check: the recovered key is never printed" "$(cat "$WORK/tcc.out")" "stub-recovered-key"
lacks "tang check: no thumbprint without --show" "$(cat "$WORK/tcc.out")" "$(cat "$WORK/tang/thp-sign")"
digest="$(sed -n 's/^ADV ok: .* signing-set \(sha256:[0-9a-f]\{16\}\)$/\1/p' "$WORK/tcc.out")"
[[ "$digest" =~ ^sha256:[0-9a-f]{16}$ ]] && ok "tang check: the signing-set digest is printed" || bad "tang check: the signing-set digest is printed (got '$digest')"
rc="$(tcc --device /dev/bound1 --show)"
has "tang check: --show prints the thumbprint to the console" "$(cat "$WORK/tcc.out")" "$(cat "$WORK/tang/thp-sign")"
rc="$(tcc --device /dev/bound1 --expect "$digest")"
is "tang check: an unchanged signing set passes --expect" "0" "$rc"
has "tang check: --expect says unchanged" "$(cat "$WORK/tcc.out")" "ok signing-set unchanged"
printf 'adv-rotated-sign\n' >"$WORK/tang/mode"
rc="$(tcc --device /dev/bound1 --expect "$digest")"
is "tang check: a rotated signing key fails" "1" "$rc"
has "tang check: the rotated key is named per device" "$(cat "$WORK/tcc.out")" "bound signing key NOT in the server's set"
has "tang check: --expect reports the changed set" "$(cat "$WORK/tcc.out")" "FAIL signing-set changed"
printf 'adv-dropped-derive\n' >"$WORK/tang/mode"
rc="$(tcc --device /dev/bound1)"
is "tang check: a dropped exchange key fails" "1" "$rc"
has "tang check: the dropped exchange key is named" "$(cat "$WORK/tcc.out")" "bound exchange key NOT advertised"
printf 'adv-forged\n' >"$WORK/tang/mode"
rc="$(tcc --device /dev/bound1)"
is "tang check: an adv whose signature does not verify fails" "1" "$rc"
has "tang check: the forged adv is named" "$(cat "$WORK/tcc.out")" "adv signature does not verify"
printf 'adv-good\n' >"$WORK/tang/mode"
printf 'fail\n' >"$WORK/tang/unlock"
rc="$(tcc --device /dev/bound1)"
is "tang check: a tang that cannot recover the key fails" "1" "$rc"
has "tang check: the failed unlock is named" "$(cat "$WORK/tcc.out")" "unlock via tang FAILED"
printf 'wrong\n' >"$WORK/tang/unlock"
rc="$(tcc --device /dev/bound1)"
is "tang check: a recovered key the keyslot refuses fails" "1" "$rc"
rc="$(tcc --device /dev/bound1 --no-unlock)"
is "tang check: --no-unlock skips the unlock test" "0" "$rc"
lacks "tang check: --no-unlock prints no unlock verdict" "$(cat "$WORK/tcc.out")" "unlock via tang"
printf 'ok\n' >"$WORK/tang/unlock"
rc="$(tcc --device /dev/other)"
is "tang check: a device bound elsewhere fails" "1" "$rc"
has "tang check: the unbound device is named" "$(cat "$WORK/tcc.out")" "no clevis tang token bound to"
rc="$(tcc --device /dev/missing)"
is "tang check: an unreadable device fails" "1" "$rc"
printf 'dead\n' >"$WORK/tang/mode"
rc="$(tcc --device /dev/bound1)"
is "tang check: a dead tang fails" "1" "$rc"
has "tang check: the dead tang is the verdict" "$(cat "$WORK/tcc.out")" "FAIL adv:"
printf 'adv-good\n' >"$WORK/tang/mode"
rc=0; PATH="$WORK/bin:$PATH" "$TCC" --ssh stub@client --url "$URL/path" --device /dev/bound1 >/dev/null 2>&1 || rc=$?
is "tang check: a URL with a path is a usage error" "2" "$rc"
rc=0; PATH="$WORK/bin:$PATH" "$TCC" --ssh stub@client --url "$URL" --device '/dev/x;id' >/dev/null 2>&1 || rc=$?
is "tang check: a shell-shaped device is a usage error" "2" "$rc"
rc=0; PATH="$WORK/bin:$PATH" "$TCC" --url "$URL" --device /dev/bound1 >/dev/null 2>&1 || rc=$?
is "tang check: no --ssh is a usage error" "2" "$rc"

# ---- (b) banner-match --------------------------------------------------------
FX="$WORK/fx"
git init -q --bare "$FX/origin.git"
git init -q -b main "$FX/repo"
cd "$FX/repo"
git config user.email t@example.invalid
git config user.name t
mkdir -p .github/scripts .github/workflows scripts tools docs
cp "$ROOT/.github/scripts/banner-workflow-diff.sh" .github/scripts/
printf 'name: x\n' >.github/workflows/provision.yml
printf '#!/bin/sh\n' >scripts/010-provision.sh
printf 'doc\n' >docs/a.md
git add -A && git commit -qm base
git remote add origin "$FX/origin.git"
git push -q origin main
git checkout -q -b dev
printf '#!/bin/sh\n# pr 1\n' >scripts/010-provision.sh
printf 'doc 1\n' >docs/a.md
git commit -qam "pr 1"
C1="$(git rev-parse HEAD)"
printf 'name: y\n' >.github/workflows/provision.yml
git commit -qam "pr 2"
C2="$(git rev-parse HEAD)"
git push -q origin dev
mkdir -p "$FX/gh/commits" "$FX/gh/files"
printf '11\n' >"$FX/gh/commits/$C1"
printf '12\n' >"$FX/gh/commits/$C2"
printf 'scripts/010-provision.sh\ndocs/a.md\n' >"$FX/gh/files/11"
printf '.github/workflows/provision.yml\n' >"$FX/gh/files/12"
cat >"$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
# Stub gh: answers the three reads banner-match makes from fixture files.
case "$1 $2" in
  "repo view") echo "fx/repo"; exit 0 ;;
esac
for a in "$@"; do
  case "$a" in
    repos/fx/repo/commits/*/pulls) cat "$GH_FX/commits/$(basename "$(dirname "$a")")" 2>/dev/null || true; exit 0 ;;
    repos/fx/repo/pulls/*/files) cat "$GH_FX/files/$(basename "$(dirname "$a")")"; exit 0 ;;
  esac
done
echo "stub gh: unexpected call: $*" >&2
exit 1
EOF
chmod +x "$WORK/bin/gh"
export GH_FX="$FX/gh"
bm() { local rc=0; ( cd "$FX/repo" && PATH="$WORK/bin:$PATH" TMPDIR="$WORK" "$BM" "$@" ) >"$WORK/bm.out" 2>&1 || rc=$?; printf '%s' "$rc"; }
git tag -a v0.0.1-dev1 -m t "$C2"
rc="$(bm v0.0.1-dev1 --card-count 2)"
is "banner-match: dev ahead by two merged PRs is MATCH" "0" "$rc"
has "banner-match: MATCH is printed" "$(cat "$WORK/bm.out")" "MATCH"
has "banner-match: the PRs are named" "$(cat "$WORK/bm.out")" "#11 #12"
lacks "banner-match: off-surface PR files are not counted" "$(sed -n '/^PR union/,$p' "$WORK/bm.out")" "docs/a.md"
rc="$(bm v0.0.1-dev1 --card-count 3)"
is "banner-match: a card count that differs is DIFFER" "1" "$rc"
has "banner-match: the count mismatch is named" "$(cat "$WORK/bm.out")" "the run's card shows 3 file(s)"
printf '.github/workflows/provision.yml\n.github/scripts/extra.sh\n' >"$FX/gh/files/12"
rc="$(bm v0.0.1-dev1)"
is "banner-match: a PR file missing from the card is DIFFER" "1" "$rc"
has "banner-match: the missing file is named" "$(cat "$WORK/bm.out")" ".github/scripts/extra.sh"
printf '.github/workflows/provision.yml\n' >"$FX/gh/files/12"
git checkout -q dev
printf 'name: z\n' >.github/workflows/provision.yml
git commit -qam "direct push"
git push -q origin dev
rc="$(bm HEAD)"
is "banner-match: a direct push to dev is DIFFER" "1" "$rc"
has "banner-match: the direct push is named" "$(cat "$WORK/bm.out")" "is not the squash merge of a merged PR into dev"
cd "$ROOT"
[ -z "$(git -C "$FX/repo" worktree list | sed -n '2,$p')" ] && ok "banner-match: the throwaway worktree is removed" || bad "banner-match: the throwaway worktree is removed"

# ---- CI wiring ---------------------------------------------------------------
has "CI runs this harness" "$(cat "$CI")" "tests/operator-tools/run-test.sh"
has "CI path gate covers this harness" "$(cat "$CI")" "operator-tools"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
if [ "$pass" -lt "$MIN_CHECKS" ]; then
  printf 'FAIL check-count floor: %s < %s\n' "$pass" "$MIN_CHECKS"
  fail=$((fail + 1))
fi
[ "$fail" -eq 0 ]
