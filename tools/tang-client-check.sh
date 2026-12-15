#!/usr/bin/env bash
# tang-client-check.sh - the read-only tang check from the CLIENT's vantage
# (#299, decision 2026-12-15: T1 before an anchor apply, T4 after it).
#
# An anchor apply must never land on a tang that is already failing its
# client, and must leave the client able to unlock. This asks the client box
# itself (over the operator's own SSH path, read-only):
#
#   1. GET <tang-url>/adv from the client answers 200 with a JWS whose
#      payload is a key set holding at least one signing (verify) key and at
#      least one exchange (deriveKey) key, and `jose jws ver -a` verifies the
#      JWS under ALL of its own verify keys (the check clevis makes);
#   2. for every LUKS device given, every clevis tang token bound to that URL
#      carries an advertisement whose signing-key thumbprint is in the
#      server's current, verified signing set, and whose exchange key (the JWE
#      `kid`) the server still advertises;
#   3. the real thing (default; --no-unlock skips it): `clevis luks pass`
#      recovers that token's key through the tang server and `cryptsetup open
#      --test-passphrase` accepts it for the token's keyslot - exactly what a
#      boot does, minus the mapping. The recovered key moves through a pipe on
#      the client only; it is never stored, printed or sent anywhere else.
#
# Nothing is written anywhere: one GET, LUKS header reads, one tang recovery
# per token, all under `sudo -n` on the client. No key material is printed: the
# output carries a digest of the server's signing-thumbprint set (compare it
# before and after an apply) and per-device verdicts; `--show` adds the full
# thumbprints to THIS console only (they are on the public-repo deny-list -
# never paste them into a PR, an issue or a run log).
#
# Usage:
#   tools/tang-client-check.sh --ssh <user@client> --url <http://tang-host> \
#       --device <dev> [--device <dev> ...] [--expect <sha256:digest>] [--show] [--no-unlock]
#
# Exit: 0 PASS, 1 FAIL (the check ran and failed), 2 usage / transport error.
set -euo pipefail

ssh_target="" url="" expect="" show=0 unlock=1
devices=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ssh) ssh_target="${2:-}"; shift 2 ;;
    --url) url="${2:-}"; shift 2 ;;
    --device) devices+=("${2:-}"); shift 2 ;;
    --expect) expect="${2:-}"; shift 2 ;;
    --show) show=1; shift ;;
    --no-unlock) unlock=0; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
    *) printf 'tang-client-check: unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
[ -n "$ssh_target" ] || { printf 'tang-client-check: --ssh <user@client> is required\n' >&2; exit 2; }
[[ "$url" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || { printf 'tang-client-check: --url must be http(s)://host[:port] with no path\n' >&2; exit 2; }
[ "${#devices[@]}" -gt 0 ] || { printf 'tang-client-check: at least one --device is required\n' >&2; exit 2; }
for d in "${devices[@]}"; do
  [[ "$d" =~ ^/dev/[A-Za-z0-9/_-]+$ ]] || { printf 'tang-client-check: bad device path: %s\n' "$d" >&2; exit 2; }
done
[ -z "$expect" ] || [[ "$expect" =~ ^sha256:[0-9a-f]{16}$ ]] || { printf 'tang-client-check: --expect wants sha256:<16 hex> (the digest a previous run printed)\n' >&2; exit 2; }

# The remote half: arguments travel as argv of a fixed script, never spliced
# into its text. It prints one machine-readable line per finding.
remote_rc=0
remote_out="$(ssh -o BatchMode=yes -o ConnectTimeout=15 "$ssh_target" python3 - "$url" "$show" "$unlock" "${devices[@]}" <<'REMOTE_PY'
import base64, hashlib, json, subprocess, sys, urllib.request

url, show, unlock, devices = sys.argv[1], sys.argv[2] == "1", sys.argv[3] == "1", sys.argv[4:]

def b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def thp(jwk):
    # RFC 7638 S256 thumbprint over the required public members.
    req = {"EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n"), "OKP": ("crv", "kty", "x")}.get(jwk.get("kty"))
    if not req:
        raise ValueError("unsupported kty")
    canon = json.dumps({k: jwk[k] for k in req}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canon.encode()).digest()).rstrip(b"=").decode()

def split(keys):
    sign = {thp(k) for k in keys if "verify" in (k.get("key_ops") or [])}
    derive = {thp(k) for k in keys if "deriveKey" in (k.get("key_ops") or [])}
    return sign, derive

def adv_keys(adv):
    payload = adv.get("payload")
    if payload is None:
        raise ValueError("adv has no payload")
    return json.loads(b64d(payload)).get("keys") or []

fail = False
try:
    with urllib.request.urlopen(url.rstrip("/") + "/adv", timeout=10) as resp:
        if resp.status != 200:
            raise OSError("HTTP %d" % resp.status)
        adv = json.loads(resp.read(65536))
    keys = adv_keys(adv)
    server_sign, server_derive = split(keys)
    # The signature, as clevis checks it: valid under every verify key the
    # payload carries (jose -a). An unsigned or forged adv is a FAIL.
    verify = {"keys": [k for k in keys if "verify" in (k.get("key_ops") or [])]}
    ver = subprocess.run(["jose", "jws", "ver", "-i", json.dumps(adv), "-k", "-", "-a"],
                         input=json.dumps(verify), capture_output=True, text=True, timeout=30)
    if ver.returncode != 0:
        raise ValueError("the adv signature does not verify under its own signing keys")
except Exception as exc:  # the verdict, never a traceback
    print("FAIL adv: %s: %s" % (type(exc).__name__, str(exc)[:120]))
    sys.exit(1)
if not server_sign or not server_derive:
    print("FAIL adv: the advertisement lacks a signing or an exchange key")
    sys.exit(1)
digest = "sha256:" + hashlib.sha256("\n".join(sorted(server_sign)).encode()).hexdigest()[:16]
print("ADV ok: %d signing key(s), %d exchange key(s); signing-set %s" % (len(server_sign), len(server_derive), digest))
if show:
    for t in sorted(server_sign):
        print("SHOW server signing thumbprint %s" % t)

for dev in devices:
    try:
        meta = json.loads(subprocess.run(["sudo", "-n", "cryptsetup", "luksDump", "--dump-json-metadata", dev],
                                         check=True, capture_output=True, text=True, timeout=30).stdout)
    except Exception as exc:
        print("FAIL %s: cannot read the LUKS2 metadata (%s)" % (dev, type(exc).__name__))
        fail = True
        continue
    bound = 0
    for token_id, token in sorted((meta.get("tokens") or {}).items()):
        if token.get("type") != "clevis":
            continue
        try:
            jwe = token["jwe"]
            header = json.loads(b64d(jwe["protected"]))
            tang = (header.get("clevis") or {}).get("tang") or {}
            if (tang.get("url") or "").rstrip("/") != url.rstrip("/"):
                continue
            bound += 1
            bound_sign, _ = split((tang.get("adv") or {}).get("keys") or [])
            kid = header.get("kid") or ""
        except Exception as exc:
            print("FAIL %s token %s: unreadable clevis header (%s)" % (dev, token_id, type(exc).__name__))
            fail = True
            continue
        sign_ok = bool(bound_sign & server_sign)
        kid_ok = kid in server_derive
        slots = [s for s in (token.get("keyslots") or []) if str(s).isdigit()]
        unlock_note = ""
        unlock_ok = True
        if unlock:
            unlock_ok = bool(slots)
            for slot in slots:
                # clevis -> tang recovery -> cryptsetup, key in a pipe only.
                rec = subprocess.Popen(["sudo", "-n", "clevis", "luks", "pass", "-d", dev, "-s", slot],
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                test = subprocess.run(["sudo", "-n", "cryptsetup", "open", "--test-passphrase",
                                       "--key-slot", slot, "--key-file=-", dev],
                                      stdin=rec.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                rec.stdout.close()
                rec_rc = rec.wait(timeout=120)
                if rec_rc != 0 or test.returncode != 0:
                    unlock_ok = False
            unlock_note = "; unlock via tang %s" % ("ok" if unlock_ok else "FAILED")
        verdict = "ok" if sign_ok and kid_ok and unlock_ok else "FAIL"
        if verdict == "FAIL":
            fail = True
        print("%s %s token %s (keyslots %s): bound signing key %s the server's set; bound exchange key %s advertised%s"
              % (verdict, dev, token_id, ",".join(token.get("keyslots") or []),
                 "in" if sign_ok else "NOT in", "still" if kid_ok else "NOT", unlock_note))
        if show:
            for t in sorted(bound_sign):
                print("SHOW %s token %s bound signing thumbprint %s" % (dev, token_id, t))
    if bound == 0:
        print("FAIL %s: no clevis tang token bound to %s" % (dev, url))
        fail = True
sys.exit(1 if fail else 0)
REMOTE_PY
)" || remote_rc=$?
printf '%s\n' "$remote_out"
case "$remote_rc" in
  0|1) ;;
  *) printf 'tang-client-check: ERROR the client check did not run (ssh/python rc=%s)\n' "$remote_rc" >&2; exit 2 ;;
esac
if [ -n "$expect" ]; then
  got="$(printf '%s\n' "$remote_out" | sed -n 's/^ADV ok: .* signing-set \(sha256:[0-9a-f]\{16\}\)$/\1/p')"
  if [ "$got" = "$expect" ]; then
    printf 'ok signing-set unchanged (%s)\n' "$expect"
  else
    printf 'FAIL signing-set changed: expected %s, got %s\n' "$expect" "${got:-none}"
    remote_rc=1
  fi
fi
if [ "$remote_rc" -eq 0 ]; then printf 'PASS\n'; exit 0; fi
printf 'FAIL\n'
exit 1
