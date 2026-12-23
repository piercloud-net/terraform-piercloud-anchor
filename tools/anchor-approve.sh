#!/usr/bin/env bash
# tools/anchor-approve.sh — approve an anchor provision's device-flow card, the
# sanctioned way (owner ruling 2026-12-18: agents do this, never Pier; steering
# rule no-bw-read-in-helper, 2026-12-19: no helper reads the vault itself).
#
#   tools/anchor-approve.sh <device-url> --expect-code <USER_CODE> [--item "<exact item name>"]
#
# What it does: resolves the operator login through pc-host's own tooling —
# "tools/pm.sh names <term>" for the exact item name, then
# "tools/pm.sh get --item <name> <field> --to <0600 file>" for username,
# password and (when the item carries one) totp — and hands the three FILES to
# tools/anchor-approve.py, which drives the shared browser on :9333, signs in and
# clicks the consent card. The files are deleted on the way out. No value is ever
# printed, passed in argv, or read with the raw CLI.
#
# Why pm.sh and not "bw": the rule says the repo tooling is the only vault
# reader. The copy it uses must carry the "names" verb (it prints item NAMES,
# which are not secrets) and the "--item" form of "get" — the older pc-host copy
# cannot address an item outside its account allowlist, which is why the lookup
# below refuses a copy without them instead of silently trying.
#
# Choosing the login: --item is the exact name "pm.sh names" printed. The default
# is the operator's netcup account item, because that is the login the SCP device
# flow asks for.
#
# --expect-code is REQUIRED and is the run's own user_code: SCP device codes are
# free to request, so a URL alone is not a claim about who dispatched it. The
# driver reads the page before typing anything and refuses (exit 2) unless the
# page carries exactly that code; it never prints either code in full.
set -euo pipefail

USAGE='usage: anchor-approve.sh <device-url> --expect-code <USER_CODE> [--item "<exact item name>"]'
case "${1:-}" in ""|-h|--help) printf '%s\n' "$USAGE" >&2; exit 2 ;; esac
url="$1"; shift
item="servercontrolpanel.de"
expect_code=""
while (( $# )); do
  case "$1" in
    --item) item="${2:-}"; shift 2 ;;
    --item=*) item="${1#--item=}"; shift ;;
    --expect-code)
      if (( $# < 2 )); then
        printf 'anchor-approve: --expect-code needs the user_code of the run\n' >&2
        printf '%s\n' "$USAGE" >&2; exit 2
      fi
      expect_code="$2"; shift 2 ;;
    --expect-code=*) expect_code="${1#--expect-code=}"; shift ;;
    *) printf 'anchor-approve: unexpected argument %q\n' "$1" >&2; printf '%s\n' "$USAGE" >&2; exit 2 ;;
  esac
done
[ -n "$item" ] || { printf 'anchor-approve: --item needs a value\n' >&2; exit 2; }

# The URL is a value typed from outside, and this browser holds live sessions:
# refuse anything that is not the SCP device page the anchor run mints.
case "$url" in
  https://www.servercontrolpanel.de/realms/scp/device*) ;;
  *) printf 'anchor-approve: refusing %s - not the SCP device-flow URL (https://www.servercontrolpanel.de/realms/scp/device...)\n' "${url%%\?*}" >&2; exit 2 ;;
esac

# The code is the run's identity: refuse to spend a credential without one, and
# refuse a value that is not a user code at all. Never echo the value.
if [ -z "$expect_code" ]; then
  printf 'anchor-approve: --expect-code <USER_CODE> is required: the consent page must carry the code this run was given\n' >&2
  printf '%s\n' "$USAGE" >&2
  exit 2
fi
case "$expect_code" in
  *[!A-Za-z0-9-]*) printf 'anchor-approve: refusing --expect-code: not a user code\n' >&2; exit 2 ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# A day/* or dev consumer uses the pc-host DEV clone, main/night the operator one
# (owner ruling 2026-12-13: dev depends on dev, main depends on main). The copy
# must carry the "names" verb and "get --item".
pm=""
for _r in "${PC_HOST_DEV_DIR:-$HOME/personal/github/pc-host-dev}" \
          "${PC_MERGE_CLONE_ROOT:-$HOME/.local/share/pc-merge}/cad0p--pc-host"; do
  if [ -f "$_r/tools/pm.sh" ] && grep -q 'names' "$_r/tools/pm.sh" && grep -q -- '--item' "$_r/tools/pm.sh"; then
    pm="$_r/tools/pm.sh"; break
  fi
done
if [ -z "$pm" ]; then
  printf 'anchor-approve: no pc-host copy carries pm.sh with the names/--item verbs (looked in PC_HOST_DEV_DIR and the merge clone); cannot resolve the login\n' >&2
  exit 2
fi

tmp="$(mktemp -d)"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT INT TERM
umask 077
export PATH="$HOME/.local/bin:$PATH"

# An exact name is required: "names" prints the string, and anything else is
# refused by pm.sh itself rather than read as a different item.
if ! "$pm" get --item "$item" username --to "$tmp/username" 2>"$tmp/err"; then
  printf 'anchor-approve: pm.sh could not read the username for "%s" (%s)\n' "$item" \
    "$(sed -n '1,2p' "$tmp/err" | tr -d '\n')" >&2
  printf 'anchor-approve: "pm.sh names <term>" prints the exact item name to pass as --item\n' >&2
  exit 1
fi
if ! "$pm" get --item "$item" password --to "$tmp/password" 2>/dev/null; then
  printf 'anchor-approve: pm.sh could not read the password for "%s"\n' "$item" >&2
  exit 1
fi
# The seed is optional: a login without a second factor is a supported shape, and
# the approver refuses AT THE TOTP STEP by name if the page asks for one.
if ! "$pm" get --item "$item" totp --to "$tmp/totp" 2>/dev/null; then rm -f "$tmp/totp"; fi

command -v python3 >/dev/null 2>&1 || { printf 'anchor-approve: python3 is required\n' >&2; exit 2; }
totp_arg=""
[ -f "$tmp/totp" ] && totp_arg="$tmp/totp"
python3 "$here/anchor-approve.py" --expect-code "$expect_code" \
  "$url" "$tmp/username" "$tmp/password" "$totp_arg"
