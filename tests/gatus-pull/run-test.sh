#!/usr/bin/env bash
# tests/gatus-pull/run-test.sh — dynamic status-page puller (issue #186).
#
# Offline, cred-free: extracts the REAL puller span from
# scripts/010-provision.sh (`# --- BEGIN GATUS PULLER ...`; never a copy),
# renders the on-box wrapper (bash + embedded stdlib-only Python), and drives
# the real Python against:
#   - a PATH-stubbed `curl` (manifest transport, recorded argv + per-URL
#     fixtures: .code/.body/.headers/.exit), so the pinned curl flags and the
#     If-None-Match behavior are proven on the real call path;
#   - a local HTTP stub that serves the statuses API from the fragment file
#     (the same shape the puller computes) and records ntfy POSTs;
#   - a sitecustomize resolver stub (the OS DNS resolver is the only stubbed
#     piece; the puller's own resolution logic runs).
# What it proves:
#   (a) the rendered wrapper is valid bash, the embedded module compiles, and
#       the module is stdlib-only (no PyYAML) with a strict fragment grammar;
#   (b) a valid tenant + platform manifest renders the EXACT golden fragment
#       (tests/gatus-pull/expected-fragment.yaml), every row carries
#       client.ignore-redirect, and the write is atomic (no temp leftovers);
#   (c) every tenant/platform validation rule is red, fail-closed (rc 0, no
#       write, last-known-good held), incl. the empty-list rejection, the
#       disabled:true opt-out, reserved names, case-folded duplicates, URL
#       allowlist/charset/port/userinfo/query/`$`/control chars, caps,
#       version/tenant/generated_at, and the SSRF resolution guard;
#   (d) platform schema: valid + allowlist rejects + alerts-field absent +
#       own name set/caps;
#   (e) 404/410 is not-published (no failure counter); 5xx counts per channel
#       and the 3-failure ladder pushes one notice + a recovery message;
#   (f) identical rendered bytes are a no-op; a known ETag is sent as
#       If-None-Match and a 304 keeps the last-known-good;
#   (g) a candidate rejected by the local statuses-API key set restores
#       .last-good, pushes a notice and exits 1 (nothing is committed);
#   (h) removals are notified by name from a successful valid fetch only;
#   (i) merged-key uniqueness against config.yaml's static rows fails closed;
#   (j) the two-writer boundary (config.yaml is never written; the fragment
#       never carries a .yaml temp name) and the file:// seam (local only;
#       a remote manifest declaring file:// is red);
#   (k) install/disable: 0755 script, 0600 env, seeded fragment, hardened
#       units with flock + jitter, and disable removes the artifacts;
#   (l) no secret (NTFY_TOKEN) is ever logged;
#   (n) the Cloudflare banner (owner 2026-12-18: "yes C"): Gatus has no third
#       endpoint state, so the component's severity rides the page-wide
#       announcements banner in a config-dir file the puller owns - warning for
#       degraded_performance, outage for partial/major_outage, cleared when the
#       component is operational AND cleared (never stale) when the document is
#       unreadable, malformed, about another component or an unrecognised
#       status; the timestamp is the first observation so an unchanged banner
#       is byte-identical; third-party text is squeezed into a charset (no
#       quote, $, backslash, markdown/HTML punctuation); the file's strict
#       grammar refuses everything the renderer would not have written; a
#       config.yaml that owns announcements is not fought over; and the path is
#       refused outside Gatus's config directory. The row accepts
#       degraded_performance as up, so red there is a real outage.
set -euo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HARNESS_DIR}/../.." && pwd)"
PROVISION="${ROOT}/scripts/010-provision.sh"
CI="${ROOT}/.github/workflows/ci.yml"
GOLDEN="${HARNESS_DIR}/expected-fragment.yaml"

WORK="$(mktemp -d /tmp/gatus-pull.XXXXXX)"
SERVER_PID=""
cleanup() {
  if [ -n "${SERVER_PID}" ]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORK}"
}
trap cleanup EXIT

command -v python3 >/dev/null 2>&1 || { printf 'FAIL python3 is required\n'; exit 1; }

pass=0
fail=0
MIN_CHECKS=415
ok()  { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }
is()  { # $1 label, $2 expected, $3 actual
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi
}
has() { # $1 label, $2 haystack, $3 needle
  case "$2" in *"$3"*) ok "$1" ;; *) bad "$1 (missing: $3)" ;; esac
}
lacks() { # $1 label, $2 haystack, $3 needle
  case "$2" in *"$3"*) bad "$1 (unexpected: $3)" ;; *) ok "$1" ;; esac
}

# ---- extract the real span (markers must be unique) -----------------------
BEGIN='# --- BEGIN GATUS PULLER (tests/gatus-pull extracts this span; keep markers) ---'
END='# --- END GATUS PULLER ---'
for marker in "$BEGIN" "$END"; do
  count="$(grep -cF -- "$marker" "$PROVISION" || true)"
  [ "$count" = "1" ] || { printf 'FAIL marker %s found %s times\n' "$marker" "${count:-0}"; exit 1; }
done
begin_line="$(grep -nF -- "$BEGIN" "$PROVISION" | cut -d: -f1)"
end_line="$(grep -nF -- "$END" "$PROVISION" | cut -d: -f1)"
sed -n "$((begin_line + 1)),$((end_line - 1))p" "$PROVISION" >"${WORK}/span.src"
[ -s "${WORK}/span.src" ] || { printf 'FAIL extracted puller span is empty\n'; exit 1; }

cat >"${WORK}/stubs.src" <<'EOF'
log()  { printf 'harness: %s\n' "$*" >&2; }
warn() { printf 'harness WARNING: %s\n' "$*" >&2; }
die()  { printf 'FAIL(die): %s\n' "$*" >&2; exit 1; }
EOF
# shellcheck disable=SC1090  # extracted span, path is fixed above
source "${WORK}/span.src"
for fn in gatus_puller_mode render_gatus_puller render_gatus_puller_service \
          render_gatus_puller_timer gatus_puller_install gatus_puller_disable \
          gatus_puller_print_state gatus_puller_run_once; do
  declare -f "$fn" >/dev/null || { printf 'FAIL extraction did not yield %s\n' "$fn"; exit 1; }
done

# ---- (a) rendered wrapper + embedded module -------------------------------
render_gatus_puller >"${WORK}/pull.sh"
if bash -n "${WORK}/pull.sh"; then ok "rendered puller parses (bash -n)"; else bad "rendered puller fails bash -n"; fi
has "wrapper sources the env file" "$(cat "${WORK}/pull.sh")" '. "$ENV_FILE"'
has "wrapper execs python3 with args" "$(cat "${WORK}/pull.sh")" 'exec python3 - "$@" <<'"'"'GATUS_PULLER_PY_EOF'"'"''
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S warning "${WORK}/pull.sh"; then ok "rendered puller passes shellcheck -S warning"; else bad "rendered puller fails shellcheck -S warning"; fi
else
  printf 'note: shellcheck not installed - lint tooth skipped here (CI runs it)\n'
fi
py_begin="$(grep -nF "exec python3 - \"\$@\" <<'GATUS_PULLER_PY_EOF'" "$PROVISION" | cut -d: -f1)"
py_end="$(grep -n '^GATUS_PULLER_PY_EOF$' "$PROVISION" | cut -d: -f1)"
[ -n "$py_begin" ] && [ -n "$py_end" ] || { printf 'FAIL could not locate the embedded Python span\n'; exit 1; }
sed -n "$((py_begin + 1)),$((py_end - 1))p" "$PROVISION" >"${WORK}/module.py"
if python3 -m py_compile "${WORK}/module.py"; then ok "embedded puller module compiles"; else bad "embedded puller module does not compile"; fi
lacks "module is stdlib-only (no PyYAML import)" "$(cat "${WORK}/module.py")" "import yaml"
has "module documents the strict grammar" "$(cat "${WORK}/module.py")" "strict line grammar"
has "module has the strict grammar parser" "$(cat "${WORK}/module.py")" "def verify_fragment_text"
has "module resolves accepted hosts once" "$(cat "${WORK}/module.py")" "class Resolver"
has "module rejects non-global addresses" "$(cat "${WORK}/module.py")" "not ip.is_global"
has "module carries the file:// seam" "$(cat "${WORK}/module.py")" 'url.startswith("file://")'
has "module keeps a .last-good sibling" "$(cat "${WORK}/module.py")" '.last-good'
has "module writes temp files that are not .yaml" "$(cat "${WORK}/module.py")" 'suffix=".tmp"'
for flag in '"--proto", "=https"' '"--max-redirs", "0"' '"--max-time", "20"' '"--max-filesize", str(MAX_BODY)' '"--speed-limit", "1000"' '"--speed-time", "10"' '"If-None-Match: " + etag'; do
  has "curl flag pinned: ${flag}" "$(cat "${WORK}/module.py")" "$flag"
done
# D13's public edge row reads Cloudflare's own Statuspage (design check
# slice-health-endpoint-c section 7, owner 2026-11-23: it "currently goes down
# when the host goes down"). The URL is anchor-pinned here, and the row's
# cadence and conditions live beside it as constants the row renderer reads.
has "module pins the public-edge target to Cloudflare's Statuspage component" "$(cat "${WORK}/module.py")" 'PUBLIC_EDGE_URL = ("https://www.cloudflarestatus.com/api/v2/components/%s.json"'
has "module pins that target to the component id, in one place" "$(cat "${WORK}/module.py")" 'PUBLIC_EDGE_COMPONENT = "5wnz34mhfhrk"'
# ... and the only surviving mention of the old target is the comment that
# records why it left: the URL constant itself is Cloudflare's.
lacks "module renders no row against our own edge" "$(cat "${WORK}/module.py")" "https://edge.piercloud.site/healthz"
lacks "module's row target is not our edge" "$(cat "${WORK}/module.py")" 'PUBLIC_EDGE_URL = "https://edge'
has "module grades the component body, not only the status" "$(cat "${WORK}/module.py")" 'PUBLIC_EDGE_CONDITIONS = ('
has "module grades the document's component IDENTITY in the body" "$(cat "${WORK}/module.py")" '    "[BODY].component.id == %s" % PUBLIC_EDGE_COMPONENT,'
has "module accepts operational" "$(cat "${WORK}/module.py")" 'any(operational, under_maintenance, degraded_performance)'
has "module's grammar pins the row's url to that target" "$(cat "${WORK}/module.py")" "if name == \"public edge\" and fields[\"url\"] != PUBLIC_EDGE_URL:"
has "module polls the third party every 300 s" "$(cat "${WORK}/module.py")" 'PUBLIC_EDGE_INTERVAL = "300s"'
has "module renders the row monitor-only" "$(cat "${WORK}/module.py")" 'rows.append(render_row("public edge", "platform", entry["url"], False))'
# (option C, owner 2026-12-18: "yes C") Gatus has no non-binary endpoint
# state, so Cloudflare's severity rides the page-wide announcements banner: the
# puller owns a SECOND config-dir file, derives the incident title + link from
# Statuspage, and clears rather than leaving a stale claim. The row accepts
# degraded_performance as UP (asserted above) so red means an outage.
MODULE_TEXT="$(cat "${WORK}/module.py")"
has "module names the puller-owned announcements env" "$MODULE_TEXT" "GATUS_PULL_ANNOUNCE"
has "module pins the incidents document under the status page" "$MODULE_TEXT" 'PUBLIC_EDGE_INCIDENTS_URL = PUBLIC_EDGE_STATUS_PAGE + "api/v2/incidents/unresolved.json"'
has "module splits Statuspage's closed set into green/amber/red" "$MODULE_TEXT" 'PUBLIC_EDGE_AMBER = frozenset(("degraded_performance",))'
has "module reddens the row only on a real outage" "$MODULE_TEXT" 'PUBLIC_EDGE_RED = frozenset(("partial_outage", "major_outage"))'
has "module reads the pinned component document" "$MODULE_TEXT" "def cloudflare_component"
has "module requires the incident to name OUR component" "$MODULE_TEXT" 'entry.get("id") == PUBLIC_EDGE_COMPONENT'
has "module squeezes third-party text into a charset" "$MODULE_TEXT" "def _safe_third_party_text"
has "module keeps the link when the title is long" "$MODULE_TEXT" "def _announcement_message"
has "module renders the banner file" "$MODULE_TEXT" "def render_announcements"
has "module has a strict grammar for that file" "$MODULE_TEXT" "def verify_announcements_text"
has "module keeps the banner timestamp stable across runs" "$MODULE_TEXT" '"announce_since"'
has "module clears the banner instead of keeping a stale one" "$MODULE_TEXT" 'state.pop("announce_hash", None)'
has "module writes the banner only on a change" "$MODULE_TEXT" "if read_text(cfg.announce) != candidate:"
has "module never fights a config.yaml that owns announcements" "$MODULE_TEXT" "def config_declares_announcements"
has "module keeps the banner path beside the config" "$MODULE_TEXT" '"the announcements path must sit in Gatus'
has "module derives the shared gate login path" "$MODULE_TEXT" "https://id.%s.piercloud.net/login"
has "module requires the site class" "$(cat "${WORK}/module.py")" "type must be one of: public, shared, private"
has "module cross-checks the class namespace" "$(cat "${WORK}/module.py")" "type public requires a <site>-<alias>.piercloud.site url"
lacks "no --max-redirs value other than 0" "$(cat "${WORK}/module.py")" '"--max-redirs", "10"'
# systemd hardening (rendered from the real functions)
render_gatus_puller_service >"${WORK}/puller.service"
render_gatus_puller_timer >"${WORK}/puller.timer"
for tooth in "NoNewPrivileges=yes" "ProtectSystem=strict" "ProtectHome=yes" "PrivateTmp=yes" \
             "CapabilityBoundingSet=" "ReadWritePaths=/etc/gatus /var/lib/piercloud" \
             "ExecStart=/usr/bin/flock -n -E 0 /var/lib/piercloud/gatus-pull.lock /usr/local/sbin/piercloud-gatus-pull.sh"; do
  has "service hardening: ${tooth}" "$(cat "${WORK}/puller.service")" "$tooth"
done
# ProtectSystem=strict makes /run read-only, so the lock must sit inside a
# ReadWritePaths entry or the first `systemctl start` fails on flock.
lock_path="$(sed -n 's|^ExecStart=/usr/bin/flock -n -E 0 \([^ ]*\) .*|\1|p' "${WORK}/puller.service")"
lock_dir="$(dirname "$lock_path")"
rw_paths="$(sed -n 's/^ReadWritePaths=//p' "${WORK}/puller.service")"
case " $rw_paths " in
  *" $lock_dir "*) ok "lock dir is writable under ProtectSystem=strict" ;;
  *) bad "lock dir ${lock_dir} is not in ReadWritePaths (${rw_paths})" ;;
esac
has "timer cadence 10 min" "$(cat "${WORK}/puller.timer")" "OnUnitInactiveSec=10min"
has "timer jitter" "$(cat "${WORK}/puller.timer")" "RandomizedDelaySec=2min"

# ---- stub curl + resolver + status/ntfy server ----------------------------
mkdir -p "${WORK}/bin" "${WORK}/stub"
cat >"${WORK}/bin/curl" <<'STUB_CURL'
#!/usr/bin/env bash
# PATH-stubbed curl for the puller harness: records argv, serves per-URL
# fixtures (.code/.body/.headers/.exit), prints the -w code.
set -u
dir="${STUB_CURL_DIR:?STUB_CURL_DIR unset}"
original=("$@")
body=""; headers=""; writefmt=""; url=""; hdr=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) body="$2"; shift 2 ;;
    -D) headers="$2"; shift 2 ;;
    -w) writefmt="$2"; shift 2 ;;
    -H) hdr="${hdr}${2}"$'\n'; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
key="$(printf '%s' "$url" | tr -c 'A-Za-z0-9' '_')"
printf '%s\n' "${original[@]}" >"${dir}/last-args.txt"
printf '%s\n' "${original[@]}" >"${dir}/args.${key}.txt"
if [ -n "$headers" ]; then
  if [ -f "${dir}/${key}.headers" ]; then cp "${dir}/${key}.headers" "$headers"; else : >"$headers"; fi
fi
if [ -f "${dir}/${key}.exit" ]; then exit "$(cat "${dir}/${key}.exit")"; fi
code="$(cat "${dir}/${key}.code" 2>/dev/null || printf 200)"
if [ -n "$body" ]; then
  if [ -f "${dir}/${key}.body" ]; then cp "${dir}/${key}.body" "$body"; else : >"$body"; fi
fi
[ -n "$writefmt" ] && printf '%s' "$code"
exit 0
STUB_CURL
chmod +x "${WORK}/bin/curl"

cat >"${WORK}/stub/sitecustomize.py" <<'STUB_DNS'
import os
import socket

_real = socket.getaddrinfo


def _fake(host, port, *args, **kwargs):
    if host in ("127.0.0.1", "localhost", "::1") or ":" in host or host.replace(".", "").isdigit():
        return _real(host, port, *args, **kwargs)
    ips = os.environ.get("STUB_RESOLVE_IPS", "93.184.216.34").split(",")
    if ips == ["FAIL"]:
        raise socket.gaierror(-2, "Name or service not known")
    out = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        out.append((family, socket.SOCK_STREAM, 6, "", (ip, port or 443)))
    return out


socket.getaddrinfo = _fake
STUB_DNS

cat >"${WORK}/status-server.py" <<'STUB_SERVER'
import http.server
import json
import os
import re
import sys

port_file, work = sys.argv[1], sys.argv[2]
fragment_file = os.path.join(work, "status.fragment")
mode_file = os.path.join(work, "status.mode")
notices = os.path.join(work, "notices.log")


def rows_from_fragment():
    path = ""
    try:
        with open(fragment_file, "r", encoding="utf-8") as handle:
            path = handle.read().strip()
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return []
    rows = []
    current = None
    for line in text.splitlines():
        match = re.match(r"^  - name: (.+)$", line)
        if match:
            current = {"name": match.group(1), "group": ""}
            rows.append(current)
            continue
        match = re.match(r"^    group: (.+)$", line)
        if match and current is not None:
            current["group"] = match.group(1)
    return rows


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the client stopped at its body cap (huge mode)

    def do_GET(self):
        if not self.path.startswith("/api/"):
            self._send(404, b"")
            return
        try:
            mode = open(mode_file, "r", encoding="utf-8").read().strip()
        except OSError:
            mode = "ok"
        if mode == "garbage":
            self._send(200, b"not json")
            return
        if mode == "empty":
            self._send(200, b"[]")
            return
        with open(os.path.join(work, "status.lastpath"), "w", encoding="utf-8") as handle:
            handle.write(self.path)
        rows = rows_from_fragment()
        if mode.startswith("drop:"):
            drop = mode.split(":", 1)[1]
            rows = [row for row in rows if row["name"] != drop]
        # heavy: Gatus's 50 results per endpoint (~90 KiB for these rows),
        # one result when the query pages them (pageSize=1, #299).
        # huge: over the 1 MiB statuses cap even at one result per endpoint.
        if mode in ("heavy", "huge"):
            one = "pageSize=1" in self.path
            pad = "x" * (1100000 if mode == "huge" else 1000)
            for row in rows:
                row["results"] = [{"success": True, "pad": pad}] * (1 if one else 50)
        self._send(200, json.dumps(rows).encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        with open(notices, "ab") as handle:
            handle.write(("Title: %s\nAuth: %s\n\n" % (
                self.headers.get("Title", ""),
                "yes" if self.headers.get("Authorization") else "no",
            )).encode("utf-8"))
            handle.write(body + b"\n---\n")
        # ntfy.code: the answer ntfy gives (default 200); a refused push is
        # still logged above as an attempt.
        try:
            code = int(open(os.path.join(work, "ntfy.code"), "r", encoding="utf-8").read().strip())
        except (OSError, ValueError):
            code = 200
        self._send(code, b"")


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as handle:
    handle.write(str(server.server_address[1]))
server.serve_forever()
STUB_SERVER
python3 "${WORK}/status-server.py" "${WORK}/port.txt" "${WORK}" &
SERVER_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "${WORK}/port.txt" ] && break; sleep 0.2; done
PORT="$(cat "${WORK}/port.txt")"
[ -n "$PORT" ] || { printf 'FAIL status stub did not start\n'; exit 1; }

export STUB_RESOLVE_IPS=93.184.216.34
export PATH="${WORK}/bin:${PATH}"

# ---- case helpers ----------------------------------------------------------
CASE=""
new_case() {
  CASE="${WORK}/case-$1"
  rm -rf "$CASE"
  mkdir -p "$CASE/curl"
  FRAGMENT="$CASE/tenant-endpoints.yaml"
  ANNOUNCE="$CASE/announcements.yaml"
  STATE="$CASE/gatus-pull.state"
  CONFIG="$CASE/config.yaml"
  printf 'endpoints:\n' >"$CONFIG"
  {
    printf 'GATUS_PULL_ALIAS=pier\n'
    printf 'GATUS_PULL_ROLE=operator\n'
    # The bound slice (owner ruling 2026-12-18): every case below is an anchor
    # whose slice is explicitly bound to it unless it says otherwise, so the
    # golden bytes and every red-rule case keep meaning what they meant. The
    # scope cases at the end clear or move this line.
    printf 'GATUS_PULL_BOUND_SLICE=pier\n'
    printf 'GATUS_PULL_TENANT_URL=file://%s/tenant.json\n' "$CASE"
    printf 'GATUS_PULL_PLATFORM_URL=file://%s/platform.json\n' "$CASE"
    printf 'GATUS_PULL_FRAGMENT=%s\n' "$FRAGMENT"
    printf 'GATUS_PULL_ANNOUNCE=%s\n' "$ANNOUNCE"
    printf 'GATUS_PULL_CONFIG=%s\n' "$CONFIG"
    printf 'GATUS_PULL_STATE=%s\n' "$STATE"
    printf 'GATUS_PULL_STATUS_URL=http://127.0.0.1:%s/api/v1/endpoints/statuses\n' "$PORT"
    printf 'GATUS_PULL_NTFY_URL=http://127.0.0.1:%s\n' "$PORT"
    printf 'GATUS_PULL_ACCEPT_TIMEOUT=2\n'
    printf 'GATUS_PULL_ACCEPT_INTERVAL=1\n'
  } >"$CASE/env"
  python3 "${HARNESS_DIR}/fixtures.py" platform disabled-optout >"$CASE/platform.json"
  printf '%s\n' "$FRAGMENT" >"${WORK}/status.fragment"
  printf 'ok\n' >"${WORK}/status.mode"
  rm -f "${WORK}/notices.log"
}
set_https_urls() {
  {
    printf 'GATUS_PULL_TENANT_URL=https://meta-pier.piercloud.site/.well-known/pc-status.json\n'
    printf 'GATUS_PULL_PLATFORM_URL=https://platform.piercloud.net/.well-known/pc-status.json\n'
  } >>"$CASE/env"
}
set_topic() {
  printf 'NTFY_TOPIC=pc-test\n' >>"$CASE/env"
  [ -n "${1:-}" ] && printf 'NTFY_TOKEN=%s\n' "$1" >>"$CASE/env"
  return 0
}
stub_key() { printf '%s' "$1" | tr -c 'A-Za-z0-9' '_'; }
stub_fixture() { # $1 url, $2 kind (code|body|headers|exit), stdin = value
  local key; key="$(stub_key "$1")"
  cat >"$CASE/curl/${key}.$2"
}
seed() { ( cd "$CASE" && GATUS_PULLER_ENV_FILE="$CASE/env" PYTHONPATH="${WORK}/stub" bash "${WORK}/pull.sh" --seed >"$CASE/seed.out" 2>"$CASE/seed.err" ); }
pull() { ( cd "$CASE" && GATUS_PULLER_ENV_FILE="$CASE/env" PYTHONPATH="${WORK}/stub" STUB_CURL_DIR="$CASE/curl" bash "${WORK}/pull.sh" "$@" >"$CASE/stdout.log" 2>"$CASE/stderr.log" ); }
pull_rc() { local rc=0; pull "$@" || rc=$?; printf '%s' "$rc"; }
seed_once() { seed || true; }
notices() { cat "${WORK}/notices.log" 2>/dev/null || true; }
state_field() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2],{}).get(sys.argv[3],""))' "$STATE" "$1" "$2"; }

# ---- (b) exact golden fragment + redirect policy + atomicity ---------------
new_case golden
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform valid >"$CASE/platform.json"
set_topic
seed_once
rc="$(pull_rc)"
is "valid manifests: pull exits 0" "0" "$rc"
if cmp -s "$FRAGMENT" "$GOLDEN"; then ok "valid manifests: exact golden fragment bytes"; else bad "valid manifests: fragment differs from the golden"; diff -u "$GOLDEN" "$FRAGMENT" | head -20 || true; fi
is "valid manifests: row count" "6" "$(grep -c '^  - name:' "$FRAGMENT")"
is "every rendered row carries ignore-redirect" \
  "$(grep -c '^  - name:' "$FRAGMENT")" "$(grep -c '^      ignore-redirect: true$' "$FRAGMENT")"
has "golden carries the seeded platform row" "$(cat "$FRAGMENT")" "  - name: platform"
has "golden carries the slice row" "$(cat "$FRAGMENT")" "  - name: your piercloud"
has "golden carries the private gate row" "$(cat "$FRAGMENT")" "  - name: private (gate)"
# The name the tenant opens, graded against PUBLIC roots (lane cert-gatus-row,
# 2026-12-21). On 2026-12-20 this row would have been the only red one on pier's
# page: `your piercloud` answered 200 from Cloudflare's edge for six hours while
# home.pier was served by the slice's own CA, which a stock trust store refuses
# ("unable to get local issuer certificate", curl's ssl_verify_result=20).
has "the name the tenant opens is graded" "$(cat "$FRAGMENT")" "  - name: your piercloud (public chain)"
has "it probes home.<alias>, not the edge landing" "$(cat "$FRAGMENT")" "    url: https://home.pier.piercloud.net/"
has "it grades the 302 itself and never follows it" "$(cat "$FRAGMENT")" '      - "[STATUS] == 302"'
has "a redirect ALONE is not a pass: the body must be the slice's own authorize URL" \
  "$(cat "$FRAGMENT")" '      - "[BODY] == pat(*id.pier.piercloud.net/authorize*)"'
case "$(cat "$FRAGMENT")" in
  *insecure*) bad "no row disables TLS verification (the public roots are the grade)" ;;
  *) ok "no row disables TLS verification (the public roots are the grade)" ;;
esac
has "golden carries the platform host row" "$(cat "$FRAGMENT")" "  - name: host-01"
has "golden carries the tenant row" "$(cat "$FRAGMENT")" "  - name: blog"
has "golden carries the alias group" "$(cat "$FRAGMENT")" "    group: pier"
has "golden carries the platform group" "$(cat "$FRAGMENT")" "    group: platform"
case "$(cat "$FRAGMENT")" in
  *"shared (gate)"*) bad "no shared-gate row is seeded (no install-time signal)" ;;
  *) ok "no shared-gate row is seeded (no install-time signal)" ;;
esac
# Alert classes (D5): class 5 (night-emergency bridge) on platform/slice/gate
# rows, class 4 (native ntfy, priority 4, no resolve) on public tenant rows.
row_block() { awk -v n="$1" '$0 == "  - name: " n { f=1 } f && /^  - name: / && $0 != "  - name: " n { exit } f { print }' "$FRAGMENT"; }
# A per-row ABSENCE tooth is only evidence when the row is there to be read
# (lens 292 r1 functional F1: an alerting revert makes the grammar refuse the
# row, the fragment is held at the seed, and a bare `lacks` on an empty block
# passes on nothing). This asserts presence first, then the absence.
has_row() { # $1 label, $2 row name, $3 needle - the mirror of lacks_row
  local block; block="$(row_block "$2")"
  case "$block" in
    "  - name: $2"*) ;;
    *) bad "$1 (no '$2' row in the fragment: the presence would be vacuous)"; return ;;
  esac
  case "$block" in *"$3"*) ok "$1" ;; *) bad "$1 (missing: $3)" ;; esac
}
lacks_row() { # $1 label, $2 row name, $3 needle
  local block; block="$(row_block "$2")"
  case "$block" in
    "  - name: $2"*) ;;
    *) bad "$1 (no '$2' row in the fragment: the absence would be vacuous)"; return ;;
  esac
  case "$block" in *"$3"*) bad "$1 (unexpected: $3)" ;; *) ok "$1" ;; esac
}
has "class 4: tenant row uses native ntfy" "$(row_block blog)" "- type: ntfy"
lacks "class 4: tenant row carries no resolve bridge" "$(row_block blog)" "send-on-resolved"
has "class 4: tenant row pins priority 4" "$(row_block blog)" "priority: 4"
has "class 5: gate row uses the ntfy-JSON bridge" "$(row_block 'private (gate)')" "- type: custom"
has "class 5: gate row resolves at priority 3" "$(row_block 'private (gate)')" 'RESOLVED: "3"'
has "class 5: slice row uses the ntfy-JSON bridge" "$(row_block 'your piercloud')" "- type: custom"
is "valid manifests: no notices" "" "$(notices)"
[ -f "${FRAGMENT}.last-good" ] && ok "last-good sibling exists" || bad "last-good sibling missing"
if cmp -s "${FRAGMENT}.last-good" "$GOLDEN"; then bad "last-good is not the accepted candidate"; else ok "last-good is not the accepted candidate"; fi
if ls "$CASE"/.gatus-fragment-* >/dev/null 2>&1; then bad "atomic write left a temp file"; else ok "atomic write left no temp file"; fi
mtime_before="$(stat -c %Y "$FRAGMENT")"
sleep 1
rc="$(pull_rc)"
is "identical bytes: second pull exits 0" "0" "$rc"
has "identical bytes: no-op logged" "$(cat "$CASE/stderr.log")" "fragment unchanged (identical bytes)"
is "identical bytes: fragment mtime unchanged" "$mtime_before" "$(stat -c %Y "$FRAGMENT")"
rc="$(pull_rc --state)"
is "--state exits 0" "0" "$rc"
has "--state prints the rendered hash" "$(cat "$CASE/stdout.log")$(cat "$CASE/stderr.log")" "rendered_hash=sha256:"
has "--state prints last_success" "$(cat "$CASE/stdout.log")$(cat "$CASE/stderr.log")" "last_success"

# ---- (c) tenant validation red rules --------------------------------------
TENANT_RED="http-scheme port userinfo foreign-suffix ip-literal dollar control-char space quote backslash query fragment oversize-url too-many reserved-platform reserved-home reserved-slice reserved-host duplicate uppercase-name non-bool-alerts bad-version wrong-tenant future-generated-at future-generated-at-2122 bad-generated-at empty-list disabled-with-entries unknown-top-field unknown-entry-field endpoint-not-object endpoints-not-list file-scheme nested-three-labels deep-public missing-type bad-type-value bad-type-case bad-type-bool bad-type-object bad-type-list leading-hyphen-public leading-hyphen-private public-nested private-flat"
for rule in $TENANT_RED; do
  new_case "red-${rule}"
  python3 "${HARNESS_DIR}/fixtures.py" tenant "$rule" >"$CASE/tenant.json"
  seed_once
  cp "$FRAGMENT" "$CASE/before.yaml"
  rc="$(pull_rc)"
  label="tenant red rule: ${rule}"
  if [ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" \
     && grep -q "tenant manifest failure" "$CASE/stderr.log"; then
    ok "$label"
  else
    bad "$label (rc=$rc; fail-closed proof missing)"
  fi
done

# oversize raw body (over 64 KiB) is a fetch failure, not a parse
new_case red-oversize-body
python3 - "$CASE/tenant.json" <<'PY'
import json
import sys
doc = {"version": 1, "generated_at": "2026-10-12T07:00:00Z", "tenant": "pier",
       "note": "x" * 70000,
       "endpoints": [{"name": "blog", "url": "https://blog-pier.piercloud.site"}]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" && grep -q "over 65536 bytes" "$CASE/stderr.log" \
  && ok "tenant red rule: oversize-body" || bad "tenant red rule: oversize-body"

# The future-stamp refusal names the stamp and the lead (#331, the 2026-12-19
# page): "generated_at is in the future" is the same sentence at six seconds and
# at ninety-six years, and the page that reached the operator carried no number
# at all while the producer's clock read 2122. The sentence is the diagnosis, so
# it is pinned: the stamp as the producer wrote it, the lead in one readable
# unit, and the allowance it crossed.
new_case red-future-generated-at-names-the-stamp
python3 "${HARNESS_DIR}/fixtures.py" tenant future-generated-at-2122 >"$CASE/tenant.json"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" \
  && ok "future stamp: refused fail-closed (last-known-good held)" \
  || bad "future stamp: refused fail-closed (rc=$rc)"
has "future stamp: the refusal names the stamp itself" "$(cat "$CASE/stderr.log")" \
  "generated_at is in the future: 2122-02-10T03:00:00Z leads this clock by "
has "future stamp: the refusal names the allowance" "$(cat "$CASE/stderr.log")" \
  "past the 300s allowance"
has "future stamp: the refusal says whose clock is wrong" "$(cat "$CASE/stderr.log")" \
  "the producer's clock is wrong, not the document"

# The allowance itself, pinned from both sides against the run's own clock (a
# fixture cannot carry "six minutes ahead of whenever this runs"). Inside it a
# fast clock is not a document fault; past it the document is refused, and the
# boundary is what makes the sentence above checkable rather than decorative.
new_case future-within-allowance
python3 - "$CASE/tenant.json" <<'PY'
import datetime
import json
import sys
now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=60)
doc = {"version": 1, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "tenant": "pier",
       "note": "a clock one minute fast",
       "endpoints": [{"name": "blog", "url": "https://blog-pier.piercloud.site", "alerts": True, "type": "public"}]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
seed_once
rc="$(pull_rc)"
is "allowance: a stamp 60 s ahead is accepted" "0" "$rc"
lacks "allowance: 60 s ahead counts no failure" "$(cat "$CASE/stderr.log")" "tenant manifest failure"

new_case future-past-allowance
python3 - "$CASE/tenant.json" <<'PY'
import datetime
import json
import sys
now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=5400)
doc = {"version": 1, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "tenant": "pier",
       "note": "a clock ninety minutes fast",
       "endpoints": [{"name": "blog", "url": "https://blog-pier.piercloud.site", "alerts": True, "type": "public"}]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" \
  && ok "allowance: a stamp 90 min ahead is refused, fail-closed" \
  || bad "allowance: a stamp 90 min ahead is refused (rc=$rc)"
has "allowance: 90 min ahead reads as 1h" "$(cat "$CASE/stderr.log")" "leads this clock by 1h "

new_case future-days-ahead
python3 - "$CASE/tenant.json" <<'PY'
import datetime
import json
import sys
# Three and a half days, not three: the lead is measured against the run's own
# clock, so an exact unit boundary would read as the unit below it (259199 s is
# "2d (259199s)"). Every fixture here stays inside its unit on purpose.
now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3, hours=12)
doc = {"version": 1, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "tenant": "pier",
       "note": "a clock three and a half days fast",
       "endpoints": [{"name": "blog", "url": "https://blog-pier.piercloud.site", "alerts": True, "type": "public"}]}
open(sys.argv[1], "w").write(json.dumps(doc))
PY
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" \
  && ok "allowance: a stamp 3 days ahead is refused, fail-closed" \
  || bad "allowance: a stamp 3 days ahead is refused (rc=$rc)"
has "allowance: 3 days ahead reads as 3d" "$(cat "$CASE/stderr.log")" "leads this clock by 3d "

# SSRF resolution guard: an allowlisted host resolving to a private address
new_case red-private-resolution
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc=0; STUB_RESOLVE_IPS=10.0.0.5 pull || rc=$?
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" && grep -q "non-public address" "$CASE/stderr.log" \
  && ok "tenant red rule: private resolution" || bad "tenant red rule: private resolution"
new_case red-loopback-resolution
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc=0; STUB_RESOLVE_IPS=127.0.0.1 pull || rc=$?
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" && grep -q "non-public address" "$CASE/stderr.log" \
  && ok "tenant red rule: loopback resolution" || bad "tenant red rule: loopback resolution"
new_case red-unresolvable
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc=0; STUB_RESOLVE_IPS=FAIL pull || rc=$?
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" && grep -q "does not resolve" "$CASE/stderr.log" \
  && ok "tenant red rule: unresolvable host" || bad "tenant red rule: unresolvable host"

# valid opt-out: disabled: true with an empty list writes no tenant rows
new_case optout
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" && ok "disabled: true opt-out is accepted (no rows)" \
  || bad "disabled: true opt-out is accepted (no rows)"
lacks "opt-out did not emit a tenant failure" "$(cat "$CASE/stderr.log")" "tenant manifest failure"

# valid allowlist shapes: the anchor name is inside the tenant allowlist and
# is exempt from the D13 class cross-check (infrastructure, not a site). Post-
# D13 such an entry renders NO app-health row (only `type: public` does).
new_case allow-anchor
python3 "${HARNESS_DIR}/fixtures.py" tenant anchor-name >"$CASE/tenant.json"
seed_once
rc="$(pull_rc)"
is "tenant allowlist accepts the anchor-01 host (class-exempt)" "0" "$rc"
lacks "anchor-host entry renders no app-health row" "$(cat "$FRAGMENT")" "anchor-01-pier.piercloud.net"
lacks "anchor-host entry renders no row name" "$(cat "$FRAGMENT")" "name: blog"

# D13: a `type: shared` entry derives the shared gate row (class 5, pinned
# strict login path) and renders NO per-site app-health row — an anonymous
# probe cannot see inside a gate (D4).
new_case shared-gate
python3 "${HARNESS_DIR}/fixtures.py" tenant shared-nested >"$CASE/tenant.json"
set_topic
seed_once
rc="$(pull_rc)"
is "shared gate: pull exits 0" "0" "$rc"
has "shared gate: derived row rendered" "$(cat "$FRAGMENT")" "  - name: shared (gate)"
has "shared gate: pinned strict login path" "$(cat "$FRAGMENT")" "url: https://id.pier.piercloud.net/login"
has "shared gate: group is the tenant alias" "$(row_block 'shared (gate)')" "    group: pier"
has "shared gate: class 5 ntfy-JSON bridge" "$(row_block 'shared (gate)')" "- type: custom"
has "shared gate: resolves at priority 3" "$(row_block 'shared (gate)')" 'RESOLVED: "3"'
lacks "shared entry: no app-health row rendered" "$(cat "$FRAGMENT")" "name: fantasy"
lacks "shared entry: no app-health row url rendered" "$(cat "$FRAGMENT")" "fantasy.pier.piercloud.net"

# D13: two shared entries derive exactly one `shared (gate)` row (and no rows).
new_case two-shared
python3 "${HARNESS_DIR}/fixtures.py" tenant two-shared >"$CASE/tenant.json"
seed_once
rc="$(pull_rc)"
is "two shared: pull exits 0" "0" "$rc"
is "two shared: exactly one derived gate row" "1" "$(grep -c '^  - name: shared (gate)$' "$FRAGMENT")"
lacks "two shared: no app-health row (aaa)" "$(cat "$FRAGMENT")" "name: aaa"
lacks "two shared: no app-health row (bbb)" "$(cat "$FRAGMENT")" "name: bbb"

# D13: a disabled shared entry derives nothing and renders no row.
new_case disabled-shared
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-shared >"$CASE/tenant.json"
seed_once
rc="$(pull_rc)"
is "disabled shared: pull exits 0" "0" "$rc"
lacks "disabled shared: no derived gate row" "$(cat "$FRAGMENT")" "shared (gate)"
lacks "disabled shared: no app-health row" "$(cat "$FRAGMENT")" "old-shared"

# D13: a private entry renders no app-health row (the seeded gate row is it).
new_case private-entry
python3 "${HARNESS_DIR}/fixtures.py" tenant private-nested >"$CASE/tenant.json"
seed_once
rc="$(pull_rc)"
is "private entry: pull exits 0" "0" "$rc"
lacks "private entry: no app-health row" "$(cat "$FRAGMENT")" "name: secret"
lacks "private entry: no shared gate derivation" "$(cat "$FRAGMENT")" "shared (gate)"

# the derived row disappears with the last shared entry (D7 notice names it)
new_case shared-gate-removal
python3 "${HARNESS_DIR}/fixtures.py" tenant shared-nested >"$CASE/tenant.json"
set_topic
seed_once
pull_rc >/dev/null
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
rm -f "${WORK}/notices.log"
rc="$(pull_rc)"
is "shared gate removal: pull exits 0" "0" "$rc"
lacks "shared gate removal: row is gone" "$(cat "$FRAGMENT")" "shared (gate)"
has "shared gate removal: notice names the derived row" "$(notices)" "shared (gate)"
is "shared gate removal: last_tenant_names drops it" '["blog"]' "$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])).get("last_tenant_names")))' "$STATE")"

# a disabled entry (D3 removal bookkeeping) is accepted and renders no row
new_case disabled-entry
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-entry >"$CASE/tenant.json"
seed_once
rc="$(pull_rc)"
if [ "$rc" = "0" ] && ! grep -q 'old-site' "$FRAGMENT"; then
  ok "disabled entry: accepted (carries its class), renders no row"
else
  bad "disabled entry: accepted (carries its class), renders no row (rc=$rc)"
fi

# ---- (d) platform schema ---------------------------------------------------
PLATFORM_RED="alerts-field foreign-host wrong-path name-url-mismatch bad-name platform-name-mismatch too-many two-platform-rows edge-nonbool edge-disabled-conflict"
for rule in $PLATFORM_RED; do
  new_case "pred-${rule}"
  python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
  python3 "${HARNESS_DIR}/fixtures.py" platform "$rule" >"$CASE/platform.json"
  seed_once
  cp "$FRAGMENT" "$CASE/before.yaml"
  rc="$(pull_rc)"
  if [ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" \
     && grep -q "platform manifest failure" "$CASE/stderr.log"; then
    ok "platform red rule: ${rule}"
  else
    bad "platform red rule: ${rule} (rc=$rc; fail-closed proof missing)"
  fi
done
new_case platform-hosts-only
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform hosts-only >"$CASE/platform.json"
seed_once
rc="$(pull_rc)"
[ "$rc" = "0" ] && grep -q 'name: host-02' "$FRAGMENT" \
  && grep -q 'url: https://platform.piercloud.net/healthz' "$FRAGMENT" \
  && ok "platform hosts-only keeps the seeded platform row + adds the host" \
  || bad "platform hosts-only keeps the seeded platform row + adds the host"
new_case platform-optout
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform disabled-optout >"$CASE/platform.json"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
[ "$rc" = "0" ] && cmp -s "$FRAGMENT" "$CASE/before.yaml" && ok "platform disabled opt-out is accepted" \
  || bad "platform disabled opt-out is accepted"

# D13: the platform's `edge: true` derives the `public edge` row. Since the
# 2026-11-23 re-ruling it grades Cloudflare's own Statuspage CDN/Cache
# component, every 300 s, and is MONITOR-ONLY ON EVERY ANCHOR — the operator
# anchor included, because nobody on our side can act on a Cloudflare
# incident and `platform` keeps paging the operator for host-down.
new_case platform-edge
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform edge >"$CASE/platform.json"
set_topic
seed_once
rc="$(pull_rc)"
is "platform edge: pull exits 0" "0" "$rc"
has "platform edge: row rendered" "$(cat "$FRAGMENT")" "  - name: public edge"
has "platform edge: pinned target is the Statuspage component" "$(row_block 'public edge')" "url: https://www.cloudflarestatus.com/api/v2/components/5wnz34mhfhrk.json"
lacks "platform edge: the row no longer probes our own edge" "$(row_block 'public edge')" "piercloud.site"
has "platform edge: platform group" "$(row_block 'public edge')" "    group: platform"
has "platform edge: 300 s cadence" "$(row_block 'public edge')" "    interval: 300s"
has "platform edge: status condition" "$(row_block 'public edge')" '      - "[STATUS] == 200"'
has "platform edge: body condition on the component" "$(row_block 'public edge')" '      - "[BODY].component.status == any(operational, under_maintenance, degraded_performance)"'
has "platform edge: a degraded component keeps the row green (the banner carries the severity)" "$(row_block 'public edge')" 'any(operational, under_maintenance, degraded_performance)'
lacks_row "platform edge: a real outage is not accepted as up" "public edge" 'degraded_performance, partial_outage'
has "platform edge: body condition pins the component identity" "$(row_block 'public edge')" '      - "[BODY].component.id == 5wnz34mhfhrk"'
has "platform edge: 200 alone is not enough" "$(row_block 'public edge')" '[BODY].component.status'
has "platform edge: redirects not followed" "$(row_block 'public edge')" "      ignore-redirect: true"
lacks_row "platform edge: monitor-only on the operator anchor (no alert stanza)" "public edge" "alerts:"
lacks_row "platform edge: never pages through the class-5 bridge" "public edge" "- type: custom"
lacks_row "platform edge: never pages through the class-4 provider" "public edge" "- type: ntfy"
is "platform edge: the fragment still carries the platform row" "1" "$(grep -c '^  - name: platform$' "$FRAGMENT" || true)"

new_case platform-edge-tenant-role
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform edge >"$CASE/platform.json"
set_topic
sed -i 's/^GATUS_PULL_ROLE=operator$/GATUS_PULL_ROLE=tenant/' "$CASE/env"
seed_once
rc="$(pull_rc)"
is "platform edge (tenant role): pull exits 0" "0" "$rc"
has "platform edge (tenant role): row stays monitor-only" "$(cat "$FRAGMENT")" "  - name: public edge"
lacks_row "platform edge (tenant role): no alert stanza" "public edge" "alerts:"
has "platform edge (tenant role): same Statuspage target" "$(row_block 'public edge')" "5wnz34mhfhrk"

new_case platform-edge-false
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform edge-false >"$CASE/platform.json"
seed_once
rc="$(pull_rc)"
if [ "$rc" = "0" ] && ! grep -q 'public edge' "$FRAGMENT"; then
  ok "platform edge-false: no row rendered"
else
  bad "platform edge-false: no row rendered (rc=$rc)"
fi

# ---- (e) 404 not-published vs the 5xx ladder -------------------------------
new_case not-published
set_https_urls
set_topic
stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" code <<<"404"
stub_fixture "https://platform.piercloud.net/.well-known/pc-status.json" code <<<"404"
seed_once
rc="$(pull_rc)"; rc2="$(pull_rc)"
is "404: pull exits 0" "0" "$rc"
is "404: second pull exits 0" "0" "$rc2"
is "404: tenant failure counter stays 0" "0" "$(state_field tenant failures)"
is "404: platform failure counter stays 0" "0" "$(state_field platform failures)"
is "404: no notice pushed" "" "$(notices)"
has "404: logged as not-published" "$(cat "$CASE/stderr.log")" "not published"

new_case ladder
set_https_urls
set_topic "tk_supersecret"
stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" code <<<"500"
stub_fixture "https://platform.piercloud.net/.well-known/pc-status.json" code <<<"404"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
pull_rc >/dev/null
is "ladder: failure 1 counted" "1" "$(state_field tenant failures)"
is "ladder: no notice after 1 failure" "" "$(notices)"
pull_rc >/dev/null
is "ladder: failure 2 counted" "2" "$(state_field tenant failures)"
is "ladder: no notice after 2 failures" "" "$(notices)"
pull_rc >/dev/null
is "ladder: failure 3 counted" "3" "$(state_field tenant failures)"
has "ladder: one notice at the third failure" "$(notices)" "failing"
has "ladder: notice names the channel" "$(notices)" "tenant manifest"
has "ladder: token was sent to the ntfy endpoint" "$(notices)" "Auth: yes"
lacks "ladder: token never logged (stdout)" "$(cat "$CASE/stdout.log")" "tk_supersecret"
lacks "ladder: token never logged (stderr)" "$(cat "$CASE/stderr.log")" "tk_supersecret"
cmp -s "$FRAGMENT" "$CASE/before.yaml" && ok "ladder: rows stay last-known-good" || bad "ladder: rows stay last-known-good"
stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" code <<<"200"
python3 "${HARNESS_DIR}/fixtures.py" tenant valid | stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" body
pull_rc >/dev/null
is "ladder: recovery resets the counter" "0" "$(state_field tenant failures)"
has "ladder: recovery notice pushed" "$(notices)" "recovered"

# ---- (f) ETag / If-None-Match / 304 ---------------------------------------
new_case etag
set_https_urls
stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" code <<<"200"
python3 "${HARNESS_DIR}/fixtures.py" tenant valid | stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" body
printf 'ETag: "abc"\n' | stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" headers
stub_fixture "https://platform.piercloud.net/.well-known/pc-status.json" code <<<"404"
seed_once
rc="$(pull_rc)"
is "etag: first pull exits 0" "0" "$rc"
has "etag: state stores the ETag" "$(cat "$STATE")" 'abc'
tenant_key="$(stub_key "https://meta-pier.piercloud.site/.well-known/pc-status.json")"
has "etag: first request carries the pinned curl flags" "$(cat "$CASE/curl/args.${tenant_key}.txt")" "--proto"
has "etag: first request uses =https proto" "$(cat "$CASE/curl/args.${tenant_key}.txt")" "=https"
has "etag: first request forbids redirects" "$(cat "$CASE/curl/args.${tenant_key}.txt")" "--max-redirs"
has "etag: first request caps time" "$(cat "$CASE/curl/args.${tenant_key}.txt")" "--max-time"
has "etag: first request caps size" "$(cat "$CASE/curl/args.${tenant_key}.txt")" "--max-filesize"
has "etag: first request pins speed-limit" "$(cat "$CASE/curl/args.${tenant_key}.txt")" "--speed-limit"
stub_fixture "https://meta-pier.piercloud.site/.well-known/pc-status.json" code <<<"304"
mtime_before="$(stat -c %Y "$FRAGMENT")"
sleep 1
rc="$(pull_rc)"
is "etag: 304 pull exits 0" "0" "$rc"
has "etag: 304 sends If-None-Match" "$(cat "$CASE/curl/args.${tenant_key}.txt")" 'If-None-Match: "abc"'
has "etag: 304 is a no-op" "$(cat "$CASE/stderr.log")" "fragment unchanged (identical bytes)"
is "etag: 304 keeps the fragment bytes" "$mtime_before" "$(stat -c %Y "$FRAGMENT")"

# ---- (g) acceptance mismatch -> .last-good restore -------------------------
new_case accept
python3 "${HARNESS_DIR}/fixtures.py" tenant valid-two >"$CASE/tenant.json"
set_topic
seed_once
rc="$(pull_rc)"
is "accept: initial pull exits 0" "0" "$rc"
cp "$FRAGMENT" "$CASE/accepted.yaml"
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
printf 'drop:blog\n' >"${WORK}/status.mode"
rc="$(pull_rc)"
is "accept: rejected candidate exits 1" "1" "$rc"
cmp -s "$FRAGMENT" "$CASE/accepted.yaml" && ok "accept: fragment restored to last-good" || bad "accept: fragment restored to last-good"
cmp -s "${FRAGMENT}.last-good" "$CASE/accepted.yaml" && ok "accept: .last-good holds the accepted fragment" || bad "accept: .last-good holds the accepted fragment"
has "accept: rejection notice pushed" "$(notices)" "candidate rejected"
is "accept: rejected entries are not committed" "2" "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["tenant"]["entries"]))' "$STATE")"
printf 'ok\n' >"${WORK}/status.mode"

# ---- (g1) #299: the statuses acceptance pages results and has its own cap --
new_case heavy
python3 "${HARNESS_DIR}/fixtures.py" tenant valid-two >"$CASE/tenant.json"
set_topic
seed_once
printf 'heavy\n' >"${WORK}/status.mode"
rc="$(pull_rc)"
is "heavy statuses: the candidate is accepted" "0" "$rc"
has "heavy statuses: acceptance asks for one result per endpoint" "$(cat "${WORK}/status.lastpath")" "page=1&pageSize=1"
is "heavy statuses: no rejection notice" "" "$(notices)"
# The tooth: the same heavy body without the query is over 64 KiB, so the
# pre-#299 code (manifest cap, no query) rejected it.
heavy_full="$(python3 -c 'import sys, urllib.request; print(len(urllib.request.urlopen("http://127.0.0.1:%s/api/v1/endpoints/statuses" % sys.argv[1]).read()))' "$PORT")"
[ "$heavy_full" -gt 65536 ] && ok "heavy statuses: the unpaged body is over the 64 KiB manifest cap ($heavy_full B)" || bad "heavy statuses: the unpaged body is over the 64 KiB manifest cap ($heavy_full B)"
new_case huge
python3 "${HARNESS_DIR}/fixtures.py" tenant valid-two >"$CASE/tenant.json"
set_topic
seed_once
pull_rc >/dev/null
cp "$FRAGMENT" "$CASE/accepted.yaml"
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
printf 'huge\n' >"${WORK}/status.mode"
rc="$(pull_rc)"
is "huge statuses: rejected candidate exits 1" "1" "$rc"
has "huge statuses: the page names the real reason" "$(notices)" "statuses body over 1048576 bytes"
is "huge statuses: one rejection page" "1" "$(notices | grep -c 'candidate rejected')"
rc="$(pull_rc)"
is "huge statuses: the same candidate rejected again exits 1" "1" "$rc"
is "huge statuses: the same candidate is not re-paged" "1" "$(notices | grep -c 'candidate rejected')"
has "huge statuses: the repeat is logged" "$(cat "$CASE/stderr.log")" "rejected again (already paged)"
printf 'drop:blog\n' >"${WORK}/status.mode"
rc="$(pull_rc)"
is "huge statuses: a different reason for the same candidate stays one incident" "1" "$(notices | grep -c 'candidate rejected')"
printf 'ok\n' >"${WORK}/status.mode"
rc="$(pull_rc)"
is "huge statuses: the candidate accepted later exits 0" "0" "$rc"
has "huge statuses: the acceptance resolves the incident" "$(notices)" "candidate accepted again"
is "huge statuses: the resolved incident clears rejected_hash" "" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rejected_hash",""))' "$STATE")"
printf 'ok\n' >"${WORK}/status.mode"
# #299 review F1: a refused page (429) is not delivered, so it is retried.
new_case refused
python3 "${HARNESS_DIR}/fixtures.py" tenant valid-two >"$CASE/tenant.json"
set_topic
seed_once
pull_rc >/dev/null
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
printf 'huge\n' >"${WORK}/status.mode"
printf '429\n' >"${WORK}/ntfy.code"
pull_rc >/dev/null
is "refused page: the 429 attempt is made" "1" "$(notices | grep -c 'candidate rejected')"
is "refused page: a refused page records no delivery" "" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rejected_hash",""))' "$STATE")"
has "refused page: the refusal is logged" "$(cat "$CASE/stderr.log")" "ntfy push refused: HTTP 429"
rm -f "${WORK}/ntfy.code"
pull_rc >/dev/null
is "refused page: the next run retries and delivers" "2" "$(notices | grep -c 'candidate rejected')"
pull_rc >/dev/null
is "refused page: a delivered page is not repeated" "2" "$(notices | grep -c 'candidate rejected')"
# #299 review F2: the candidate withdrawn (manifests back to the accepted
# render) ends the incident on the identical-bytes path; the same candidate
# offered again later is a new incident and pages again.
printf 'ok\n' >"${WORK}/status.mode"
python3 "${HARNESS_DIR}/fixtures.py" tenant valid-two >"$CASE/tenant.json"
rc="$(pull_rc)"
is "withdrawn: the accepted render exits 0" "0" "$rc"
has "withdrawn: the identical-bytes path resolves the incident" "$(notices)" "rejection resolved"
is "withdrawn: rejected_hash is cleared" "" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rejected_hash",""))' "$STATE")"
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
printf 'huge\n' >"${WORK}/status.mode"
pull_rc >/dev/null
is "withdrawn: the same candidate offered again pages again" "3" "$(notices | grep -c 'candidate rejected')"
printf 'ok\n' >"${WORK}/status.mode"

# ---- (g2) crash window: an unaccepted in-place candidate is re-gated -------
new_case crash
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
set_topic
seed_once
pull_rc >/dev/null
cp "$FRAGMENT" "$CASE/accepted.yaml"
# Simulate a kill between the write and the acceptance commit: the fragment
# bytes are the fresh candidate, the state never recorded them as accepted.
python3 - "$STATE" <<'PY'
import json
import sys
state = json.load(open(sys.argv[1]))
state.pop("rendered_hash", None)
open(sys.argv[1], "w").write(json.dumps(state))
PY
printf 'drop:blog\n' >"${WORK}/status.mode"
rc="$(pull_rc)"
is "crash window: unaccepted no-op candidate exits 1" "1" "$rc"
has "crash window: re-acceptance rejects and notices" "$(notices)" "candidate rejected"
has "crash window: no-op was re-gated, not adopted" "$(cat "$CASE/stderr.log")" "fragment unchanged but not yet accepted"
printf 'ok\n' >"${WORK}/status.mode"

# ---- (h) removal notice ----------------------------------------------------
new_case removal
python3 "${HARNESS_DIR}/fixtures.py" tenant valid-two >"$CASE/tenant.json"
set_topic
seed_once
pull_rc >/dev/null
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
rm -f "${WORK}/notices.log"
rc="$(pull_rc)"
is "removal: pull exits 0" "0" "$rc"
has "removal: notice lists the removed name" "$(notices)" "jobs"
has "removal: notice title names removals" "$(notices)" "rows removed"
lacks "removal: fragment no longer carries the removed row" "$(cat "$FRAGMENT")" "name: jobs"
is "removal: last_tenant_names updated" '["blog"]' "$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])).get("last_tenant_names")))' "$STATE")"
rm -f "${WORK}/notices.log"
pull_rc >/dev/null
is "removal: no repeat notice on the next identical pull" "" "$(notices)"

# ---- (i) merged uniqueness vs config.yaml ----------------------------------
new_case collision
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
printf 'endpoints:\n  - name: blog\n    group: pier\n    url: https://static.example.com/\n' >"$CONFIG"
cp "$CONFIG" "$CASE/config.before"
seed_once
cp "$FRAGMENT" "$CASE/before.yaml"
rc="$(pull_rc)"
is "merged uniqueness: collision exits 1 (counted, not fatal)" "1" "$rc"
has "merged uniqueness: names the collision" "$(cat "$CASE/stderr.log")" "collide"
is "merged uniqueness: tenant failure counted" "1" "$(state_field tenant failures)"
is "merged uniqueness: platform failure counted" "1" "$(state_field platform failures)"
cmp -s "$FRAGMENT" "$CASE/before.yaml" && ok "merged uniqueness: fragment not written" || bad "merged uniqueness: fragment not written"
cmp -s "$CONFIG" "$CASE/config.before" && ok "two-writer boundary: config.yaml untouched" || bad "two-writer boundary: config.yaml untouched"

# ---- (j) two-writer boundary + install/disable -----------------------------
render_span="$(sed -n "/gatus-render:start/,/gatus-render:end/p" "$PROVISION")"
case "$render_span" in
  *"tenant-endpoints"*) bad "010 render span never names the fragment" ;;
  *) ok "010 render span never names the fragment" ;;
esac
gatus_run="$(grep -A8 'docker run -d --name gatus' "$PROVISION" | sed -n '1,/GATUS_IMAGE/p')"
has "gatus container runs in directory mode" "$gatus_run" "-e GATUS_CONFIG_PATH=/config"
lacks "gatus container carries no NTFY env" "$gatus_run" "-e NTFY"
lacks "gatus container carries no GATUS_ENDPOINTS env" "$gatus_run" "-e GATUS_ENDPOINTS"
lacks "gatus container carries no token env" "$gatus_run" "TOKEN"
has "gatus container mounts the config dir" "$gatus_run" ":/config:ro"
lacks "puller span never writes GATUS_CONFIG" "$(cat "${WORK}/span.src")" '>"$GATUS_CONFIG"'
new_case boundary
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform disabled-optout >"$CASE/platform.json"
printf 'endpoints:\n  - name: tang (via Caddy)\n' >"$CONFIG"
cp "$CONFIG" "$CASE/config.before"
seed_once
rc="$(pull_rc)"
is "boundary: seed-only pull exits 0" "0" "$rc"
cmp -s "$CONFIG" "$CASE/config.before" && ok "two-writer boundary: config.yaml byte-identical after a pull" || bad "two-writer boundary: config.yaml byte-identical after a pull"
if ls "$CASE"/*.yaml.tmp >/dev/null 2>&1; then bad "boundary: .yaml temp file appeared"; else ok "boundary: no .yaml temp file appeared"; fi

# install / disable (throwaway paths + systemctl stub)
mkdir -p "${WORK}/install" "${WORK}/sysbin"
cat >"${WORK}/sysbin/systemctl" <<'STUB_SYSTEMCTL'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${STUB_SYSTEMCTL_LOG:?}"
exit 0
STUB_SYSTEMCTL
chmod +x "${WORK}/sysbin/systemctl"
install_env() {
  export STATUS_PULLER=on TENANT_USER=pier ANCHOR_ROLE=operator NTFY_TOPIC=pc-test NTFY_TOKEN=tk_supersecret
  # The bound slice (owner ruling 2026-12-18): the seed draws the slice rows only
  # for a slice this anchor declares, so the install case declares it.
  export SLICE_BOUND=pier
  export GATUS_PULLER_SBIN="${WORK}/install/sbin/pull.sh"
  export GATUS_PULLER_ENV_FILE="${WORK}/install/etc/gatus-pull.env"
  export GATUS_PULLER_STATE_DIR="${WORK}/install/var"
  export GATUS_PULLER_STATE_FILE="${WORK}/install/var/gatus-pull.state"
  export GATUS_PULLER_FRAGMENT="${WORK}/install/etc/gatus/tenant-endpoints.yaml"
  export GATUS_PULLER_CONFIG_DIR="${WORK}/install/etc/gatus"
  export GATUS_PULLER_SERVICE="${WORK}/install/systemd/piercloud-gatus-pull.service"
  export GATUS_PULLER_TIMER="${WORK}/install/systemd/piercloud-gatus-pull.timer"
  export GATUS_CONFIG="${WORK}/install/etc/gatus/config.yaml"
  mkdir -p "$(dirname "$GATUS_CONFIG")"
  printf 'endpoints:\n' >"$GATUS_CONFIG"
  export STUB_SYSTEMCTL_LOG="${WORK}/install/systemctl.log"
  export PATH="${WORK}/sysbin:${PATH}"
}
install_env
( source "${WORK}/stubs.src"; source "${WORK}/span.src"; gatus_puller_install ) \
  >"${WORK}/install/out.log" 2>"${WORK}/install/err.log" || true
[ -x "${WORK}/install/sbin/pull.sh" ] && ok "install: script installed 0755" || bad "install: script installed 0755"
is "install: env file mode 0600" "600" "$(stat -c %a "${WORK}/install/etc/gatus-pull.env" 2>/dev/null || echo missing)"
is "install: seeded fragment mode 0644" "644" "$(stat -c %a "${WORK}/install/etc/gatus/tenant-endpoints.yaml" 2>/dev/null || echo missing)"
is "install: service unit mode 0644" "644" "$(stat -c %a "${WORK}/install/systemd/piercloud-gatus-pull.service" 2>/dev/null || echo missing)"
has "install: env carries the tenant manifest URL" "$(cat "${WORK}/install/etc/gatus-pull.env")" "meta-pier.piercloud.site/.well-known/pc-status.json"
has "install: env carries the platform manifest URL" "$(cat "${WORK}/install/etc/gatus-pull.env")" "platform.piercloud.net/.well-known/pc-status.json"
has "install: env carries the ntfy topic" "$(cat "${WORK}/install/etc/gatus-pull.env")" "NTFY_TOPIC=pc-test"
has "install: env carries the bound slice" "$(cat "${WORK}/install/etc/gatus-pull.env")" "GATUS_PULL_BOUND_SLICE=pier"
has "install: the testing exception is declared empty, with its issue linked" "$(cat "${WORK}/install/etc/gatus-pull.env")" "GATUS_PULL_TESTING_SLICE=''"
has "install: the testing exception names the binding issue beside it" "$(cat "${WORK}/install/etc/gatus-pull.env")" "issues/311"
has "install: seeded fragment carries the seeded rows" "$(cat "${WORK}/install/etc/gatus/tenant-endpoints.yaml")" "name: your piercloud"
# (RT2, #291 r2 fold) The one tenant-controlled `.site` landing the SEED may
# reach is the NAMED slice row: `your piercloud` at
# meta-<alias>.piercloud.site/healthz (the D12 forcing function; design check
# §5 piece 4 / A3 retargets it to health.<alias>.piercloud.net/healthz). A
# seeded row aiming any other name at a `.site` landing is the #286/#289
# defect class - an anchor-side row greening on a Cloudflare-fronted landing
# whose content the publish path can change - and must be red here. (Manifest
# `public` entries are the declared exception: D13 makes their `.site` URL the
# site's own row.)
site_owners() { awk '{ if ($0 ~ /^ *- name: /) { n = $0; sub(/^ *- name: /, "", n) } if ($0 ~ /url: .*\.piercloud\.site/) print n }' "$1"; }
is "install: the seed reaches exactly one .site landing, and it is the named slice row" \
  "your piercloud" "$(site_owners "${WORK}/install/etc/gatus/tenant-endpoints.yaml")"
is "the .site owner tooth is not vacuous (a renamed row is caught)" "slice" \
  "$(printf '  - name: slice\n    url: https://pier.piercloud.site/healthz\n' | site_owners /dev/stdin)"
has "install: systemctl daemon-reload called" "$(cat "${WORK}/install/systemctl.log")" "daemon-reload"
has "install: timer enabled" "$(cat "${WORK}/install/systemctl.log")" "enable piercloud-gatus-pull.timer"
( source "${WORK}/stubs.src"; source "${WORK}/span.src"; gatus_puller_disable ) \
  >>"${WORK}/install/out.log" 2>>"${WORK}/install/err.log" || true
[ ! -e "${WORK}/install/etc/gatus/tenant-endpoints.yaml" ] && ok "disable: fragment removed with the puller" || bad "disable: fragment removed with the puller"
[ ! -e "${WORK}/install/systemd/piercloud-gatus-pull.timer" ] && ok "disable: timer removed" || bad "disable: timer removed"
[ ! -e "${WORK}/install/sbin/pull.sh" ] && ok "disable: script removed" || bad "disable: script removed"

# seed-only-when-absent
new_case seed-absent
seed_once
cp "$FRAGMENT" "$CASE/seed.yaml"
rc=0; seed || rc=$?
is "seed: second seed exits 0" "0" "$rc"
has "seed: second seed leaves the file untouched" "$(cat "$CASE/seed.err")" "already present"
cmp -s "$FRAGMENT" "$CASE/seed.yaml" && ok "seed: bytes unchanged" || bad "seed: bytes unchanged"

# ---- (m) the pinned-target contract: the url AND the body identity --------
# `public edge` claims a specific document about a specific component (design
# check slice-health-endpoint-c section 7). The url is pinned in the grammar and
# the component identity is graded in the body, so "HTTP 200 plus some status
# field" cannot become the row by drift. Every refusal tooth below is driven
# against the REAL module's verify_fragment_text, and the unmutated fragment is
# asserted ACCEPTED in the same case first, so a refusal cannot be a bare parse
# error and an empty fragment cannot pass.
new_case pinned-target
python3 "${HARNESS_DIR}/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform edge >"$CASE/platform.json"
seed_once
rc="$(pull_rc)"
is "pinned target: pull exits 0" "0" "$rc"
has "pinned target: the row is in the fragment" "$(cat "$FRAGMENT")" "  - name: public edge"
cp "$FRAGMENT" "${WORK}/pinned-fragment.yaml"

grammar_verdict() { # $1 = fragment file -> 'accepted' or 'refused: <reason>'
  python3 - "$1" "${WORK}/module.py" <<'PY'
import sys
fragment_path, module_path = sys.argv[1], sys.argv[2]
namespace = {"__name__": "puller"}
with open(module_path, "r", encoding="utf-8") as handle:
    exec(compile(handle.read(), module_path, "exec"), namespace)
with open(fragment_path, "r", encoding="utf-8") as handle:
    text = handle.read()
try:
    namespace["verify_fragment_text"](text)
except namespace["FragmentError"] as exc:
    print("refused: %s" % exc)
else:
    print("accepted")
PY
}
mutated_fragment() { # $1 = dst, $2 = old text, $3 = new text (one substitution)
  python3 - "${WORK}/pinned-fragment.yaml" "$1" "$2" "$3" <<'PY'
import sys
src, dst, old, new = sys.argv[1:5]
text = open(src, encoding="utf-8").read()
if text.count(old) != 1:
    raise SystemExit("mutation anchor occurs %d times: %r" % (text.count(old), old))
with open(dst, "w", encoding="utf-8") as handle:
    handle.write(text.replace(old, new, 1))
PY
}
refused_tooth() { # $1 label, $2 fragment file, $3 expected reason fragment
  local verdict; verdict="$(grammar_verdict "$2")"
  case "$verdict" in
    *"$3"*) ok "$1" ;;
    *) bad "$1 (verdict: ${verdict:-<empty>})" ;;
  esac
}
mutation_tooth() { # $1 label, $2 dst file, $3 old, $4 new, $5 expected reason
  if ! mutated_fragment "$2" "$3" "$4"; then
    bad "$1 (the mutation anchor is absent from the rendered row)"
    return
  fi
  refused_tooth "$1" "$2" "$5"
}
is "pinned target: the real fragment is accepted" "accepted" "$(grammar_verdict "${WORK}/pinned-fragment.yaml")"
PINNED_URL='url: https://www.cloudflarestatus.com/api/v2/components/5wnz34mhfhrk.json'
PINNED_ID='      - "[BODY].component.id == 5wnz34mhfhrk"'
mutation_tooth "pinned target: our own edge as the url is refused" \
  "${WORK}/mut-url-own-edge.yaml" "$PINNED_URL" 'url: https://edge.piercloud.site/healthz' \
  "pinned Statuspage component document"
mutation_tooth "pinned target: a foreign host as the url is refused" \
  "${WORK}/mut-url-foreign-host.yaml" "$PINNED_URL" 'url: https://example.org/whatever.json' \
  "pinned Statuspage component document"
# A CONSISTENT forgery (another component's id in both the url and the body)
# is still refused: the url is pinned to exactly this component's document.
mutation_tooth "pinned target: another component's document is refused" \
  "${WORK}/mut-url-other-component.yaml" "$PINNED_URL" \
  'url: https://www.cloudflarestatus.com/api/v2/components/abcd1234.json' \
  "pinned Statuspage component document"
mutation_tooth "pinned target: a mutated body component id is refused" \
  "${WORK}/mut-body-id.yaml" "$PINNED_ID" '      - "[BODY].component.id == abcd1234"' \
  "non-canonical condition"
mutation_tooth "pinned target: dropping the body identity condition is refused" \
  "${WORK}/mut-body-status-drop-id.yaml" "$PINNED_ID" '      - "[STATUS] == 200"' \
  "non-canonical condition"
mutation_tooth "pinned target: grading an outage as green is refused" \
  "${WORK}/mut-status-widened.yaml" 'any(operational, under_maintenance, degraded_performance)"' \
  'any(operational, under_maintenance, degraded_performance, major_outage)"' "non-canonical condition"
mutation_tooth "pinned target: dropping degraded_performance from the row is refused" \
  "${WORK}/mut-status-narrowed.yaml" 'any(operational, under_maintenance, degraded_performance)"' \
  'any(operational, under_maintenance)"' "non-canonical condition"

# ---- (n) the Cloudflare banner (option C, owner 2026-12-18: "yes C") ------
# Gatus has no non-binary endpoint state (v5.38.0: a Result carries a boolean
# success, an event is HEALTHY or UNHEALTHY), so the component's severity rides
# the one severity surface it has: the page-wide announcements banner, which is
# static YAML in the config DIRECTORY that Gatus deep-merges and reloads. The
# puller owns that file, writes it from Cloudflare's own report, and CLEARS it
# rather than leaving a stale claim - the row, which reads the same document,
# is the red one. Every tooth below drives the real module end to end.
CF_COMPONENT_URL="https://www.cloudflarestatus.com/api/v2/components/5wnz34mhfhrk.json"
CF_INCIDENTS_URL="https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json"
cf_component() { # $1 status, $2 name (default CDN/Cache)
  printf '{"component":{"id":"5wnz34mhfhrk","name":"%s","status":"%s","group":"Cloudflare Sites and Services"}}\n' "${2:-CDN/Cache}" "$1" \
    | stub_fixture "$CF_COMPONENT_URL" body
}
cf_component_foreign() { # a document about a DIFFERENT component
  printf '{"component":{"id":"abcd1234","name":"CDN/Cache","status":"%s"}}\n' "$1" \
    | stub_fixture "$CF_COMPONENT_URL" body
}
cf_incidents() { # $1 incident id, $2 title, $3 component id (default the pinned one)
  printf '{"incidents":[{"id":"%s","name":"%s","status":"identified","components":[{"id":"%s"}]}]}\n' \
    "$1" "$2" "${3:-5wnz34mhfhrk}" | stub_fixture "$CF_INCIDENTS_URL" body
}
cf_garbage() { printf 'not json\n' | stub_fixture "$1" body; }
cf_no_documents() {
  rm -f "$CASE/curl/$(stub_key "$CF_COMPONENT_URL").body" "$CASE/curl/$(stub_key "$CF_INCIDENTS_URL").body"
}
announce_last() { tail -1 "$ANNOUNCE" 2>/dev/null || true; }

new_case banner
python3 "$HARNESS_DIR/fixtures.py" tenant disabled-optout >"$CASE/tenant.json"
python3 "$HARNESS_DIR/fixtures.py" platform edge >"$CASE/platform.json"
cf_no_documents
seed_once
rc="$(pull_rc)"
is "banner: pull exits 0 with no Cloudflare document" "0" "$rc"
is "banner: an unreadable status document CLEARS the banner" "announcements: []" "$(announce_last)"
has "banner: the clear logs its reason" "$(cat "$CASE/stderr.log")" "the Cloudflare component document is not JSON"
is "banner: the file is 0644 (it carries no secret)" "644" "$(stat -c %a "$ANNOUNCE")"
is "banner: the cleared file is the header plus one line" "6" "$(wc -l <"$ANNOUNCE")"
case "$ANNOUNCE" in
  "$CASE"/*.yaml) ok "banner: the file sits beside config.yaml and ends .yaml" ;;
  *) bad "banner: the file sits beside config.yaml and ends .yaml ($ANNOUNCE)" ;;
esac
cmp -s "$CONFIG" <(printf 'endpoints:\n') && ok "banner: config.yaml untouched" || bad "banner: config.yaml untouched"

cf_component operational
rc="$(pull_rc)"
is "banner: operational keeps it cleared" "announcements: []" "$(announce_last)"

cf_component degraded_performance
cf_incidents kd9clyqk8rp5 "Increased HTTP Response Times"
rc="$(pull_rc)"
is "banner: degraded_performance exits 0" "0" "$rc"
has "banner: degraded_performance is a warning (amber)" "$(cat "$ANNOUNCE")" "    type: warning"
has "banner: the message names the incident and its link" "$(cat "$ANNOUNCE")" \
  "message: 'Cloudflare CDN degraded: Increased HTTP Response Times https://www.cloudflarestatus.com/incidents/kd9clyqk8rp5'"
has "banner: the timestamp is UTC RFC3339 seconds" "$(sed -n 's/^  - timestamp: \(.*\)$/\1/p' "$ANNOUNCE")" "Z"
has "banner: the row is still green-shaped (the condition accepts it)" "$(row_block 'public edge')" "degraded_performance"
cp "$ANNOUNCE" "$CASE/banner.first"
rc="$(pull_rc)"
is "banner: the second run exits 0" "0" "$rc"
cmp -s "$ANNOUNCE" "$CASE/banner.first" && ok "banner: an unchanged banner is byte-identical (no reload churn, stable age)" \
  || bad "banner: an unchanged banner is byte-identical"
has "banner: the unchanged run says so" "$(cat "$CASE/stderr.log")" "the component reports degraded_performance"
lacks "banner: no write happened on the unchanged run" "$(cat "$CASE/stderr.log")" "file written"

cf_component partial_outage
rc="$(pull_rc)"
has "banner: partial_outage reddens the banner" "$(cat "$ANNOUNCE")" "    type: outage"
has "banner: outage wording" "$(cat "$ANNOUNCE")" "message: 'Cloudflare CDN outage:"
cf_component major_outage
rc="$(pull_rc)"
has "banner: major_outage is an outage too" "$(cat "$ANNOUNCE")" "    type: outage"

cf_component degraded_performance
cf_incidents abcd1234 "Someone else's incident" othercomponent
rc="$(pull_rc)"
has "banner: an incident about another component is not claimed" "$(cat "$ANNOUNCE")" \
  "no open incident names the pinned component"
lacks "banner: the foreign title never reaches the page" "$(cat "$ANNOUNCE")" "Someone else's incident"
has "banner: the fallback still names our target" "$(cat "$ANNOUNCE")" "CDN/Cache reports degraded_performance"

cf_incidents kd9clyqk8rp5 "Workers' <b>edge</b> \$HOME *degraded* [x](y)"
rc="$(pull_rc)"
if grep -q '\$' "$ANNOUNCE"; then bad "banner: no dollar sign reaches the file (Gatus expands env vars)"; else ok "banner: no dollar sign reaches the file (Gatus expands env vars)"; fi
lacks "banner: the third party's quote never reaches the YAML scalar" "$(cat "$ANNOUNCE")" "Workers'"
lacks "banner: no HTML from the third party" "$(cat "$ANNOUNCE")" "<b>"
lacks "banner: no markdown emphasis from the third party" "$(cat "$ANNOUNCE")" "*degraded*"
has "banner: the readable words survive the squeeze" "$(cat "$ANNOUNCE")" "Workers b edge /b HOME degraded x (y)"

cf_component something_new
rc="$(pull_rc)"
is "banner: an unrecognised status clears rather than invents" "announcements: []" "$(announce_last)"
has "banner: and says why" "$(cat "$CASE/stderr.log")" "unrecognised status something_new"

cf_component degraded_performance
cf_incidents kd9clyqk8rp5 "Increased HTTP Response Times"
rc="$(pull_rc)"
cf_garbage "$CF_INCIDENTS_URL"
rc="$(pull_rc)"
has "banner: an unreadable incident document still says degraded" "$(cat "$ANNOUNCE")" "    type: warning"
has "banner: and points at the status page" "$(cat "$ANNOUNCE")" "https://www.cloudflarestatus.com/"
cf_no_documents
rc="$(pull_rc)"
is "banner: a vanished status document clears the banner (no stale amber)" "announcements: []" "$(announce_last)"
is "banner: and the pull still succeeds" "0" "$rc"

cf_component_foreign degraded_performance
rc="$(pull_rc)"
is "banner: a document about another component clears the banner" "announcements: []" "$(announce_last)"
has "banner: and names the identity failure" "$(cat "$CASE/stderr.log")" "about another component"

# The grammar is the renderer's one contract: everything the puller would not
# have written is refused by the REAL verify_announcements_text.
cf_component degraded_performance
cf_incidents kd9clyqk8rp5 "Increased HTTP Response Times"
rc="$(pull_rc)"
cp "$ANNOUNCE" "$CASE/banner-golden.yaml"
announce_verdict() { # $1 = file -> 'accepted' or 'refused: <reason>'
  python3 - "$1" "$WORK/module.py" <<'PY'
import sys
path, module_path = sys.argv[1], sys.argv[2]
namespace = {"__name__": "puller"}
with open(module_path, "r", encoding="utf-8") as handle:
    exec(compile(handle.read(), module_path, "exec"), namespace)
with open(path, "r", encoding="utf-8") as handle:
    text = handle.read()
try:
    namespace["verify_announcements_text"](text)
except namespace["FragmentError"] as exc:
    print("refused: %s" % exc)
else:
    print("accepted")
PY
}
announce_mutation_tooth() { # $1 label, $2 dst, $3 old, $4 new, $5 expected reason
  python3 - "$CASE/banner-golden.yaml" "$2" "$3" "$4" <<'PY' || { bad "$1 (the mutation anchor is absent)"; return; }
import sys
src, dst, old, new = sys.argv[1:5]
text = open(src, encoding="utf-8").read()
if text.count(old) != 1:
    raise SystemExit("mutation anchor occurs %d times: %r" % (text.count(old), old))
with open(dst, "w", encoding="utf-8") as handle:
    handle.write(text.replace(old, new, 1))
PY
  local verdict; verdict="$(announce_verdict "$2")"
  case "$verdict" in
    *"$5"*) ok "$1" ;;
    *) bad "$1 (verdict: ${verdict:-<empty>})" ;;
  esac
}
is "banner grammar: the real file is accepted" "accepted" "$(announce_verdict "$CASE/banner-golden.yaml")"
announce_mutation_tooth "banner grammar: an 'information' type is refused" "$CASE/mut-type.yaml" \
  "    type: warning" "    type: information" "is not one this puller writes"
announce_mutation_tooth "banner grammar: a dollar is refused" "$CASE/mut-dollar.yaml" \
  "Cloudflare CDN degraded" "Cloudflare \$CDN degraded" "must not carry"
announce_mutation_tooth "banner grammar: an unquoted message is refused" "$CASE/mut-unquoted.yaml" \
  "message: '" "message: " "must be single-quoted"
announce_mutation_tooth "banner grammar: an extra key is refused" "$CASE/mut-extra.yaml" \
  "    message: '" "    archived: false
    message: '" "non-canonical shape"
announce_mutation_tooth "banner grammar: a non-RFC3339 timestamp is refused" "$CASE/mut-stamp.yaml" \
  "2026-" "2026/1" "not UTC RFC3339 seconds"
announce_mutation_tooth "banner grammar: dropping the header is refused" "$CASE/mut-header.yaml" \
  "# DISPATCH-MANAGED by terraform-piercloud-anchor." "# not the header" "does not start with the puller header"

# Two writers, two files: a config.yaml that already owns 'announcements' is
# left alone rather than deep-merged into a fight.
new_case banner-own
python3 "$HARNESS_DIR/fixtures.py" platform edge >"$CASE/platform.json"
printf 'announcements: []\n' >>"$CONFIG"
cf_component degraded_performance
cf_incidents kd9clyqk8rp5 "Increased HTTP Response Times"
rc="$(pull_rc)"
is "banner: a config.yaml that owns announcements still pulls (rc)" "0" "$rc"
[ ! -e "$ANNOUNCE" ] && ok "banner: and the puller writes no file of its own" || bad "banner: and the puller writes no file of its own"
has "banner: the refusal is logged" "$(cat "$CASE/stderr.log")" "config.yaml declares its own"

# The path is part of the contract: Gatus only reloads its config DIRECTORY.
new_case banner-path
printf 'GATUS_PULL_ANNOUNCE=%s/elsewhere/announcements.yaml\n' "$CASE" >>"$CASE/env"
rc="$(pull_rc)"
is "banner path: outside the config directory is refused (rc)" "2" "$rc"
has "banner path: and says which rule" "$(cat "$CASE/stderr.log")" "must sit in Gatus's config directory"
printf 'GATUS_PULL_ANNOUNCE=%s/.hidden.yaml\n' "$CASE" >>"$CASE/env"
rc="$(pull_rc)"
is "banner path: a hidden file is refused (rc)" "2" "$rc"
printf 'GATUS_PULL_ANNOUNCE=%s/announcements.yaml\n' "$CASE" >>"$CASE/env"
rc="$(pull_rc)"
is "banner path: the canonical path is accepted again (rc)" "0" "$rc"

# ---- (h) the slice scope: bound, testing, or nothing ----------------------
# The owner's ruling of 2026-12-18, on the nail: "theoretically the pier slice is
# not bound to the pier anchor yet, so it does not auto-unlock and theoretically
# should not show pier rows for the status, but we can make an exception for
# testing". So the puller reads a slice's manifest ONLY for a slice explicitly
# bound to it (GATUS_PULL_BOUND_SLICE) or named in the explicit unbound-testing
# exception (GATUS_PULL_TESTING_SLICE); the exception's rows say so in their name
# AND page exactly like a bound slice's (owner 2026-12-19, t862: "so B for now but
# why don't we get paged? we should" - the exception stands in for the missing
# binding, so it must carry the binding's consequence: an unbound slice whose
# rows exist only by hand is still the tenant's alarm, and the anchor's push
# channel is the owner's own topic, not a claim of authority over the slice); and
# everything the manifest draws is a ROW - nothing here reaches an unlock or a
# trust decision, which the last group states as the code fact it is.
row_names() { grep '^  - name: ' "$FRAGMENT" | sed 's/^  - name: //'; }

# bound: the bytes are the golden's, and no row carries the testing word
new_case scope-bound
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform valid >"$CASE/platform.json"
set_topic
seed_once
rc="$(pull_rc)"
is "scope bound: pull exits 0" "0" "$rc"
lacks "scope bound: no row says testing, not bound" "$(cat "$FRAGMENT")" "(testing, not bound)"
if cmp -s "$FRAGMENT" "$GOLDEN"; then ok "scope bound: the fragment is byte-for-byte the pre-ruling golden"; else bad "scope bound: a bound anchor's fragment moved"; fi

# testing: the same document, every tenant-scoped row labelled - and every one
# of those rows carrying the same alert stanza a bound slice's rows carry. The
# episode shape is Gatus's own: failure-threshold 3 at a 60 s interval is three
# minutes of real outage before the first page (a short blip never pages), and
# send-on-resolved sends the one recovery page when it is over.
new_case scope-testing
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform valid >"$CASE/platform.json"
sed -i 's/^GATUS_PULL_BOUND_SLICE=pier$/GATUS_PULL_TESTING_SLICE=pier/' "$CASE/env"
set_topic
seed_once
rc="$(pull_rc)"
is "scope testing: pull exits 0" "0" "$rc"
has "scope testing: the slice row says testing, not bound" "$(row_names)" "your piercloud (testing, not bound)"
has "scope testing: the gate row says testing, not bound" "$(row_names)" "private (gate) (testing, not bound)"
has "scope testing: the manifest's own row says testing, not bound" "$(row_names)" "blog (testing, not bound)"
has "scope testing: the platform row is untouched" "$(row_names)" "platform"
has_row "scope testing: the slice row pages (t862: an unbound slice's outage is still the tenant's alarm)" \
  "your piercloud (testing, not bound)" "    alerts:"
has_row "scope testing: the slice row's page is class 5, the same urgency a bound slice gets" \
  "your piercloud (testing, not bound)" 'TRIGGERED: "5"'
has_row "scope testing: the slice row waits for three failed checks, so a blip does not page" \
  "your piercloud (testing, not bound)" "failure-threshold: 3"
has_row "scope testing: the slice row sends the one recovery page when the episode ends" \
  "your piercloud (testing, not bound)" "send-on-resolved: true"
has_row "scope testing: the gate row pages too" "private (gate) (testing, not bound)" "    alerts:"
has_row "scope testing: a manifest site row keeps its own class-4 stanza" "blog (testing, not bound)" "    alerts:"
has_row "scope testing: a manifest site row keeps its own class-4 priority" "blog (testing, not bound)" "priority: 4"
lacks_row "scope testing: a manifest site row is never the class-5 night-emergency bridge" \
  "blog (testing, not bound)" 'TRIGGERED: "5"'
if grep -q '^  - name: your piercloud$' "$FRAGMENT"; then bad "scope testing: an unlabelled slice row survived"; else ok "scope testing: no row claims an unlabelled slice"; fi

# testing with no push channel: the same rows, no stanza anywhere - a page with
# nowhere to go is not a promise, and the render warns about it. The install case
# above EXPORTS NTFY_TOPIC into this harness's own environment, so "no push
# channel" has to be unset for the puller's process: the case env file carries no
# topic either way, and without the -u the puller would inherit pc-test and this
# case would prove nothing.
pull_no_topic() { ( cd "$CASE" && env -u NTFY_TOPIC -u NTFY_TOKEN GATUS_PULLER_ENV_FILE="$CASE/env" \
  PYTHONPATH="${WORK}/stub" STUB_CURL_DIR="$CASE/curl" bash "${WORK}/pull.sh" "$@" >"$CASE/stdout.log" 2>"$CASE/stderr.log" ); }
pull_rc_no_topic() { local rc=0; pull_no_topic "$@" || rc=$?; printf '%s' "$rc"; }
new_case scope-testing-notopic
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform valid >"$CASE/platform.json"
sed -i 's/^GATUS_PULL_BOUND_SLICE=pier$/GATUS_PULL_TESTING_SLICE=pier/' "$CASE/env"
rc="$(pull_rc_no_topic)"
is "scope testing, no topic: pull exits 0" "0" "$rc"
lacks "scope testing, no topic: no row carries an alert stanza" "$(cat "$FRAGMENT")" "alerts:"
has "scope testing, no topic: the rows are still drawn and labelled" "$(row_names)" "your piercloud (testing, not bound)"
lacks_row "scope testing, no topic: the labelled slice row has no stanza to send" \
  "your piercloud (testing, not bound)" "failure-threshold"

# nothing declared: no tenant fetch at all, and the dashboard is the platform's
new_case scope-none
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform valid >"$CASE/platform.json"
sed -i '/^GATUS_PULL_BOUND_SLICE=pier$/d' "$CASE/env"
set_topic
seed_once
rc="$(pull_rc)"
is "scope none: pull exits 0" "0" "$rc"
printf 'SCOPE-NONE stdout:%s\n' "$(cat "$CASE/stdout.log")"
printf 'SCOPE-NONE stderr:%s\n' "$(cat "$CASE/stderr.log")"
lacks "scope none: no slice row is drawn" "$(row_names)" "your piercloud"
lacks "scope none: no site row is drawn" "$(row_names)" "blog"
has "scope none: the platform row is still drawn" "$(row_names)" "platform"
has "scope none: the run says why the tenant channel is off" "$(cat "$CASE/stderr.log" "$CASE/stdout.log")" "the tenant channel is off"
lacks "scope none: no tenant failure was recorded" "$(cat "$CASE/stderr.log" "$CASE/stdout.log")" "tenant manifest failure"

# a declaration that names another slice fails closed: nothing fetched, nothing
# drawn, exit non-zero - a stale or mis-dispatched value must be loud.
new_case scope-mismatch
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
python3 "${HARNESS_DIR}/fixtures.py" platform valid >"$CASE/platform.json"
sed -i 's/^GATUS_PULL_BOUND_SLICE=pier$/GATUS_PULL_BOUND_SLICE=alice/' "$CASE/env"
seed_once
rc="$(pull_rc)"
is "scope mismatch: pull exits 1" "1" "$rc"
has "scope mismatch: the refusal names the alias it serves" "$(cat "$CASE/stderr.log" "$CASE/stdout.log")" "is not this anchor's alias"

# both declarations naming different slices are a config error the puller
# refuses at startup, not a guess about which one is meant.
new_case scope-both
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
printf 'GATUS_PULL_TESTING_SLICE=alice\n' >>"$CASE/env"
seed_once
rc="$(pull_rc)"
is "scope both: two different slices are refused" "2" "$rc"
has "scope both: the refusal says one anchor declares one slice" "$(cat "$CASE/stderr.log" "$CASE/stdout.log")" "one anchor declares one slice"

# a value that is not a plain alias is refused before any fetch: a typo never
# becomes a request to a composed host.
new_case scope-bad
python3 "${HARNESS_DIR}/fixtures.py" tenant valid >"$CASE/tenant.json"
sed -i 's/^GATUS_PULL_BOUND_SLICE=pier$/GATUS_PULL_BOUND_SLICE=Pier_01/' "$CASE/env"
seed_once
rc="$(pull_rc)"
is "scope bad: an Alias_Shaped odd value is refused" "2" "$rc"
has "scope bad: the refusal names the variable" "$(cat "$CASE/stderr.log" "$CASE/stdout.log")" "GATUS_PULL_BOUND_SLICE"

# item 3 of the ruling, as a code fact rather than a promise: the puller's own
# text can fetch, validate and render, and holds no word for a capability.
for word in unseal clevis ed25519 private_key sign_payload enroll_passkey; do
  if grep -q "$word" "${WORK}/pull.sh"; then bad "ruling item 3: the puller's text carries '$word'"; else ok "ruling item 3: the puller's text carries no '$word'"; fi
done

# ---- CI wiring -------------------------------------------------------------
has "CI runs this harness" "$(cat "$CI")" "tests/gatus-pull/run-test.sh"
has "CI path gate covers this harness" "$(cat "$CI")" "gatus-pull"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
if [ "$pass" -lt "$MIN_CHECKS" ]; then
  printf 'FAIL check-count floor: %s < %s\n' "$pass" "$MIN_CHECKS"
  fail=$((fail + 1))
fi
[ "$fail" -eq 0 ]
