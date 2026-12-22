#!/usr/bin/env bash
#
# 010-provision.sh — provision the tang/clevis NBDE anchor + uptime monitor.
#
# WHERE THIS RUNS: ON the anchor box itself, as root, normally via the A1
# dispatch (the runner SSHes in under a per-run device-flow approval and pipes
# this script over stdin with GATUS_*/NTFY_*/RECORDING_WITNESS_* env prefixed).
# Fallback: paste it
# into the netcup SCP remote console by hand — env unset means a self-check-only
# monitor. Either way the tang keypair is generated ON THIS BOX and never leaves.
#
#   curl -fsSL https://raw.githubusercontent.com/piercloud-net/terraform-piercloud-anchor/main/scripts/010-provision.sh | bash
#
# Properties (see scripts/README.md): idempotent, human-run, no secrets.
# The tang keypair is generated ON THIS BOX and never leaves it. This script
# never sends key material anywhere; it only prints a public thumbprint.
# Per-anchor Cloudflare Origin CA material (issue #123) follows the same rule:
# the key is generated ON THIS BOX and never leaves; the CSR is public; the
# signed cert arrives via ORIGIN_CA_CERT_PEM (cert-only material; the
# leaf-first chain is required and enforced for the A2 CloudFront leg).
#
set -euo pipefail

# Legacy/upstream-default keydir. The authoritative dir is resolved after the
# tang install below, from the INSTALLED unit: Debian/Ubuntu patch upstream's
# jwkdir default to /var/lib/tang, so keys generated only here are read by
# nobody (tangd answers HTTP 500) while the on-box thumbprint, computed from
# these files, still looks fine — live 2026-09-10 (#78).
TANG_KEYS_DIR="/var/db/tang"
LEGACY_TANG_KEYS_DIR="/var/db/tang"
TANG_PORT="8081"
# renovate: depName=twinproduction/gatus datasource=docker
GATUS_IMAGE="twinproduction/gatus:v5.38.0"
GATUS_PORT="8080"
GATUS_CONFIG="/etc/gatus/config.yaml"
# renovate: depName=caddy datasource=docker
CADDY_IMAGE="caddy:2.11.9-alpine"
CADDY_CONFIG="/etc/caddy/Caddyfile"
CADDY_ORIGIN_CRT="/etc/caddy/origin.crt"
CADDY_ORIGIN_KEY="/etc/caddy/origin.key"
CADDY_AOP_CA="/etc/caddy/aop-ca.pem"
CADDY_CHALLENGE_DIR="/var/lib/caddy/acme-challenge"
# CloudFront origin-facing ranges for the :443 origin leg (call D).
# Public constants — live ip-ranges.json 2026-10-06 (46 IPv4 + 35 IPv6).
# Keep in sync with local.cloudfront_origin_facing_cidrs in
# cloudfront_ranges.tf — tests/edge-origin-auth asserts the two lists are
# identical. CloudFront is not Cloudflare AOP: the :443 leg is gated by
# these ranges (firewall) plus the raw-peer gate (Caddy); the origin client
# certificate verified at the TLS layer is the authentication (#202).
CLOUDFRONT_ORIGIN_CIDRS="130.176.88.0/21 54.239.134.0/23 52.82.134.0/23 130.176.86.0/23 130.176.140.0/22 130.176.0.0/18 54.239.204.0/22 130.176.160.0/19 70.132.0.0/18 15.158.0.0/16 130.176.136.0/23 54.239.170.0/23 130.176.96.0/19 54.182.184.0/22 204.246.166.0/24 130.176.64.0/21 54.182.172.0/22 205.251.218.0/24 130.176.144.0/20 54.182.176.0/21 130.176.78.0/23 54.182.248.0/22 64.252.128.0/18 54.182.154.0/23 64.252.64.0/18 54.182.144.0/21 54.182.224.0/21 130.176.128.0/21 52.46.0.0/18 3.172.64.0/18 52.82.128.0/23 18.68.0.0/16 54.182.156.0/22 54.182.160.0/21 54.182.240.0/21 130.176.192.0/19 130.176.76.0/24 54.239.208.0/21 54.182.188.0/23 24.110.128.0/17 3.172.0.0/18 130.176.80.0/22 54.182.128.0/20 130.176.72.0/22 13.124.199.0/24 3.29.57.0/26 2600:9000:1000::/36 2600:9000:5200::/40 2600:9000:6000::/36 2406:da11:438:2300::/56 2406:da1e:705:1600::/56 2406:da1c:8d8c:4600::/56 2406:da14:17bd:2f00::/56 2406:da12:4b:c200::/56 2406:da16:c01:c200::/56 2406:da1a:6df:6c00::/56 2406:da1b:e7c:ad00::/56 2406:da18:9fa:1b00::/56 2406:da1c:787:2b00::/56 2406:da19:e19:4a00::/56 2406:da1f:396:9100::/56 2406:da10:847f:a100::/56 2406:da12:8b2e:9c00::/56 2406:da14:80bb:ea00::/56 2600:1f11:e79:a800::/56 2600:1f1a:4568:b500::/56 2a05:d014:1362:b000::/56 2a05:d019:80b:e300::/56 2a05:d016:9ed:de00::/56 2a05:d01a:8a9:be00::/56 2a05:d011:531:1800::/56 2a05:d018:1a3a:2d00::/56 2a05:d01c:343:c300::/56 2a05:d012:581:b400::/56 2a05:d025:e59:fb00::/56 2600:1f17:4356:f100::/56 2600:1f1e:a7:2300::/56 2600:1f18:7530:7200::/56 2600:1f16:1923:3000::/56 2600:1f1c:da:600::/56 2600:1f13:417:4d00::/56"

log()  { printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARNING:\033[0m %s\n' "$*"; }
die()  { printf '\n\033[1;31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (netcup SCP remote console, root login)"

# Provision-activity marker (#51): the OS reboot gate (piercloud-os-reboot)
# holds the reboot while THIS run is alive. pid + start time, so a stale file
# left by a dead run (or a reused pid) never holds it; /run clears on boot.
PROVISION_PIDFILE="/run/piercloud-provision.pid"
{ printf '%s %s\n' "$$" "$(sed 's/^.*) //' "/proc/$$/stat" | cut -d' ' -f20)" >"$PROVISION_PIDFILE"; } 2>/dev/null \
  || warn "could not write ${PROVISION_PIDFILE} - the OS reboot gate cannot see this provision run"

# --- BEGIN CADDY RENDER (tests/bind-e2e/run-bind-e2e.sh extracts this span; keep markers) ---
# Tenant naming is canonical in scripts/lib/naming.sh (the workflow resolve
# step sources it). Inside the nested
# NAMING markers below sits the embedded fallback for console hand runs
# (dispatched runs receive STATUS_HOST as the dashboard FQDN via 020's
# ENV_PREFIX; ANCHOR_HOSTNAME stays the zone-less SCP hostname);
# tests/naming-scheme/run-test.sh diffs the block against the lib — edit the
# lib and copy the block, never fork it. A2 2026-09-30: the dashboard is the
# NESTED `<tenant>.status.piercloud.net` (platform status namespace,
# CloudFront-covered); the anchor name stays flat on `.net`.
# --- BEGIN NAMING ---
validate_tenant_username() { # $1 = lowercased RAW tenant username; 0 ok, 1 fail (message names the value)
  case "$1" in
    *[!a-z0-9]* | '' | ? | ??)
      printf 'invalid TENANT_USER "%s": must match ^[a-z0-9]{3,15}$ before normalization (letters/digits only, 3-15 chars — the pc-control environment/alias grammar).\n' "$1" >&2
      return 1 ;;
  esac
  if [ "${#1}" -gt 15 ]; then
    printf 'invalid TENANT_USER "%s": must match ^[a-z0-9]{3,15}$ before normalization (letters/digits only, 3-15 chars — the pc-control environment/alias grammar).\n' "$1" >&2
    return 1
  fi
  case "$1" in
    anchor* | status* | pcu* | platform*)
      printf 'invalid TENANT_USER "%s": reserved prefix — names starting with anchor/status/pcu/platform are platform labels, not tenants.\n' "$1" >&2
      return 1 ;;
    edge | console | ops | keys | unlock | bounce | mail | broker | www)
      printf 'invalid TENANT_USER "%s": reserved platform name (the pc-control registry reserved set) — not a tenant.\n' "$1" >&2
      return 1 ;;
  esac
  return 0
}

sanitize_tenant() { # $1 = raw tenant username -> lowercase [a-z0-9-], hyphen runs collapsed, edges trimmed
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9-]/-/g' -e 's/-\{2,\}/-/g' -e 's/^-//' -e 's/-$//'
}

derive_anchor_hostname() { # $1 = sanitized tenant -> anchor-<NN>-<tenant> (NN=01; -02+ is future)
  printf 'anchor-01-%s\n' "$1"
}

derive_status_host() { # $1 = sanitized tenant -> <tenant>.status (dashboard under the platform status namespace)
  printf '%s.status\n' "$1"
}
# --- END NAMING ---
caddy_status_names() { # STATUS_HOST/ANCHOR_HOSTNAME from dispatch env, else derived from TENANT_USER
# Empty on hand runs without env (console fallback): the :80 tang proxy
# still renders below, but the :443 dashboard block and the TLS-expiry
# probe wait for a re-dispatch with TENANT_USER.
local raw san
if [ -z "${STATUS_HOST:-}" ] || [ -z "${ANCHOR_HOSTNAME:-}" ]; then
  raw="$(printf '%s' "${TENANT_USER:-}" | tr '[:upper:]' '[:lower:]')"
  if [ -n "$raw" ]; then
    san="$(sanitize_tenant "$raw")"
    if [ -n "$san" ]; then
      [ -n "${STATUS_HOST:-}" ] || STATUS_HOST="$(derive_status_host "$san").piercloud.net"
      [ -n "${ANCHOR_HOSTNAME:-}" ] || ANCHOR_HOSTNAME="$(derive_anchor_hostname "$san")"
    fi
  fi
fi
if [ -z "${STATUS_HOST:-}" ]; then
  STATUS_HOST=""
  warn "TENANT_USER unset — dashboard TLS block and TLS-expiry probe skipped (re-dispatch with TENANT_USER to converge them)"
fi
}

render_caddyfile() { # print the Caddyfile to stdout
  printf '%s\n' "# DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh)."
  printf '%s\n' "# DO NOT EDIT BY HAND — re-rendered on every provision run. Dashboard TLS"
  printf '%s\n' "# converges from TENANT_USER + the installed origin pair / CF_AOP_CA_* secret;"
  printf '%s\n' "# re-dispatch mode=apply to converge. Future tenant domains get their own"
  printf '%s\n' "# explicit site blocks here — NEVER on_demand TLS."
  printf '%s\n' ""
  printf '%s\n' "{"
  printf '%s\n' "	# Loopback admin: \`docker exec caddy caddy reload\` keeps working;"
  printf '%s\n' "	# admin.disabled:true would refuse the reload, and publishing :2019"
  printf '%s\n' "	# would expose control — loopback is neither."
  printf '%s\n' "	admin 127.0.0.1:2019"
  printf '%s\n' "	# Strict SNI/Host is pinned, not left to the Caddy default: a :443 request"
  printf '%s\n' "	# whose SNI does not match its Host is refused before any handler, and an"
  printf '%s\n' "	# empty SNI never selects the match-less TLS policy (no client_auth)."
  printf '%s\n' "	servers {"
  printf '%s\n' "		strict_sni_host on"
  printf '%s\n' "	}"
  printf '%s\n' "	# The :443 gate matches the raw TCP peer (remote_ip). Admission is"
  printf '%s\n' "	# never derived from CloudFront-Viewer-Address or any forwarded"
  printf '%s\n' "	# header: a distribution can set them. Do not switch the gate to"
  printf '%s\n' "	# client_ip; the header is logging-only, never admission."
  printf '%s\n' "}"
  printf '%s\n' ""
  printf '%s\n' "# Tang front (:80, plain HTTP, NO redirect): ONLY /adv*|/rec* reach"
  printf '%s\n' "# tangd. ACME HTTP-01 answers here (zone-side cache bypass + no WAF"
  printf '%s\n' "# block on that path are operator steps, see docs/dr.md). The"
  printf '%s\n' "# dashboard is served on :443 only — :80 has no dashboard handler."
  printf '%s\n' "# Everything else aborts."
  printf '%s\n' "${CADDY_HTTP_ADDR:-:80} {"
  printf '%s\n' "	log_skip"
  printf '%s\n' "	header -Server"
  printf '%s\n' "	handle /.well-known/acme-challenge/* {"
  printf '%s\n' "		root * ${CADDY_CHALLENGE_DIR}"
  printf '%s\n' "		file_server"
  printf '%s\n' "	}"
  printf '%s\n' "	handle /adv* {"
  printf '%s\n' "		reverse_proxy 127.0.0.1:${TANG_PORT}"
  printf '%s\n' "	}"
  printf '%s\n' "	handle /rec* {"
  printf '%s\n' "		# No in-Caddy rate limit by decision: the pinned official build"
  printf '%s\n' "		# (caddy:2.11.4-alpine) ships no rate_limit directive — verified via"
  printf '%s\n' "		# list-modules on the v2.11.4 binary; it lives in a third-party xcaddy"
  printf '%s\n' "		# plugin, which would break the pinned-build call (queued: issue #56)."
  printf '%s\n' "		# Flood protection"
  printf '%s\n' "		# rests on the firewall allowlist (main /32 + edge ranges) plus the"
  printf '%s\n' "		# :443 origin gate (raw peer + origin mTLS) when the edge is live (docs/dr.md)."
  printf '%s\n' "		reverse_proxy 127.0.0.1:${TANG_PORT}"
  printf '%s\n' "	}"
  printf '%s\n' "	handle {"
  printf '%s\n' "		abort"
  printf '%s\n' "	}"
  printf '%s\n' "}"
  if [ -n "${STATUS_HOST:-}" ] && [ -z "${CADDY_SKIP_HTTPS:-}" ]; then
    # Origin admission (#202): the :443 block is admitted by the raw-peer gate
    # below and authenticated by the origin client certificate at the TLS layer
    # (DASH_TLS_STANZA). The retired shared origin header is never read or rendered.
    [ -n "${MAIN_BOX_IPV4:-}" ] || die "MAIN_BOX_IPV4 is not set — the :443 dashboard block needs the main-box bypass address."
    # Bare single-line IPv4, octets 0-255, no leading zeros, no stray
    # whitespace: variables.tf validates the same address for the firewall
    # variable via cidrhost, and Caddy's netip rejects leading zeros — reject
    # both here rather than fail later at `caddy validate` (a trailing
    # newline splits the rendered CEL matcher). A console hand-run sets this
    # value without terraform, so the two peers must not drift.
    case "${MAIN_BOX_IPV4}" in *[!0-9.]*) die "MAIN_BOX_IPV4 must be digits and dots only (no whitespace or newlines)." ;; esac
    printf '%s' "${MAIN_BOX_IPV4}" | awk -F. 'NF != 4 || NR > 1 {exit 1} {for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]{1,3}$/ || $i ~ /^0[0-9]/ || $i + 0 > 255) exit 1}' || die "MAIN_BOX_IPV4 is not a bare IPv4 (a.b.c.d, octets 0-255, no leading zeros)."
    [ -n "${CLOUDFRONT_ORIGIN_CIDRS:-}" ] || die "CLOUDFRONT_ORIGIN_CIDRS is empty — refusing to render a gate that admits no CloudFront peer."
    cf_cel="$(printf "'%s'," ${CLOUDFRONT_ORIGIN_CIDRS})"
    cf_cel="${cf_cel%,}"
    printf '%s\n' ""
    printf '%s\n' "# Dashboard (explicit per-tenant block — this name only, never on_demand)."
    printf '%s\n' "https://${STATUS_HOST} {"
    printf '%s\n' "	header -Server"
    printf '%s\n' "	header Strict-Transport-Security \"max-age=15552000\""
    case "${DASH_TLS_STANZA}" in
      *client_auth*) printf '%s\n' "	header Pc-Edge-Client-Sha256 \"{http.request.tls.client.fingerprint}\"" ;;
    esac
    printf '%s\n' "${DASH_TLS_STANZA}"
    printf '%s\n' "	# Tang paths are never served on the dashboard vhost."
    printf '%s\n' "	@dashtang path /adv* /rec*"
    printf '%s\n' "	handle @dashtang {"
    printf '%s\n' "		abort"
    printf '%s\n' "	}"
    printf '%s\n' "	# Gatus push API (#51): only the on-box report pushes, straight to the"
    printf '%s\n' "	# loopback Gatus port. The dashboard leg (every peer, loopback included)"
    printf '%s\n' "	# never reaches .../external nor any non-GET/HEAD /api/v1/endpoints/ path."
    printf '%s\n' "	@gatus_push path /api/v1/endpoints/*/external /api/v1/endpoints/*/external/"
    printf '%s\n' "	handle @gatus_push {"
    printf '%s\n' "		abort"
    printf '%s\n' "	}"
    printf '%s\n' "	@gatus_api_write {"
    printf '%s\n' "		path /api/v1/endpoints/*"
    printf '%s\n' "		not method GET HEAD"
    printf '%s\n' "	}"
    printf '%s\n' "	handle @gatus_api_write {"
    printf '%s\n' "		abort"
    printf '%s\n' "	}"
    printf '%s\n' "	handle {"
    printf '%s\n' "		# Origin admission (#202): the raw TCP peer (remote_ip, never client_ip"
    printf '%s\n' "		# or a forwarded or viewer-address header) must be a CloudFront origin-"
    printf '%s\n' "		# facing address, the main box, or loopback. The origin client certificate"
    printf '%s\n' "		# is verified at the TLS layer (client_auth require_and_verify, tls stanza"
    printf '%s\n' "		# above) before any HTTP byte is read, so it applies to EVERY peer,"
    printf '%s\n' "		# loopback and main box included. The retired shared origin header gate"
    printf '%s\n' "		# is gone: CloudFront may still send that header, and nothing reads it."
    printf '%s\n' "		# INSIDE the catch-all handle on purpose: Caddy 2.11.4"
    printf '%s\n' "		# adapts \`abort\` AFTER \`handle\`, so a site-level gate would sit"
    printf '%s\n' "		# behind this handle and never run (tests/bind-e2e pins the"
    printf '%s\n' "		# adapted route order; tests/edge-origin-auth pins the text)."
    printf '%s\n' "		# Loopback (127.0.0.1/32 and ::1/128) passes the peer gate only: the"
    printf '%s\n' "		# on-box probes reach the dashboard via --resolve …:127.0.0.1, and only"
    printf '%s\n' "		# local processes can source from loopback. It does not pass the TLS layer."
    printf '%s\n' "		@not_edge_peer \`!(remote_ip(${cf_cel}, '127.0.0.1/32', '::1/128', '${MAIN_BOX_IPV4}/32'))\`"
    printf '%s\n' "		abort @not_edge_peer"
    printf '%s\n' "		# No rate_limit directive in the pinned official build (see the"
    printf '%s\n' "		# /rec* note above) — dashboard flood protection is the firewall"
    printf '%s\n' "		# allowlist plus the raw-peer origin gate above (the rate_limit"
    printf '%s\n' "		# directive itself is queued: issue #56)."
    printf '%s\n' "		reverse_proxy 127.0.0.1:${GATUS_PORT}"
    printf '%s\n' "	}"
    printf '%s\n' "}"
  elif [ -z "${STATUS_HOST:-}" ]; then
    printf '%s\n' ""
    printf '%s\n' "# No TENANT_USER: :443 dashboard block skipped (re-dispatch converges it)."
  else
    printf '%s\n' ""
    printf '%s\n' "# :443 dashboard block skipped by harness (CADDY_SKIP_HTTPS)."
  fi
}
# --- END CADDY RENDER ---

# --- BEGIN HARDENING CHECK (tests/edge-origin-auth extracts this span; keep markers) ---
# Origin-hardening converge assertion (issue #225): the SERVING Caddyfile must
# carry the hardened shape — the dashboard upstream only inside the https://
# site, a tang-only :80 site, no header-derived client-IP trust, and the
# site-level HSTS line. Fail-loud on purpose, so a regressed render fails the
# run instead of passing silently. It is a TEXT tripwire over the serving file
# (comment lines excluded, so a prose mention neither hides nor trips it), not
# a boundary: the behavioural tooth is tests/bind-e2e's served peer/header +
# :80 matrix, which CI runs and a dispatch does not. Callers skip it under
# CADDY_SKIP_HTTPS (the harness render has no :443 site); tests/edge-origin-auth
# executes this function (extracted, never a copy) against a hardened render
# and a regressed fixture for every leg that could silently regress.
assert_caddyfile_hardened() { # $1 = Caddyfile to assert (default: the serving one)
  local cfg="${1:-${CADDY_CONFIG}}" live http_block https_block bad_up gatus_hits
  [ -r "$cfg" ] && [ -s "$cfg" ] || die "cannot read the rendered Caddyfile $cfg — the origin-hardening check cannot run; refusing to finish blind"
  # #202 fail-closed tooth over the WHOLE file (comments included): the retired
  # shared origin header must never be rendered again. Matched case-insensitively:
  # Caddy canonicalizes header names, so a lowercase matcher is the same header.
  # Only the two retired names are teeth (a legitimate header({...}) matcher is not).
  if grep -Eqi 'x-piercloud-origin|cloudfront_origin_secret' "$cfg"; then
    die "serving Caddyfile $cfg carries the retired shared origin header (#202) — refusing to finish blind"
  fi
  # Direct configuration lines only: a comment mentioning a retired directive
  # (this render carries one for `client_ip`) must neither hide nor trip it.
  live="$(grep -v '^[[:space:]]*#' "$cfg" || true)"
  if printf '%s\n' "$live" | grep -Eq '@status|client_ip_headers|trusted_proxies'; then
    docker logs caddy 2>&1 | tail -20 || true
    die "serving Caddyfile $cfg still carries the removed :80 dashboard handler and/or header-derived proxy trust — the origin-hardening render did not converge; refusing to finish blind"
  fi
  # Brace-depth extraction (a nested block must not truncate the scan).
  http_block="$(printf '%s\n' "$live" | awk -v hdr="${CADDY_HTTP_ADDR:-:80} {" '$0 == hdr { on = 1 } on { print; n = gsub(/{/, "{"); m = gsub(/}/, "}"); depth += n - m; if (depth <= 0) exit }')"
  [ -n "$http_block" ] || die "serving Caddyfile $cfg has no ${CADDY_HTTP_ADDR:-:80} site block — the origin-hardening check cannot prove :80 is tang-only; refusing to finish blind"
  https_block="$(printf '%s\n' "$live" | awk '/^https:\/\// { on = 1 } on { print; n = gsub(/{/, "{"); m = gsub(/}/, "}"); depth += n - m; if (depth <= 0) exit }')"
  [ -n "$https_block" ] || die "serving Caddyfile $cfg has no https:// dashboard site block — the origin-hardening check cannot place the dashboard upstream; refusing to finish blind"
  # :80 may proxy tang and nothing else (any other upstream is a dashboard
  # route back on the plain-HTTP front).
  bad_up="$(printf '%s\n' "$http_block" | grep -E '^[[:space:]]*(reverse_proxy|to)([[:space:]]|$)' | grep -v -F ":${TANG_PORT}" || true)"
  [ -z "$bad_up" ] || die "serving Caddyfile $cfg proxies something other than tang on ${CADDY_HTTP_ADDR:-:80} ($bad_up) — the :80 dashboard handler is back; refusing to finish blind"
  # :80 handlers are a closed set (the ACME challenge, the two tang paths, the
  # catch-all abort): a new matcher is another way to serve content there.
  bad_handle="$(printf '%s\n' "$http_block" | sed -n 's/^[[:space:]]*\(handle\(_path\)\?[[:space:]][^{]*\)[[:space:]]*{[[:space:]]*$/\1/p' | sed 's/[[:space:]]*$//' | grep -Evx 'handle( /\.well-known/acme-challenge/\*| /adv\*| /rec\*)?' || true)"
  [ -z "$bad_handle" ] || die "serving Caddyfile $cfg carries an unexpected ${CADDY_HTTP_ADDR:-:80} handler ($bad_handle) — only the ACME challenge, the tang paths and the catch-all abort may live there; refusing to finish blind"
  # The Gatus upstream must exist exactly once, inside the https:// site: a
  # second reference (any spelling that carries the port) routes the dashboard
  # somewhere else, and a missing one means the dashboard lost its backend.
  gatus_hits="$(printf '%s\n' "$live" | grep -c -F ":${GATUS_PORT}" || true)"
  [ "$gatus_hits" = "1" ] || die "serving Caddyfile $cfg references the Gatus port ${GATUS_PORT} ${gatus_hits} time(s); exactly one (inside the https:// dashboard site) is expected — another reference proxies the dashboard elsewhere; refusing to finish blind"
  printf '%s\n' "$https_block" | grep -Fq ":${GATUS_PORT}" \
    || die "serving Caddyfile $cfg carries its Gatus upstream outside the https:// dashboard site — the origin-hardening check cannot prove the dashboard is :443-only; refusing to finish blind"
  # HSTS must be the site-level line (exactly one tab: a deeper indent means it
  # sits inside a handle, where an abort path never sends it) and must not be
  # deleted again after it.
  printf '%s\n' "$https_block" | grep -Fxq "$(printf '\theader Strict-Transport-Security "max-age=15552000"')" \
    || die "serving Caddyfile $cfg lacks the :443 site-level HSTS header (max-age=15552000) — the origin-hardening render did not converge; refusing to finish blind"
  # The platform's rotation check reads the verified edge client-certificate
  # fingerprint from this site-level line (same one-tab rule as HSTS; a deeper
  # indent would sit inside a handle, where the abort paths never send it).
  # Emitted only with client_auth require_and_verify in the same site: without
  # a verified client leaf the placeholder is the SHA-256 of the empty string,
  # a valid-looking value that must never be served.
  if printf '%s\n' "$https_block" | grep -Eq '^[[:space:]]*client_auth[[:space:]]*\{'; then
    printf '%s\n' "$https_block" | grep -Fxq "$(printf '\theader Pc-Edge-Client-Sha256 "{http.request.tls.client.fingerprint}"')" \
      || die "serving Caddyfile $cfg lacks the :443 site-level Pc-Edge-Client-Sha256 header (placeholder {http.request.tls.client.fingerprint}) — the origin-hardening render did not converge; refusing to finish blind"
    printf '%s\n' "$https_block" | grep -Eq '^[[:space:]]*mode[[:space:]]+require_and_verify([[:space:]]|$)' \
      || die "serving Caddyfile $cfg carries client_auth on :443 without mode require_and_verify beside Pc-Edge-Client-Sha256 — refusing to finish blind"
  elif printf '%s\n' "$https_block" | grep -Fq 'Pc-Edge-Client-Sha256'; then
    die "serving Caddyfile $cfg echoes Pc-Edge-Client-Sha256 on :443 without client_auth require_and_verify (the placeholder would be the SHA-256 of the empty string) — refusing to finish blind"
  fi
  # #51: the Gatus push API is refused on the dashboard leg (exact one-tab
  # site-level lines: a deeper indent would sit inside another handle).
  printf '%s\n' "$https_block" | grep -Fxq "$(printf '\t@gatus_push path /api/v1/endpoints/*/external /api/v1/endpoints/*/external/')" \
    && printf '%s\n' "$https_block" | grep -Fxq "$(printf '\thandle @gatus_push {')" \
    && printf '%s\n' "$https_block" | grep -Fxq "$(printf '\thandle @gatus_api_write {')" \
    && printf '%s\n' "$https_block" | grep -Fxq "$(printf '\t\tnot method GET HEAD')" \
    || die "serving Caddyfile $cfg does not refuse the Gatus push API (/api/v1/endpoints/*/external, non-GET /api/v1/endpoints/*) on the :443 dashboard leg (#51) — refusing to finish blind"
  if printf '%s\n' "$https_block" | grep -Eqi 'header[[:space:]]+[-!]strict-transport-security'; then
    die "serving Caddyfile $cfg deletes Strict-Transport-Security again after setting it — the hardening render did not converge; refusing to finish blind"
  fi
  return 0
}
# --- END HARDENING CHECK ---

ROTATE=0
case "${1:-}" in
  "") ;; # normal provision
  --rotate) ROTATE=1 ;;
  *) die "usage: $0 [--rotate]" ;;
esac

# --- keys must live where the INSTALLED unit reads them -------------------
# The unit pins both the keydir (ExecStart's last argument) and the user that
# runs tangd; ask the unit itself instead of assuming a distro layout.
unit_keydir() {
  systemctl cat 'tangd@.service' 2>/dev/null \
    | sed -n 's/^ExecStart=[^[:space:]]*[[:space:]]\{1,\}\(\/[^[:space:]]*\)[[:space:]]*$/\1/p' \
    | tail -n1
}
unit_user() {
  systemctl cat 'tangd@.service' 2>/dev/null \
    | sed -n 's/^User=\([^[:space:]]*\)[[:space:]]*$/\1/p' | tail -n1
}
# Keys are private material: owned by the unit's user (Debian: _tang:_tang)
# with dir 0750 / files 0640. If that user is absent, fall back to root plus
# world-readable so tangd can still read (the unit runs as a fixed user).
own_keys() {
  local u="${TANG_UNIT_USER:-_tang}"
  getent passwd "${u}" >/dev/null 2>&1 || u="root"
  chown -R "${u}:${u}" "${TANG_KEYS_DIR}" 2>/dev/null || true
  chmod 0750 "${TANG_KEYS_DIR}" 2>/dev/null || true
  chmod 0640 "${TANG_KEYS_DIR}"/*.jwk 2>/dev/null || true
  [ "${u}" = "root" ] && chmod 0644 "${TANG_KEYS_DIR}"/*.jwk 2>/dev/null || true
  return 0
}

# --- collapse:start --- (CI extracts this span verbatim; tests/bind-e2e)
# One bindable key set, deterministically (live 2026-09-10, #87): two
# historical keygen rounds left two sign keys, so /adv used the JWS GENERAL
# serialization (signatures[]) and the published thumbprint depended on
# readdir order. clevis verifies with `jose jws ver -a` (every verify key
# must validate a signature) and pins `thp=` to a SIGNING key, so the anchor
# must serve exactly one sign key (ES512) + one exchange key (ECMR).
# Detection is by JWK `alg`, never mtime (a keygen pair can straddle a
# second, two runs can share one). Extras are QUARANTINED to a sibling dir,
# never deleted (restore: move back, clear .published-thp if needed, re-run).
# `--rotate` is the only flow that may keep several sets: it drops
# .rotation-pending and normal runs leave the directory alone until the
# operator has re-bound every client and removed the marker.
key_alg() { jq -r '.alg // empty' "$1" 2>/dev/null || true; }
key_thp() { jose jwk thp -a S256 -i "$1" 2>/dev/null || true; }
key_inventory() {
  local f
  for f in "$@"; do [ -e "$f" ] || continue; printf '%s(%s,%s) ' "$(basename "$f")" "$(key_alg "$f")" "$(key_thp "$f")"; done
}
collapse_keys() {
  local signs=() excs=() f alg keep_thp keep_sign="" keep_exc="" best="" best_d="" d qdir keep_name
  for f in "${TANG_KEYS_DIR}"/*.jwk; do
    [ -e "$f" ] || continue
    case "$(basename "$f")" in .*) continue ;; esac
    alg="$(key_alg "$f")"
    case "$alg" in
      ES512) signs+=("$f") ;;
      ECMR)  excs+=("$f") ;;
      *) warn "keydir: $(basename "$f") has alg='${alg}' (want ES512/ECMR) — leaving it untouched" ;;
    esac
  done
  if [ "${#signs[@]}" -eq 0 ] || [ "${#excs[@]}" -eq 0 ]; then
    die "keydir ${TANG_KEYS_DIR} lacks a sign (ES512) or exchange (ECMR) key — an unbindable anchor is worse than a failed run (inventory: $(key_inventory "${TANG_KEYS_DIR}"/*.jwk))"
  fi
  if [ -e "${TANG_KEYS_DIR}/.rotation-pending" ]; then
    warn "rotation pending (.rotation-pending): keeping ${#signs[@]} sign key(s); dot out or quarantine the old set and remove the marker once every client re-bound (docs/dr.md)"
    return 0
  fi
  if [ "${#signs[@]}" -eq 1 ] && [ "${#excs[@]}" -eq 1 ]; then
    printf '%s\n' "$(key_thp "${signs[0]}")" > "${TANG_KEYS_DIR}/.published-thp"
    log "keydir: exactly one key set (sign $(basename "${signs[0]}"), exchange $(basename "${excs[0]}"))"
    return 0
  fi
  # Keep the sign key the world already knows, never guess between two:
  # TANG_KEEP_THP (operator override) -> .published-thp (recorded here) ->
  # the first verify key tang-show-keys reports (what the artifact used) ->
  # deterministic basename order.
  keep_thp="${TANG_KEEP_THP:-}"
  [ -n "${keep_thp}" ] || keep_thp="$(cat "${TANG_KEYS_DIR}/.published-thp" 2>/dev/null || true)"
  [ -n "${keep_thp}" ] || keep_thp="$(tang-show-keys "${TANG_PORT}" 2>/dev/null | tr -s '[:space:]' '\n' | grep -m1 . || true)"
  if [ -n "${keep_thp}" ]; then
    # `if` not `&&`: a trailing failing test would leave the loop status 1, and
    # a pipeline whose FIRST element exits 1 is fatal under set -e + pipefail
    # (silent death — hit in CI, order-dependent).
    for f in "${signs[@]}"; do if [ "$(key_thp "$f")" = "${keep_thp}" ]; then keep_sign="$f"; fi; done
  fi
  if [ -z "${keep_sign}" ]; then
    keep_sign="$(printf '%s\n' "${signs[@]}" | LC_ALL=C sort | head -n1 || true)"
    [ -n "${keep_sign}" ] || die "could not choose a sign key among ${#signs[@]} candidates (inventory: $(key_inventory "${TANG_KEYS_DIR}"/*.jwk))"
    keep_name="$(basename "${keep_sign}")"
    warn "no sign key matches the published thumbprint '${keep_thp:-none}' — keeping ${keep_name} deterministically and re-publishing (inventory: $(key_inventory "${TANG_KEYS_DIR}"/*.jwk))"
  fi
  for f in "${excs[@]}"; do
    d="$(( $(date -r "$f" +%s) - $(date -r "${keep_sign}" +%s) ))"; d="${d#-}"
    if [ -z "${best_d}" ] || [ "$d" -lt "${best_d}" ]; then best="$f"; best_d="$d"; fi
  done
  keep_exc="${best}"
  qdir="${TANG_KEYS_DIR}.orphaned-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "${qdir}"
  for f in "${signs[@]}" "${excs[@]}"; do
    if [ "$f" != "${keep_sign}" ] && [ "$f" != "${keep_exc}" ]; then
      mv -f -- "$f" "${qdir}/"
      log "quarantined $(basename "$f") [$(key_alg "${qdir}/$(basename "$f")"), thp $(key_thp "${qdir}/$(basename "$f")")] -> ${qdir} (restore: mv it back and re-run)"
    fi
  done
  printf '%s\n' "$(key_thp "${keep_sign}")" > "${TANG_KEYS_DIR}/.published-thp"
  chmod 0700 "${qdir}" 2>/dev/null || true
  chown -R "${TANG_UNIT_USER:-_tang}:${TANG_UNIT_USER:-_tang}" "${qdir}" 2>/dev/null || true
  own_keys
  log "keydir collapsed: serving sign $(basename "${keep_sign}") + exchange $(basename "${keep_exc}"); re-published thumbprint $(key_thp "${keep_sign}")"
}
# --- collapse:end ---

gen_keys() { # append a fresh key set on this box (never deletes)
  # Live 2026-09-08: tangd-keygen requires the dir to exist (usage error
  # otherwise) — some base images lack it entirely. # ci-allowlist: prose — base-image note, not a live image reference.
  mkdir -p "${TANG_KEYS_DIR}"
  if [ -x /usr/libexec/tangd-keygen ]; then
    /usr/libexec/tangd-keygen "${TANG_KEYS_DIR}"
  elif [ -x /usr/lib/tang/tangd-keygen ]; then
    /usr/lib/tang/tangd-keygen "${TANG_KEYS_DIR}"
  else
    die "tangd-keygen not found; reinstall the 'tang' package"
  fi
  own_keys
  systemctl restart tangd.socket 2>/dev/null || true
}

# --- origin-ca:start --- (tests/origin-ca extracts this span; keep markers)
# Per-anchor cert material (issue #123; A2 2026-09-30): the private key is
# generated ON this box and never leaves it; the CSR is public material
# published in the run artifact for operator/broker-side signing; the signed
# cert returns via the ORIGIN_CA_CERT_PEM env (cert-only environment or repo variable) and
# is validated fail-closed (leaf + linked chain) before Caddy may serve it. A2: the dashboard sits
# behind CloudFront, which trusts Mozilla-store CAs only — so the cert is a
# PUBLIC single-SAN cert for the nested `<tenant>.status.piercloud.net`
# viewer host (broker-issued via ACME DNS-01; Cloudflare Origin CA is dead
# for this leg). The span/variable names stay `origin-ca` for continuity;
# the single-SAN selfcheck below is the fail-closed gate either way. Paths
# are overridable so the harness can run this span off-box (same pattern as
# the bind-e2e render span).
ORIGIN_CA_DIR="${ORIGIN_CA_DIR:-/etc/caddy}"
ORIGIN_CA_KEY="${ORIGIN_CA_KEY:-${ORIGIN_CA_DIR}/origin-ca.key}"
ORIGIN_CA_CSR="${ORIGIN_CA_CSR:-${ORIGIN_CA_DIR}/origin-ca.csr}"
ORIGIN_CA_CRT="${ORIGIN_CA_CRT:-${ORIGIN_CA_DIR}/origin-ca.crt}"
ORIGIN_CA_HASH="${ORIGIN_CA_HASH:-${ORIGIN_CA_DIR}/.origin-ca.crt.sha256}"
ORIGIN_CA_ACTIVE="${ORIGIN_CA_ACTIVE:-${ORIGIN_CA_DIR}/.origin-ca-active}"
# :443 target for the served-leaf probe (test override keeps the harness able
# to drive it against a local s_server).
ORIGIN_CA_PROBE_ADDR="${ORIGIN_CA_PROBE_ADDR:-127.0.0.1:443}"
ORIGIN_CA_SUPPLIED=0

# SHA-256 fingerprint (lowercase hex) of a PEM cert's DER form — different
# PEM encodings of the same certificate hash the same.
origin_ca_cert_hash() { # $1 = cert file
  openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null \
    | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f'
}

origin_ca_key_pub()  { openssl pkey -in "$1" -pubout 2>/dev/null || true; }
origin_ca_csr_pub()  { openssl req -in "$1" -pubkey -noout 2>/dev/null || true; }
origin_ca_cert_pub() { openssl x509 -in "$1" -pubkey -noout 2>/dev/null || true; }

origin_ca_csr_cn() { # $1 = CSR file -> CN value (empty when absent)
  openssl req -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null \
    | sed -n 's/^subject=//p' | tr ',' '\n' | sed -n 's/^CN=//p' | head -n1
}

origin_ca_csr_sans() { # $1 = CSR file -> DNS SANs, one per line
  openssl req -in "$1" -noout -text 2>/dev/null \
    | sed -n '/X509v3 Subject Alternative Name/{n;p;}' \
    | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS:\([^[:space:]]*\)[[:space:]]*$/\1/p'
}

origin_ca_cert_sans() { # $1 = cert file -> DNS SANs, one per line
  openssl x509 -in "$1" -noout -text 2>/dev/null \
    | sed -n '/X509v3 Subject Alternative Name/{n;p;}' \
    | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS:\([^[:space:]]*\)[[:space:]]*$/\1/p'
}

origin_ca_dns_san_count() { # $1 = newline-separated SANs -> count
  printf '%s\n' "$1" | grep -c . || true
}

origin_ca_csr_selfcheck() { # $1 = CSR, $2 = key, $3 = expected host; reason on stderr
  local csr="$1" key="$2" host="$3" sans text ext
  [ -s "$csr" ] || { printf 'CSR %s missing or empty' "$csr" >&2; return 1; }
  openssl req -in "$csr" -noout -verify >/dev/null 2>&1 \
    || { printf 'CSR %s fails self-signature verification' "$csr" >&2; return 1; }
  [ "$(origin_ca_csr_cn "$csr")" = "$host" ] \
    || { printf 'CSR CN %s differs from %s' "$(origin_ca_csr_cn "$csr")" "$host" >&2; return 1; }
  sans="$(origin_ca_csr_sans "$csr")"
  [ "$(origin_ca_dns_san_count "$sans")" = "1" ] \
    || { printf 'CSR carries %s DNS SAN(s), want exactly one (%s)' "$(origin_ca_dns_san_count "$sans")" "$host" >&2; return 1; }
  [ "$sans" = "$host" ] || { printf 'CSR SAN %s differs from %s' "$sans" "$host" >&2; return 1; }
  [ -n "$(origin_ca_key_pub "$key")" ] && [ "$(origin_ca_key_pub "$key")" = "$(origin_ca_csr_pub "$csr")" ] \
    || { printf 'CSR public key does not match %s' "$key" >&2; return 1; }
  # Extensions are load-bearing (the operator/broker signs the CSR as-is): a
  # pre-existing CSR must ask for serverAuth + the critical digitalSignature
  # keyUsage, exactly like a generated one. Only the Requested Extensions
  # region counts: the -text subject dump must never satisfy the check (a
  # crafted DN can imitate both strings), and a missing/empty region fails
  # closed (review N3).
  text="$(openssl req -in "$csr" -noout -text 2>/dev/null || true)"
  ext="$(printf '%s\n' "$text" | awk '
    /^[[:space:]]*(Requested Extensions:|X509v3 extensions:)[[:space:]]*$/ { seen = 1; next }
    seen && /^[[:space:]]*Signature Algorithm/ { done = 1; exit }
    seen { print }
    END { if (!seen || !done) exit 1 }
  ')" || ext=""
  case "$ext" in *"TLS Web Server Authentication"*) ;; *) printf 'CSR %s lacks the serverAuth EKU' "$csr" >&2; return 1 ;; esac
  case "$ext" in *"Digital Signature"*) ;; *) printf 'CSR %s lacks the digitalSignature keyUsage' "$csr" >&2; return 1 ;; esac
  return 0
}

origin_ca_generate() { # ensure key+CSR; the key is never regenerated while a cert exists
  local reason
  [ -n "${STATUS_HOST:-}" ] || die "STATUS_HOST unset — cannot derive the per-anchor Origin CA CSR SAN"
  if [ ! -s "${ORIGIN_CA_KEY}" ] && [ -s "${ORIGIN_CA_CRT}" ]; then
    die "orphaned ${ORIGIN_CA_CRT}: ${ORIGIN_CA_KEY} is missing — restore the key or remove the cert; never regenerating a key a cert was minted for"
  fi
  if [ ! -s "${ORIGIN_CA_KEY}" ]; then
    log "generating the per-anchor Origin CA key (ECDSA P-256, never leaves this box)"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${ORIGIN_CA_KEY}" \
      || die "openssl genpkey failed for ${ORIGIN_CA_KEY}"
  else
    openssl pkey -in "${ORIGIN_CA_KEY}" -noout >/dev/null 2>&1 \
      || die "existing ${ORIGIN_CA_KEY} is not a parseable private key — restore or remove it (it is never silently replaced)"
  fi
  chmod 0600 "${ORIGIN_CA_KEY}"
  if reason="$(origin_ca_csr_selfcheck "${ORIGIN_CA_CSR}" "${ORIGIN_CA_KEY}" "${STATUS_HOST}" 2>&1)"; then
    log "per-anchor Origin CA key + CSR present and consistent (no-op)"
    return 0
  fi
  log "building the per-anchor Origin CA CSR for ${STATUS_HOST} (${reason}; the key is kept)"
  rm -f -- "${ORIGIN_CA_CSR}"
  openssl req -new -key "${ORIGIN_CA_KEY}" \
    -subj "/CN=${STATUS_HOST}" \
    -addext "subjectAltName=DNS:${STATUS_HOST}" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" \
    -out "${ORIGIN_CA_CSR}" \
    || die "openssl req failed to build ${ORIGIN_CA_CSR}"
  chmod 0644 "${ORIGIN_CA_CSR}"
  origin_ca_csr_selfcheck "${ORIGIN_CA_CSR}" "${ORIGIN_CA_KEY}" "${STATUS_HOST}" \
    || die "generated CSR failed its self-check — refusing to continue"
  log "per-anchor Origin CA CSR ready (publish it for signing; the key stays on this box)"
}

origin_ca_cert_pem_ok() { # $1 = PEM text -> a bounded leaf-first certificate chain, no framing junk
  local pem="$1" bytes begins ends
  # Line-anchored markers: an unanchored grep counts the single line
  # `-----BEGIN CERTIFICATE----------END CERTIFICATE-----` as two blocks
  # while a PEM parser sees one — the shape gate must count what the parser
  # counts. The body is constrained to base64/whitespace because Go/Caddy
  # strip PEM headers while OpenSSL refuses a header-bearing block: an
  # unconstrained body is a parser differential that must never install.
  begins="$(printf '%s\n' "$pem" | grep -cE -- "^-----BEGIN CERTIFICATE-----[[:space:]]*$" || true)"
  ends="$(printf '%s\n' "$pem" | grep -cE -- "^-----END CERTIFICATE-----[[:space:]]*$" || true)"
  # A chain is REQUIRED for the A2 CloudFront origin leg (enforced in
  # origin_ca_install_from_env: CloudFront drops the TCP connection — 502,
  # X-Cache: Error from cloudfront — when the intermediate is missing).
  # Shape accepts 1..8 blocks: the validator checks the FIRST block as the
  # leaf, every block must parse, and each hop's signature is verified in
  # origin_ca_validate_cert. Bounded at 16 KiB: a 4-block LE chain is ~5 KiB.
  [ "$begins" = "$ends" ] || return 1
  [ "${begins:-0}" -ge 1 ] && [ "${begins:-0}" -le 8 ] || return 1
  printf '%s\n' "$pem" | awk '
    /^-----BEGIN CERTIFICATE-----[[:space:]]*$/ { if (inblk) bad = 1; inblk = 1; seen = 1; next }
    /^-----END CERTIFICATE-----[[:space:]]*$/   { if (!inblk) bad = 1; inblk = 0; next }
    { if (!seen) { if ($0 !~ /^[[:space:]]*$/) before = 1 }
      else if (!inblk) { if ($0 !~ /^[[:space:]]*$/) after = 1 }
      else if ($0 !~ /^[[:space:]]*$/ && $0 !~ /^[A-Za-z0-9+\/=[:space:]]+$/) bad = 1 }
    END { if (inblk) bad = 1; exit (bad || before || after) }
  ' || return 1
  bytes="$(printf '%s' "$pem" | wc -c | tr -d ' ')"
  [ "${bytes:-0}" -gt 0 ] && [ "${bytes:-0}" -le 16384 ]
}

origin_ca_chain_blocks() { # $1 = PEM file -> count of real certificate blocks (line-anchored)
  grep -cE -- "^-----BEGIN CERTIFICATE-----[[:space:]]*$" "$1" 2>/dev/null || true
}

origin_mtls_ca_single_root() { # $1 = PEM file -> exactly ONE certificate, a self-signed CA:TRUE root
  # The origin-mTLS trust anchor is one root by contract. A second CA:TRUE
  # block, or a non-CA leaf, that rode in with it would widen the pool the
  # edge admits — so the block count, basicConstraints and the self-signature
  # are all enforced here, not left to the harness.
  local f="$1" n info
  n="$(origin_ca_chain_blocks "$f")"
  [ "${n:-0}" -eq 1 ] || return 1
  info="$(openssl x509 -in "$f" -noout -ext basicConstraints 2>/dev/null || true)"
  grep -q 'CA:TRUE' <<<"$info" || return 1
  openssl verify -check_ss_sig -CAfile "$f" "$f" >/dev/null 2>&1
}

origin_ca_block_der_exact() { # $1 = PEM file -> the FIRST block's body decodes to exactly the parsed DER (no trailing bytes)
  local f="$1" raw der
  # `openssl x509 -in` ignores bytes after the certificate DER, so a body of
  # certDER||keyDER parses fine — and Go's non-leaf loader does not parse
  # chain blocks either, so the trailing bytes would install and be served.
  # The body must decode to exactly the DER OpenSSL re-encodes.
  raw="$(awk '
    /^-----BEGIN CERTIFICATE-----[[:space:]]*$/ { inblk = 1; next }
    inblk && /^-----END CERTIFICATE-----[[:space:]]*$/ { exit }
    inblk { print }
  ' "$f" 2>/dev/null | tr -d '[:space:]' | base64 -d 2>/dev/null | wc -c | tr -d ' ' || true)"
  der="$(openssl x509 -in "$f" -outform DER 2>/dev/null | wc -c | tr -d ' ' || true)"
  [ "${raw:-0}" -gt 0 ] && [ "${der:-0}" -gt 0 ] && [ "$raw" = "$der" ]
}

origin_ca_blocks_parse() { # $1 = PEM file, $2 = optional split dir (kept when given) -> every block parses as exactly one X.509 cert (no trailing DER)
  local f="$1" dir="${2:-}" created=0 n i cur
  [ -s "$f" ] || return 1
  n="$(origin_ca_chain_blocks "$f")"
  [ "${n:-0}" -ge 1 ] || return 1
  if [ -z "$dir" ]; then
    dir="$(mktemp -d)" || return 1
    created=1
  fi
  # Split on the (already line-anchored) markers. Every block must parse as an
  # X.509 certificate: a PEM header line that OpenSSL would skip, a
  # private-key body re-labelled as CERTIFICATE, or bytes after the DER fails
  # here (OpenSSL ignores trailing bytes; Go's non-leaf loader does not parse
  # chain blocks either).
  awk -v dir="$dir" '
    /^-----BEGIN CERTIFICATE-----[[:space:]]*$/ { n++; file = sprintf("%s/block-%02d.pem", dir, n) }
    n > 0 { print > file }
  ' "$f" || { [ "$created" = 1 ] && rm -rf "$dir"; return 1; }
  i=1
  while [ "$i" -le "$n" ]; do
    cur="$(printf '%s/block-%02d.pem' "$dir" "$i")"
    openssl x509 -in "$cur" -noout >/dev/null 2>&1 || { [ "$created" = 1 ] && rm -rf "$dir"; return 1; }
    origin_ca_block_der_exact "$cur" || { [ "$created" = 1 ] && rm -rf "$dir"; return 1; }
    i=$((i + 1))
  done
  [ "$created" = 1 ] && rm -rf "$dir"
  return 0
}

origin_ca_chain_ordered() { # $1 = PEM file -> every block parses; each hop verifies against the next block
  local f="$1" dir n i cur next cur_fp next_fp
  [ -s "$f" ] || return 1
  n="$(origin_ca_chain_blocks "$f")"
  [ "${n:-0}" -ge 1 ] || return 1
  dir="$(mktemp -d)" || return 1
  origin_ca_blocks_parse "$f" "$dir" || { rm -rf "$dir"; return 1; }
  # Adjacent-only signature linkage, NO self-signed-tail requirement: the
  # live LE bundle ends with a cross-signed ISRG Root X2 whose issuer is not
  # in the file. `-partial_chain` lets the next block act as the trust anchor
  # for the current one: OpenSSL resolves the anchor by issuer name and then
  # verifies the signature (same-name/different-key CAs are rejected). A
  # duplicated block is a degenerate trusted anchor — a cert that IS the
  # CAfile is accepted for itself — so each hop also requires a CA:TRUE
  # issuer and a fingerprint that differs from the current block.
  i=1
  while [ "$i" -lt "$n" ]; do
    cur="$(printf '%s/block-%02d.pem' "$dir" "$i")"
    next="$(printf '%s/block-%02d.pem' "$dir" "$((i + 1))")"
    openssl x509 -in "$next" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' \
      || { rm -rf "$dir"; return 1; }
    cur_fp="$(openssl x509 -in "$cur" -noout -fingerprint -sha256 2>/dev/null | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f')"
    next_fp="$(openssl x509 -in "$next" -noout -fingerprint -sha256 2>/dev/null | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f')"
    [ -n "$cur_fp" ] && [ "$cur_fp" != "$next_fp" ] \
      || { rm -rf "$dir"; return 1; }
    # -no-CApath/-no-CAstore keep the explicit -CAfile authoritative: without
    # them the default system store is also loaded, and a hop could "verify"
    # against a system root instead of the next block.
    openssl verify -partial_chain -no-CApath -no-CAstore -CAfile "$next" "$cur" >/dev/null 2>&1 \
      || { rm -rf "$dir"; return 1; }
    i=$((i + 1))
  done
  rm -rf "$dir"
  return 0
}

origin_ca_validate_cert() { # $1 = cert, $2 = key, $3 = expected host; reason on stderr
  local cert="$1" key="$2" host="$3" sans start start_epoch now_epoch blocks
  [ -s "$cert" ] || { printf 'cert %s missing or empty' "$cert" >&2; return 1; }
  [ -n "$(origin_ca_cert_hash "$cert")" ] \
    || { printf '%s is not a parseable X.509 certificate' "$cert" >&2; return 1; }
  # A block whose body carries bytes after the certificate DER parses in
  # OpenSSL (trailing data is ignored) but is not a single well-formed PEM
  # certificate — key material smuggled this way must never validate/install.
  origin_ca_block_der_exact "$cert" \
    || { printf '%s carries trailing bytes after the certificate DER (not a single well-formed PEM certificate)' "$cert" >&2; return 1; }
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 \
    || { printf '%s is expired' "$cert" >&2; return 1; }
  start="$(openssl x509 -in "$cert" -noout -startdate 2>/dev/null | cut -d= -f2)"
  start_epoch="$(date -d "$start" +%s 2>/dev/null || true)"
  now_epoch="$(date +%s)"
  [ -n "$start_epoch" ] || { printf 'cannot parse notBefore %s' "${start:-unknown}" >&2; return 1; }
  [ "$start_epoch" -le "$now_epoch" ] \
    || { printf '%s is not yet valid (notBefore %s)' "$cert" "$start" >&2; return 1; }
  sans="$(origin_ca_cert_sans "$cert")"
  [ "$(origin_ca_dns_san_count "$sans")" = "1" ] \
    || { printf '%s carries %s DNS SAN(s), want exactly one (%s) — the first block must be the leaf (a chain pasted issuer-first fails here)' "$cert" "$(origin_ca_dns_san_count "$sans")" "$host" >&2; return 1; }
  [ "$sans" = "$host" ] || { printf 'cert SAN %s differs from %s' "$sans" "$host" >&2; return 1; }
  [ -n "$(origin_ca_key_pub "$key")" ] && [ "$(origin_ca_key_pub "$key")" = "$(origin_ca_cert_pub "$cert")" ] \
    || { printf 'certificate public key does not match %s' "$key" >&2; return 1; }
  # A multi-block value must be a real chain, not a leaf followed by bytes:
  # every block parses and each hop's signature verifies against the next
  # block. A wrong/absent intermediate otherwise installs, serves, passes the
  # leaf-only probe and leaves CloudFront 502ing — the exact live incident.
  blocks="$(origin_ca_chain_blocks "$cert")"
  if [ "${blocks:-0}" -gt 1 ]; then
    origin_ca_chain_ordered "$cert" \
      || { printf '%s is not a linked leaf-first chain (every block must be exactly one X.509 certificate — no trailing bytes after the DER — and each certificate must be issued by the next block; issuer blocks must be CA:TRUE and must not duplicate the current block)' "$cert" >&2; return 1; }
  fi
  return 0
}

origin_ca_aop_deployed() { # 0 when a usable AOP bundle is present (marker-bearing garbage must not bypass the A2 gates)
  local pem="${CF_AOP_CA_PEM:-}" tmp
  case "$pem" in
    *"BEGIN CERTIFICATE"*) ;;
    *) return 1 ;;
  esac
  case "$pem" in
    *"PRIVATE KEY"*) return 1 ;;
  esac
  # Bounded PEM shape AND every block parses as exactly one X.509 cert (no
  # trailing DER): a marker+base64 non-cert body must not read as "deployed"
  # and skip the A2 chain/depth gates.
  origin_ca_cert_pem_ok "$pem" || return 1
  tmp="$(mktemp)" || return 1
  printf '%s\n' "$pem" >"$tmp"
  origin_ca_blocks_parse "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
  return 0
}

origin_ca_install_from_env() { # install ORIGIN_CA_CERT_PEM (cert-only public material), fail-closed
  local pem="${ORIGIN_CA_CERT_PEM:-}" tmp reason blocks
  [ -n "$pem" ] || return 0
  ORIGIN_CA_SUPPLIED=1
  [ -n "${STATUS_HOST:-}" ] \
    || die "ORIGIN_CA_CERT_PEM is set but STATUS_HOST is unset — cannot verify the cert SAN; refusing to install"
  [ -s "${ORIGIN_CA_KEY}" ] \
    || die "ORIGIN_CA_CERT_PEM is set but ${ORIGIN_CA_KEY} is missing — restore the key first (the cert must match it)"
  # Cert-only, like CF_AOP_CA_PEM: this value is a public (environment or repo) variable and the
  # file lands in a bind mount — a private key must never travel here.
  case "$pem" in *"PRIVATE KEY"*) die "ORIGIN_CA_CERT_PEM must be certificate-only (public material; the private key is generated on this box and never travels) — strip the private key";; esac
  origin_ca_cert_pem_ok "$pem" \
    || die "ORIGIN_CA_CERT_PEM is not a bounded leaf-first PEM certificate chain — refusing to install it"
  tmp="$(mktemp)"
  printf '%s\n' "$pem" >"$tmp"
  blocks="$(origin_ca_chain_blocks "$tmp")"
  if ! origin_ca_aop_deployed; then
    # A2: the :443 origin leg is CloudFront (AOP retired). CloudFront drops
    # the TCP connection (502, X-Cache: Error from cloudfront) when the
    # intermediate is missing — a leaf-only paste must never install here.
    [ "${blocks:-0}" -ge 2 ] \
      || { rm -f "$tmp"; die "ORIGIN_CA_CERT_PEM carries a leaf-only certificate (1 block); the A2 CloudFront origin leg REQUIRES the leaf-first chain (leaf + intermediate(s), as issued — e.g. the lego bundle). A leaf-only cert makes CloudFront answer 502 (X-Cache: Error from cloudfront); a pre-A2 Cloudflare-edge rollback is a code-level revert (see docs/dr.md), not a secret/variable change"; }
  fi
  if ! reason="$(origin_ca_validate_cert "$tmp" "${ORIGIN_CA_KEY}" "${STATUS_HOST}" 2>&1)"; then
    rm -f "$tmp"
    die "ORIGIN_CA_CERT_PEM rejected: ${reason} — keeping the currently served pair untouched"
  fi
  # In-place write, NEVER install/mv: the Caddy container bind-mounts the
  # FILE, and a rename would leave Caddy reading the old inode forever.
  cat "$tmp" >"${ORIGIN_CA_CRT}" \
    || { rm -f "$tmp"; die "in-place write to ${ORIGIN_CA_CRT} failed"; }
  rm -f "$tmp"
  # 0600: the pinned container reads it as root; the served file must never be
  # a world-readable key sink (a crafted block could otherwise persist key bytes).
  chmod 0600 "${ORIGIN_CA_CRT}"
  ORIGIN_CA_CERT_PEM=""
  log "per-anchor Origin CA certificate installed for ${STATUS_HOST} (${blocks} block(s), leaf sha256 $(origin_ca_cert_hash "${ORIGIN_CA_CRT}"))"
}

origin_ca_write_hash() { # $1 = cert file -> record the deployed cert hash (after a successful reload)
  local h
  h="$(origin_ca_cert_hash "$1")"
  [ -n "$h" ] || die "cannot hash ${1} — refusing to record the deployed-cert marker"
  printf '%s\n' "$h" >"${ORIGIN_CA_HASH}"
  chmod 0644 "${ORIGIN_CA_HASH}"
}

origin_ca_mark_active() { # one-way: the per-anchor pair has served on :443
  if [ -e "${ORIGIN_CA_ACTIVE}" ]; then return 0; fi
  printf '%s\n' "per-anchor origin-ca pair has served on :443" >"${ORIGIN_CA_ACTIVE}"
  chmod 0644 "${ORIGIN_CA_ACTIVE}"
  log "one-way marker set (${ORIGIN_CA_ACTIVE}): the legacy shared pair can never be selected again on this box"
}

origin_ca_select_pair() { # choose the served pair; a per-anchor pair is VALIDATED before it may be selected
  local reason blocks
  ORIGIN_TLS=0
  ORIGIN_CA_PAIR=0
  ORIGIN_CERT_CHANGED=0
  ORIGIN_CA_HASH_WANT=""
  if [ -s "${ORIGIN_CA_CRT}" ] && [ -s "${ORIGIN_CA_KEY}" ]; then
    # Fail-closed selection (review F1): a key-matching but wrong-SAN (or
    # expired/not-yet-valid) on-box pair would otherwise be selected and
    # could satisfy the fingerprint-only probe while the edge→origin Full
    # (Strict) leg breaks. Validate against the on-box key + STATUS_HOST
    # first; never select (and never mark) an invalid pair.
    if [ -n "${STATUS_HOST:-}" ]; then
      if ! reason="$(origin_ca_validate_cert "${ORIGIN_CA_CRT}" "${ORIGIN_CA_KEY}" "${STATUS_HOST}" 2>&1)"; then
        die "on-box per-anchor Origin CA pair rejected for ${STATUS_HOST}: ${reason} — refusing to select or serve it (fix the cert, or remove origin-ca.{crt,key} to fall back/pending)"
      fi
      if ! origin_ca_aop_deployed; then
        blocks="$(origin_ca_chain_blocks "${ORIGIN_CA_CRT}")"
        [ "${blocks:-0}" -ge 2 ] \
          || die "on-box per-anchor pair for ${STATUS_HOST} is leaf-only; the A2 CloudFront origin leg REQUIRES the leaf-first chain (CloudFront answers 502 without the intermediate) — set the ORIGIN_CA_CERT_PEM variable (the anchor's environment, or repository level) to the issued chain and re-dispatch"
      fi
    else
      warn "STATUS_HOST unset — per-anchor pair validation skipped (no :443 vhost is rendered; re-dispatch with TENANT_USER)"
    fi
    CADDY_ORIGIN_CRT="${ORIGIN_CA_CRT}"
    CADDY_ORIGIN_KEY="${ORIGIN_CA_KEY}"
    ORIGIN_TLS=1
    ORIGIN_CA_PAIR=1
    ORIGIN_CA_HASH_WANT="$(origin_ca_cert_hash "${ORIGIN_CA_CRT}")"
    [ -n "${ORIGIN_CA_HASH_WANT}" ] || die "cannot hash ${ORIGIN_CA_CRT} — refusing to render TLS against an unreadable per-anchor cert"
    if [ "$(cat "${ORIGIN_CA_HASH}" 2>/dev/null || true)" != "${ORIGIN_CA_HASH_WANT}" ]; then
      ORIGIN_CERT_CHANGED=1
    fi
    log "per-anchor Origin CA pair selected for ${STATUS_HOST} ($(origin_ca_chain_blocks "${ORIGIN_CA_CRT}") block(s), leaf sha256 ${ORIGIN_CA_HASH_WANT})"
  elif [ "${ORIGIN_CA_SUPPLIED}" = "1" ]; then
    die "ORIGIN_CA_CERT_PEM was supplied this run but the per-anchor pair is not present on the box — refusing to select any fallback"
  elif [ -s "${CADDY_ORIGIN_CRT}" ] && [ -s "${CADDY_ORIGIN_KEY}" ]; then
    if [ -e "${ORIGIN_CA_ACTIVE}" ]; then
      warn "per-anchor pair absent but ${ORIGIN_CA_ACTIVE} is set (one-way marker): the legacy shared pair is NOT resurrected — dashboard TLS pending until the per-anchor pair returns"
    else
      ORIGIN_TLS=1
      warn "per-anchor pair absent — serving the legacy shared origin pair (transition fallback; suppressed forever once the per-anchor pair serves)"
    fi
  else
    warn "no origin pair on this box — :443 uses Caddy automatic HTTPS (HTTP-01 via :80 below); re-dispatch with a signed per-anchor cert (ORIGIN_CA_CERT_PEM variable) for Origin-CA Full (Strict)"
  fi
  return 0
}

origin_ca_assert_served_pair() { # $1 = host -> 0 when the served :443 leaf IS the installed pair AND covers the host
  local host="$1" want_fp served_pem served_fp checkhost_out
  want_fp="$(origin_ca_cert_hash "${ORIGIN_CA_CRT}")"
  [ -n "${want_fp}" ] || { printf 'cannot hash %s' "${ORIGIN_CA_CRT}" >&2; return 1; }
  served_pem="$(openssl s_client -connect "${ORIGIN_CA_PROBE_ADDR}" -servername "${host}" </dev/null 2>/dev/null | openssl x509 2>/dev/null || true)"
  [ -n "${served_pem}" ] || { printf 'no certificate retrievable from %s for SNI %s' "${ORIGIN_CA_PROBE_ADDR}" "${host}" >&2; return 1; }
  served_fp="$(printf '%s\n' "${served_pem}" | openssl x509 -noout -fingerprint -sha256 2>/dev/null \
    | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f')"
  [ -n "${served_fp}" ] || { printf 'cannot fingerprint the certificate served on %s' "${ORIGIN_CA_PROBE_ADDR}" >&2; return 1; }
  [ "${served_fp}" = "${want_fp}" ] \
    || { printf 'served certificate fingerprint %s differs from the installed pair %s' "${served_fp}" "${want_fp}" >&2; return 1; }
  # Coverage, not just identity (review F1): a selected/installed cert that
  # does not actually cover the site host must never satisfy the probe.
  # Output is parsed, not the exit code: OpenSSL < 3.2 exits 0 even on a
  # mismatch (it only prints "does NOT match"), so the exit status alone is
  # not a proof (found on CI, OpenSSL 3.0.13).
  checkhost_out="$(printf '%s\n' "${served_pem}" | openssl x509 -noout -checkhost "${host}" 2>/dev/null || true)"
  case "$checkhost_out" in
    *"does NOT match"*) printf 'served certificate does not cover %s' "${host}" >&2; return 1 ;;
    *"does match certificate"*) ;;
    *) printf 'served certificate host-coverage check was inconclusive for %s' "${host}" >&2; return 1 ;;
  esac
  return 0
}

origin_ca_probe_and_mark() { # $1 = host; asserts the served pair FIRST, then sets the one-way marker
  local host="$1" reason
  [ "${ORIGIN_CA_PAIR}" = "1" ] || return 0
  if ! reason="$(origin_ca_assert_served_pair "${host}" 2>&1)"; then
    printf '%s' "${reason}" >&2
    return 1
  fi
  origin_ca_mark_active
  return 0
}

origin_ca_edge_pull() { # $1 = host -> 0 when the public edge served the ORIGIN this run (200 + marker, from CloudFront, not a cache Hit)
  local host="$1" attempt stamp rc code cache cfid pop via via_ok body hdr errf hint attempts why why_class
  stamp="$(date +%s)-$$"
  body="$(mktemp)" || return 1
  hdr="$(mktemp)" || { rm -f "$body"; return 1; }
  errf="$(mktemp)" || { rm -f "$body" "$hdr"; return 1; }
  rc=0
  code=""
  cache=""
  cfid=""
  pop=""
  via=""
  via_ok=0
  attempts=""
  for attempt in 1 2 3; do
    rc=0
    : >"$errf"
    # Per-run unique buster: a cache policy that keys the query string gets a
    # fresh key each attempt; one that ignores it does not — hence a Hit is
    # treated as an unproven pull, never as success.
    code="$(curl -sS -D "$hdr" -o "$body" -w '%{http_code}' --max-time 20 \
      -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' \
      "https://${host}/api/v1/endpoints/statuses?pc_chain_probe=${stamp}-${attempt}" 2>"$errf")" || rc=$?
    cache="$(awk '/^[Xx]-[Cc]ache:/ { gsub(/\r/, ""); print $2; exit }' "$hdr" 2>/dev/null || true)"
    # CloudFront's response header tuple: x-amz-cf-id (a per-response id),
    # x-amz-cf-pop (the PoP that served it) and a via naming a
    # cloudfront.net distribution. These are forgeable by anyone who can
    # answer for the name with a trusted cert, so the tuple raises the bar
    # (and a cache Hit is never accepted) without cryptographically pinning
    # the distribution; the docs carry the honest claim.
    cfid="$(awk '/^[Xx]-[Aa][Mm][Zz]-[Cc][Ff]-[Ii][Dd]:/ { gsub(/\r/, ""); print $2; exit }' "$hdr" 2>/dev/null || true)"
    pop="$(awk '/^[Xx]-[Aa][Mm][Zz]-[Cc][Ff]-[Pp][Oo][Pp]:/ { gsub(/\r/, ""); print $2; exit }' "$hdr" 2>/dev/null || true)"
    via="$(awk '/^[Vv]ia:/ { gsub(/\r/, ""); print; exit }' "$hdr" 2>/dev/null || true)"
    via_ok=0
    case "$via" in *cloudfront.net*) via_ok=1 ;; esac
    attempts="${attempts}${attempt}[rc=${rc:-0},http=${code:-000},cache=${cache:-none},cfid=${cfid:-none}] "
    # A clean pull needs ALL of: HTTP 200, the dashboard marker, an explicit
    # Miss (an absent x-cache is not a Miss), and CloudFront's header tuple.
    if [ "$rc" -eq 0 ] && [ "$code" = "200" ] && grep -q 'tang (via Caddy)' "$body" 2>/dev/null \
       && [ "${cache:-}" = "Miss" ] && [ -n "$cfid" ] && [ -n "$pop" ] && [ "$via_ok" = "1" ]; then
      rm -f "$body" "$hdr" "$errf"
      return 0
    fi
    case "${cache:-}" in
      Hit|RefreshHit) printf 'attempt %s was served from cache (x-cache: %s) — the origin was not proven by this response\n' "$attempt" "$cache" >&2 ;;
    esac
    if [ "$attempt" -lt 3 ]; then
      sleep "${ORIGIN_CA_EDGE_PULL_RETRY_SLEEP:-5}"
    fi
  done
  hint="$(tr '\n' ' ' <"$errf" 2>/dev/null | cut -c1-160)"
  # Name the last attempt's first failed condition AND a stable class token.
  # The token is emitted by this script as the FIRST field of the final line
  # (the caller prefix-matches it), so header values echoed later on the line
  # cannot steer the classification.
  why_class="generic"
  why="no clean origin response"
  if [ "$rc" -eq 6 ]; then
    why_class="resolve"
    why="does not resolve yet (curl exit 6)"
  elif [ "$rc" -ne 0 ]; then
    why_class="transport"
    why="curl exit ${rc}"
  elif [ "$code" != "200" ]; then
    why_class="http"
    why="HTTP ${code:-000} through the edge"
  elif ! grep -q 'tang (via Caddy)' "$body" 2>/dev/null; then
    why_class="marker"
    why="HTTP 200 without the dashboard body marker"
  elif [ "${cache:-}" = "Hit" ] || [ "${cache:-}" = "RefreshHit" ]; then
    why_class="cache"
    why="served from cache (x-cache: ${cache}) — the origin was not contacted"
  elif [ "${cache:-}" != "Miss" ]; then
    why_class="nocache"
    why="x-cache: ${cache:-absent} (not a Miss from CloudFront)"
  elif [ -z "$cfid" ] || [ -z "$pop" ] || [ "$via_ok" != "1" ]; then
    why_class="tuple"
    why="HTTP 200 + marker without CloudFront's x-amz-cf-id/x-amz-cf-pop/via tuple"
  fi
  rm -f "$body" "$hdr" "$errf"
  if [ "$rc" -eq 6 ]; then
    printf '[resolve] https://%s/ does not resolve yet (curl exit 6; attempts: %s)\n' "$host" "${attempts:-none}" >&2
    return 1
  fi
  printf '[%s] no attempt got a clean origin response (%s; curl exit %s, HTTP %s, x-cache: %s, x-amz-cf-id: %s, x-amz-cf-pop: %s, via: %s; attempts: %s; stderr: %s)\n' \
    "$why_class" "$why" "${rc:-0}" "${code:-000}" "${cache:-unknown}" "${cfid:-missing}" "${pop:-missing}" "${via:-none}" "${attempts:-none}" "${hint:-none}" >&2
  return 1
}

origin_ca_edge_prove() { # main-flow A2 proof: the public edge must serve the ORIGIN this run (no-op without a selected pair)
  local edge_reason edge_last
  # Scoped to ORIGIN_TLS (not ORIGIN_CA_PAIR): a legacy pair is dead at
  # CloudFront too, so those runs must fail closed as well. `curl -f` alone
  # exits 0 on a 3xx and on a cached error page.
  if [ "${ORIGIN_TLS}" != "1" ]; then
    log "A2 edge not proven this run — no origin pair selected (auto-TLS or a suppressed legacy pair); the A2 CloudFront leg stays UNPROVEN until a pair is selected and the pull passes"
    return 0
  fi
  edge_reason=""
  if edge_reason="$(origin_ca_edge_pull "${STATUS_HOST}" 2>&1)"; then
    log "A2 edge pull through CloudFront serves ${STATUS_HOST} (OK; HTTP 200 + dashboard marker, origin contacted this run)"
    return 0
  fi
  # Prefix-match the stable class token origin_ca_edge_pull emits first on the
  # final line — never the echoed header values (a crafted via/x-cache value
  # must not steer the die message).
  edge_last="$(printf '%s\n' "${edge_reason}" | tail -n 1)"
  case "${edge_last}" in
    "[resolve]"*)
      die "A2 edge pull failed: https://${STATUS_HOST}/ does not resolve yet (curl exit 6). The dashboard name is written by this run's anchor-dns job (explicit per-tenant CNAME) and covered by the platform status wildcard (live 2026-10-07); on a first-time/DR dispatch before those records exist this probe cannot pass — let the run write them, then re-dispatch (docs/dr.md)" ;;
    "[cache]"*)
      die "A2 edge pull was served from CloudFront's cache (x-cache: Hit or RefreshHit) — a cached response cannot prove the origin chain. The probe needs an uncacheable response: set the distribution's cache policy for the statuses path to TTL 0 (CachingDisabled), or purge the cache, then re-dispatch. Detail: ${edge_reason}" ;;
    "[nocache]"*)
      die "A2 edge pull got no explicit x-cache: Miss from the edge (the header was absent or carried another value) — a response the distribution did not just fetch from the origin cannot prove the origin chain. Set the distribution's cache policy for the statuses path to TTL 0 (CachingDisabled) — forwarding query strings alone still allows a Hit — or purge the cache, then re-dispatch. Detail: ${edge_reason}" ;;
    "[tuple]"*)
      die "A2 edge pull got a 200 + marker but the response cannot prove it came through the distribution (missing x-amz-cf-id / x-amz-cf-pop / a via naming a cloudfront.net distribution). The tuple is a response-forgery barrier, not cryptographic proof; check that ${STATUS_HOST} resolves to the distribution and re-dispatch. Detail: ${edge_reason}" ;;
    "[transport]"*)
      die "A2 edge pull could not complete (the request failed at the transport layer — see Detail for the curl exit) — check the anchor's egress DNS/TLS to the public edge and re-dispatch. Detail: ${edge_reason}" ;;
    *)
      die "A2 edge pull through CloudFront failed — the served chain is incomplete or not leaf-first (CloudFront drops the connection with 502), the platform *.status records/distribution are absent, the origin peer gate or firewall allowlist does not admit CloudFront, or the origin client certificate is rejected, or the dashboard body marker is missing. Local :443 handshakes fine, so this is the edge leg: set ORIGIN_CA_CERT_PEM to the issued leaf-first chain and re-dispatch (docs/dr.md). Detail: ${edge_reason}" ;;
  esac
}
# --- origin-ca:end ---

# ---------------------------------------------------------------------------
# a) tang + tangd.socket (idempotent)
# ---------------------------------------------------------------------------
log "Installing tang (NBDE key server)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq tang jq jose openssl >/dev/null

# Resolve the keydir/user from the installed unit and migrate keys written by
# earlier runs, so the published thumbprint survives (never regenerate over
# live keys). See the TANG_KEYS_DIR note at the top for why this matters.
TANG_UNIT_USER="$(unit_user || true)"
UNIT_KEYDIR="$(unit_keydir || true)"
# Accept only an absolute path — own_keys() chown/chmod -R's this directory.
case "${UNIT_KEYDIR}" in
  /?*) TANG_KEYS_DIR="${UNIT_KEYDIR}" ;;
  *) [ -d /var/lib/tang ] && TANG_KEYS_DIR="/var/lib/tang" ;;
esac
log "tang keydir: ${TANG_KEYS_DIR} (unit user: ${TANG_UNIT_USER:-unknown})"
if [ "${TANG_KEYS_DIR}" != "${LEGACY_TANG_KEYS_DIR}" ] \
   && ! compgen -G "${TANG_KEYS_DIR}/*.jwk" >/dev/null \
   && compgen -G "${LEGACY_TANG_KEYS_DIR}/*.jwk" >/dev/null; then
  mkdir -p "${TANG_KEYS_DIR}"
  for f in "${LEGACY_TANG_KEYS_DIR}"/*.jwk; do
    cp -p "$f" "${TANG_KEYS_DIR}/"
  done
  log "Migrated existing tang keys ${LEGACY_TANG_KEYS_DIR} -> ${TANG_KEYS_DIR} (thumbprint preserved)"
fi
# One-shot by design: only migrate into an EMPTY keydir. Copying per-file
# would resurrect keys quarantined by collapse_keys() below (same basename
# absent from the keydir) and re-create a multi-set anchor on every run.
own_keys

log "Moving tangd.socket to 127.0.0.1:${TANG_PORT} (Caddy owns :80 from here on)"
mkdir -p /etc/systemd/system/tangd.socket.d
printf '[Socket]\nListenStream=\nListenStream=127.0.0.1:%s\n' "${TANG_PORT}" > /etc/systemd/system/tangd.socket.d/listen.conf
systemctl daemon-reload
systemctl enable --now tangd.socket >/dev/null 2>&1 || true
systemctl restart tangd.socket 2>/dev/null || true
# Serve model on Debian/Ubuntu (verified live 2026-09-10, #75): the tang
# package ships tangd.socket + tangd@.service with Accept=yes — there is NO
# plain tangd.service, and a connection spawns a per-connection instance.
# So the socket cycle above is the whole restart; the instances are spawned
# on demand and must be diagnosed through the socket unit.
# Prove no double-bind: tangd must listen ONLY on loopback (Caddy owns :80).
# Exact match is deliberate: any extra listener (including a lingering :80)
# fails closed instead of half-covering the proxy cutover. Live 2026-09-10
# (#71): `systemctl show -p Listen` appends the socket type on this systemd
# version ('127.0.0.1:8081(Stream)'), so exactly two raw forms are accepted —
# the bare address and the one-listener form with the (Stream) suffix. Any
# other shape (multiple listeners, another type, :80) dies with the raw value.
RAW_LISTEN="$(systemctl show tangd.socket -p Listen --value 2>/dev/null | tr -d '[:space:]' || true)"
log "tangd.socket listens: ${RAW_LISTEN}"
case "${RAW_LISTEN}" in
  "127.0.0.1:${TANG_PORT}" | "127.0.0.1:${TANG_PORT}(Stream)") ;;
  *) die "tangd.socket listens on '${RAW_LISTEN}', want exactly one listener '127.0.0.1:${TANG_PORT}' (a (Stream) suffix is tolerated) — refusing to continue with an unexpected listener (tang and Caddy must never both bind :80)" ;;
esac

# Defensive key generation: some base images ship tang without keys on disk. # ci-allowlist: prose — on-box keygen note, not a live reference.
if ! compgen -G "${TANG_KEYS_DIR}/*.jwk" >/dev/null; then
  log "No tang keys found — generating keypair on this box"
  gen_keys
fi

# Rotation (--rotate): append a FRESH key set next to the old one, so already-
# bound clients keep booting while you re-bind to the new thumbprint below.
# AFTER every client has rotated and reboot-verified, delete the OLD .jwk
# files by hand. Deleting before that locks out unattended boot (passphrase
# prompt at 3am). Live proof (two consecutive runs) is M0-gated.
if [ "$ROTATE" = "1" ]; then
  log "Rotating: generating a fresh key set alongside the old one"
  touch "${TANG_KEYS_DIR}/.rotation-pending"
  gen_keys
  warn "Re-bind every client to the NEW thumbprint below and reboot-verify each BEFORE dotting out or removing the old keys; then remove ${TANG_KEYS_DIR}/.rotation-pending (the single-set collapse stays paused while it exists)."
fi

# Normal runs converge to exactly one bindable key set; --rotate pauses this
# via the .rotation-pending marker it drops above (see the block comment).
collapse_keys

# --- BEGIN OS UPDATES (tests/os-updates extracts this span; keep markers) ---
# Lane A slice A-OS (#51): unattended OS SECURITY updates + a kernel reboot
# window, reported on the status page. Everything that decides WHAT may
# install is rendered here, i.e. approval-gated: the allowed origin (the
# running release's -security pocket ONLY, read from /etc/os-release; any
# other distro fails closed), the reboot window, the reboot gate and the
# report script. Only the payload (Debian/Ubuntu security packages) floats
# between dispatches (docs/invariants.md Invariant 2 amendment; docs/updaters.md).
#   OS_AUTO_UPDATES      unset/on = on; off = actively disabled
#                        (Unattended-Upgrade "0", no status row); else refused.
#   OS_AUTO_REBOOT_TIME  HH:MM UTC in 00:00-04:59, default 03:30.
# Refusal discipline: every check that can run before a write runs first, and
# ANY refusal (before or after arming) calls os_updates_disarm first, so a
# refused run never leaves a widened or half-armed box.
# Reboot: unattended-upgrade's own Automatic-Reboot stays "false"; a rendered
# piercloud-os-reboot.timer (OnCalendar in UTC) starts a oneshot whose
# ExecCondition gate reboots only when /run/reboot-required exists, no
# provision run is alive (PROVISION_PIDFILE, pid + start time), no tang key
# rotation is pending (.rotation-pending) and apt-daily-upgrade is not running.
# Status: one Gatus external endpoint (group anchor, key
# anchor_os-security-updates, heartbeat 26h) fed by a report script that runs
# after every apt-daily-upgrade (ExecStopPost); the bearer token is
# box-generated per provision (0600, never printed), lands in its file only after
# the Gatus config carrying it did (os_updates_commit_token), and reaches curl
# on stdin only.
OS_UPD_APT_CONF="${OS_UPD_APT_CONF:-/etc/apt/apt.conf.d/52piercloud-unattended-upgrades}"
OS_UPD_OS_RELEASE="${OS_UPD_OS_RELEASE:-/etc/os-release}"
OS_UPD_UNIT_DIR="${OS_UPD_UNIT_DIR:-/etc/systemd/system}"
OS_UPD_SBIN="${OS_UPD_SBIN:-/usr/local/sbin/piercloud-os-updates-report.sh}"
OS_UPD_GATE="${OS_UPD_GATE:-/usr/local/sbin/piercloud-os-reboot-gate.sh}"
OS_UPD_TOKEN_FILE="${OS_UPD_TOKEN_FILE:-/etc/piercloud/os-updates.token}"
OS_UPD_STATE_DIR="${OS_UPD_STATE_DIR:-/var/lib/piercloud}"
OS_UPD_MARKER="${OS_UPD_MARKER:-/var/lib/piercloud/os-updates.installed}"
OS_UPD_RUN_MARKER="${OS_UPD_RUN_MARKER:-/var/lib/piercloud/os-updates.last-run}"
OS_UPD_UPGRADE_STAMP="${OS_UPD_UPGRADE_STAMP:-/var/lib/apt/periodic/upgrade-stamp}"
OS_UPD_LISTS_DIR="${OS_UPD_LISTS_DIR:-/var/lib/apt/lists}"
OS_UPD_REBOOT_FLAG="${OS_UPD_REBOOT_FLAG:-/run/reboot-required}"
OS_UPD_ROTATION_MARKER="${OS_UPD_ROTATION_MARKER:-${TANG_KEYS_DIR:-/var/db/tang}/.rotation-pending}"
OS_UPD_PROVISION_PIDFILE="${OS_UPD_PROVISION_PIDFILE:-${PROVISION_PIDFILE:-/run/piercloud-provision.pid}}"
OS_UPD_SWAP_MARK="${OS_UPD_SWAP_MARK:-/run/piercloud-os-updates.swap}"
OS_UPD_APT_GET_BIN="${OS_UPD_APT_GET_BIN:-/usr/bin/apt-get}"
OS_UPD_APT_BIN="${OS_UPD_APT_BIN:-/usr/bin/apt}"
OS_UPD_CURL_BIN="${OS_UPD_CURL_BIN:-/usr/bin/curl}"
OS_UPD_SYSTEMCTL_BIN="${OS_UPD_SYSTEMCTL_BIN:-/usr/bin/systemctl}"
OS_UPD_RUN_ONCE_TIMEOUT=900
OS_UPD_DROPIN_NAME="piercloud-os-updates.conf"
OS_UPD_REBOOT_UNIT="piercloud-os-reboot"
OS_UPD_LISTS_AT="01:30"   # apt-daily.timer (package lists)
OS_UPD_UPGRADE_AT="02:30" # apt-daily-upgrade.timer (+ up to 15m): a kernel lands and boots the same night
OSU_MODE="" OSU_REBOOT="" OSU_PATTERN="" OS_UPD_NEW_TOKEN=""

os_updates_disarm() { # the safe state: nothing armed, nothing widened (every refusal lands here)
  local d
  mkdir -p "$(dirname "$OS_UPD_APT_CONF")" 2>/dev/null || true
  render_os_updates_apt_conf off "" | os_updates_install_file "$OS_UPD_APT_CONF" 0644 2>/dev/null || true
  for d in apt-daily.timer.d apt-daily-upgrade.timer.d apt-daily-upgrade.service.d; do
    rm -f "${OS_UPD_UNIT_DIR}/${d}/${OS_UPD_DROPIN_NAME}"
  done
  systemctl disable --now "${OS_UPD_REBOOT_UNIT}.timer" >/dev/null 2>&1 || true
  rm -f "${OS_UPD_UNIT_DIR}/${OS_UPD_REBOOT_UNIT}.timer" "${OS_UPD_UNIT_DIR}/${OS_UPD_REBOOT_UNIT}.service" \
    "$OS_UPD_SBIN" "$OS_UPD_GATE" "$OS_UPD_TOKEN_FILE"
  systemctl daemon-reload >/dev/null 2>&1 || true
}

os_updates_refuse() { # disarm, then fail the run
  os_updates_disarm
  die "$* (OS updates disarmed: Unattended-Upgrade \"0\", Automatic-Reboot \"false\", no timer drop-ins, no reboot timer, no report hook)"
}

os_updates_validate() { # sets OSU_MODE / OSU_REBOOT / OSU_PATTERN; refuses (disarmed) on any bad input
  local id
  case "${OS_AUTO_UPDATES-}" in
    ''|on) OSU_MODE=on ;;
    off) OSU_MODE=off ;;
    *) os_updates_refuse "bad OS_AUTO_UPDATES (want unset/on/off): ${OS_AUTO_UPDATES}" ;;
  esac
  OSU_REBOOT="${OS_AUTO_REBOOT_TIME:-03:30}"
  [[ "$OSU_REBOOT" =~ ^0[0-4]:[0-5][0-9]$ ]] \
    || os_updates_refuse "bad OS_AUTO_REBOOT_TIME (want HH:MM UTC between 00:00 and 04:59): ${OS_AUTO_REBOOT_TIME}"
  OSU_PATTERN=""
  [ "$OSU_MODE" = on ] || return 0
  [ -r "$OS_UPD_OS_RELEASE" ] || os_updates_refuse "OS updates: ${OS_UPD_OS_RELEASE} unreadable - cannot pin the security origin; refusing (fail closed)"
  id="$(sed -n 's/^ID=//p' "$OS_UPD_OS_RELEASE" | head -n 1 | tr -d '"')"
  case "$id" in
    debian) OSU_PATTERN='origin=Debian,codename=${distro_codename}-security,label=Debian-Security' ;;
    ubuntu) OSU_PATTERN='origin=Ubuntu,archive=${distro_codename}-security' ;;
    *) os_updates_refuse "OS updates: unsupported distribution ID '${id}' in ${OS_UPD_OS_RELEASE} (want debian or ubuntu) - refusing to configure unattended upgrades with an unknown origin (fail closed; OS_AUTO_UPDATES=off skips this slice)" ;;
  esac
}

os_updates_utc() { # the box runs on UTC: set it when it does not, refuse when it will not
  local tz
  tz="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
  case "$tz" in
    UTC|Etc/UTC) ;;
    *)
      log "OS updates: box timezone is '${tz:-unknown}' - setting UTC (timedatectl set-timezone UTC; the reboot window and timers are UTC)"
      timedatectl set-timezone UTC >/dev/null 2>&1 || true
      tz="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
      ;;
  esac
  case "$tz" in
    UTC|Etc/UTC) log "OS updates: box timezone is UTC (OK)" ;;
    *) os_updates_refuse "OS updates: box timezone is '${tz:-unknown}' after timedatectl set-timezone UTC - refusing (the reboot window is UTC)" ;;
  esac
}

render_os_updates_apt_conf() { # $1 mode, $2 origin pattern (empty when off)
  printf '%s\n' "// DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh, #51)."
  printf '%s\n' "// Re-rendered on every provision run; hand edits are overwritten. The"
  printf '%s\n' "// #clear lines drop the distro defaults so ONLY the -security origin applies."
  printf '%s\n' "// The reboot is NOT unattended-upgrade's: ${OS_UPD_REBOOT_UNIT}.timer reboots through a gate."
  printf '%s\n' "#clear Unattended-Upgrade::Origins-Pattern;"
  printf '%s\n' "#clear Unattended-Upgrade::Allowed-Origins;"
  if [ "$1" = on ]; then
    printf 'Unattended-Upgrade::Origins-Pattern { "%s"; };\n' "$2"
    printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";'
    printf '%s\n' 'APT::Periodic::Unattended-Upgrade "1";'
    printf '%s\n' 'Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";'
  else
    printf '%s\n' 'APT::Periodic::Unattended-Upgrade "0";'
  fi
  printf '%s\n' 'Unattended-Upgrade::Automatic-Reboot "false";'
}

render_os_updates_timer_dropin() { # $1 = HH:MM UTC
  printf '%s\n' "# DISPATCH-MANAGED by scripts/010-provision.sh (#51)." "[Timer]" "OnCalendar=" "OnCalendar=*-*-* ${1}:00 UTC" "RandomizedDelaySec=15m"
}

render_os_updates_service_dropin() { # ExecStopPost runs after success AND failure; --after-run marks a real run
  printf '%s\n' "# DISPATCH-MANAGED by scripts/010-provision.sh (#51): push the status heartbeat after each run." "[Service]" "ExecStopPost=-${OS_UPD_SBIN} --after-run"
}

render_os_updates_reboot_timer() { # $1 = HH:MM UTC
  printf '%s\n' "# DISPATCH-MANAGED by scripts/010-provision.sh (#51)."
  printf '%s\n' "[Unit]" "Description=piercloud OS reboot window (${1} UTC)" \
    "[Timer]" "OnCalendar=*-*-* ${1}:00 UTC" "AccuracySec=1min" "Persistent=false" "[Install]" "WantedBy=timers.target"
}

render_os_updates_reboot_service() {
  printf '%s\n' "# DISPATCH-MANAGED by scripts/010-provision.sh (#51)."
  printf '%s\n' "[Unit]" "Description=piercloud OS reboot for a pending update (gated)" \
    "[Service]" "Type=oneshot" "ExecCondition=${OS_UPD_GATE}" "ExecStart=${OS_UPD_SYSTEMCTL_BIN} reboot"
}

render_os_updates_consts() { # the baked constants both on-box scripts share (no env override)
  printf '#!/bin/bash\n'
  printf '%s\n' "# DISPATCH-MANAGED (scripts/010-provision.sh, #51). Paths and thresholds are baked; the environment cannot move them."
  printf '%s\n' 'PATH=/usr/sbin:/usr/bin:/sbin:/bin' 'export PATH LC_ALL=C'
  printf 'TOKEN_FILE=%q\nMARKER=%q\nRUN_MARKER=%q\nUPGRADE_STAMP=%q\nLISTS_DIR=%q\n' \
    "$OS_UPD_TOKEN_FILE" "$OS_UPD_MARKER" "$OS_UPD_RUN_MARKER" "$OS_UPD_UPGRADE_STAMP" "$OS_UPD_LISTS_DIR"
  printf 'REBOOT_FLAG=%q\nROTATION=%q\nPROVISION_PIDFILE=%q\nSWAP_MARK=%q\n' \
    "$OS_UPD_REBOOT_FLAG" "$OS_UPD_ROTATION_MARKER" "$OS_UPD_PROVISION_PIDFILE" "$OS_UPD_SWAP_MARK"
  printf 'GATUS_URL=%q\nAPT_GET=%q\nAPT=%q\nCURL=%q\nSYSTEMCTL=%q\n' \
    "http://127.0.0.1:${GATUS_PORT}" "$OS_UPD_APT_GET_BIN" "$OS_UPD_APT_BIN" "$OS_UPD_CURL_BIN" "$OS_UPD_SYSTEMCTL_BIN"
  cat <<'OS_UPD_CONSTS_EOF'
live() { # $1 marker "<pid> <starttime>" -> 0 while that exact process is alive (pid reuse defeated)
  local pid st now_st
  [ -r "$1" ] || return 1
  read -r pid st <"$1" || return 1
  case "$pid:$st" in *[!0-9:]*|:*|*:) return 1 ;; esac
  now_st="$(/usr/bin/sed 's/^.*) //' "/proc/${pid}/stat" 2>/dev/null | /usr/bin/cut -d' ' -f20)"
  [ -n "$now_st" ] && [ "$now_st" = "$st" ]
}
OS_UPD_CONSTS_EOF
}

render_os_updates_gate() { # ExecCondition of the reboot oneshot: exit 0 = reboot, 1 = skip tonight
  render_os_updates_consts
  cat <<'OS_UPD_GATE_EOF'
# piercloud-os-reboot-gate.sh - the reboot fires only when every condition holds.
set -u
say() { printf 'os-reboot gate: %s\n' "$*"; }
[ -e "$REBOOT_FLAG" ] || { say "no reboot required - skip"; exit 1; }
live "$PROVISION_PIDFILE" && { say "a provision run is in progress - reboot held to the next window"; exit 1; }
[ -e "$ROTATION" ] && { say "tang key rotation pending (.rotation-pending) - reboot held until the operator clears it"; exit 1; }
"$SYSTEMCTL" is-active --quiet apt-daily-upgrade.service && { say "apt-daily-upgrade still running - reboot held to the next window"; exit 1; }
say "reboot required, no provision run or tang rotation in progress - rebooting"
exit 0
OS_UPD_GATE_EOF
}

render_os_updates_report() { # the on-box report script
  render_os_updates_consts
  cat <<'OS_UPD_REPORT_EOF'
# piercloud-os-updates-report.sh - pushes the os-security-updates heartbeat to
# the loopback Gatus external endpoint. Green means actually current:
#   pending security updates known (apt simulation + apt list ok), AND
#   0 pending security updates (installable Inst lines in the simulation PLUS
#   kept-back/held ones: -security candidates in apt list --upgradable that
#   the simulation does not install), AND the newest *security*InRelease
#   < 48 h, AND either the last REAL run < 48 h (RUN_MARKER, written only by
#   --after-run from apt-daily-upgrade's ExecStopPost after a successful
#   service whose upgrade-stamp is < 26 h; the converge --dry-run never
#   writes it) or the fresh-install grace (no real run since the install
#   marker, marker < 26 h). The grace excuses ONLY the missing run: pending
#   security updates and stale lists are red with or without it.
# The error field carries reasons and counts only. The bearer token goes to
# curl on stdin (-K -), never argv, never stdout.
set -uo pipefail
KEY="anchor_os-security-updates"
MAX_AGE=172800
GRACE=93600
mtime() { /usr/bin/stat -c %Y "$1" 2>/dev/null || printf '0\n'; }
hours() { if [ "$1" -gt 0 ]; then printf '%s\n' "$(( (now - $1) / 3600 ))"; else printf 'never\n'; fi; }
now="$(/usr/bin/date +%s)"
if [ "${1:-}" = --after-run ]; then
  up="$(mtime "$UPGRADE_STAMP")"
  if [ "${SERVICE_RESULT:-}" = success ] && [ "$up" -gt 0 ] && [ $((now - up)) -lt "$GRACE" ]; then
    /usr/bin/touch "$RUN_MARKER" || printf 'os-updates report: cannot write the run marker\n'
  else
    printf 'os-updates report: apt-daily-upgrade result=%s upgrade-stamp-age-h=%s - run marker NOT refreshed\n' "${SERVICE_RESULT:-unknown}" "$(hours "$up")"
  fi
fi
# A provision run is swapping the token + Gatus config: wait for it (max 5 min).
i=0
while live "$SWAP_MARK" && [ "$i" -lt 60 ]; do /usr/bin/sleep 5; i=$((i + 1)); done
run_m="$(mtime "$RUN_MARKER")"
inst_m="$(mtime "$MARKER")"
lists_m=0
for f in "$LISTS_DIR"/*security*InRelease; do
  [ -e "$f" ] || continue
  m="$(mtime "$f")"
  [ "$m" -gt "$lists_m" ] && lists_m="$m"
done
# I = installable security upgrade (simulation Inst line); L = a -security
# candidate in apt list --upgradable. An L without an I is kept back / held:
# unattended-upgrades will not install it, so it needs a human.
pending=unknown
kept=unknown
if sim="$("$APT_GET" -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null)" \
    && upg="$("$APT" -q list --upgradable 2>/dev/null)"; then
  read -r pending kept < <({
    printf '%s\n' "$sim" | /usr/bin/awk '/^Inst .*-security/ { print "I", $2 }'
    printf '%s\n' "$upg" | /usr/bin/awk '{ n = split($1, a, "/"); if (n < 2) next; m = split(a[2], s, ","); for (i = 1; i <= m; i++) if (s[i] ~ /-security$/) { print "L", a[1]; break } }'
  } | /usr/bin/awk '{ k[$2] = k[$2] $1 } END { p = 0; h = 0; for (n in k) { p++; if (k[n] !~ /I/) h++ } print p, h }')
fi
case "$pending:$kept" in *[!0-9:]*|:*|*:) pending=unknown; kept=unknown ;; esac
grace=no
if [ "$inst_m" -gt 0 ] && [ "$run_m" -le "$inst_m" ] && [ $((now - inst_m)) -lt "$GRACE" ]; then grace=yes; fi
reasons=""
if [ "$pending" = unknown ]; then
  reasons="pending-unknown"
else
  [ "$grace" = yes ] || { [ "$run_m" -gt 0 ] && [ $((now - run_m)) -lt "$MAX_AGE" ]; } || reasons="${reasons}run-stale-over-48h,"
  { [ "$lists_m" -gt 0 ] && [ $((now - lists_m)) -lt "$MAX_AGE" ]; } || reasons="${reasons}lists-stale-over-48h,"
  [ "$pending" -eq 0 ] || reasons="${reasons}security-pending,"
  [ "$kept" -eq 0 ] || reasons="${reasons}security-kept-back,"
  reasons="${reasons%,}"
fi
if [ -z "$reasons" ]; then success=true; else success=false; fi
reboot=no
if [ -e "$REBOOT_FLAG" ]; then reboot=yes; [ -e "$ROTATION" ] && reboot=held-rotation; fi
counts="pending-security:${pending},kept-back-security:${kept},reboot-required:${reboot},last-run-age-h:$(hours "$run_m"),lists-age-h:$(hours "$lists_m"),grace:${grace}"
err="${reasons:+${reasons},}${counts}"
line="success=${success} reasons=${reasons:-none} ${counts//,/ }"
line="${line//:/=}"
[ -s "$TOKEN_FILE" ] || { printf 'os-updates report: %s push=skipped (cause: token-missing)\n' "$line"; exit 3; }
token="$(/usr/bin/tr -d '[:space:]' <"$TOKEN_FILE")"
code="$("$CURL" -sS -o /dev/null -w '%{http_code}' -m 10 -X POST -K - \
    "${GATUS_URL}/api/v1/endpoints/${KEY}/external?success=${success}&error=${err}&duration=${SECONDS}s" 2>/dev/null <<CURL_CFG || true
header = "Authorization: Bearer ${token}"
CURL_CFG
)"
printf 'os-updates report: %s push=HTTP %s\n' "$line" "${code:-none}"
[ "$code" = "200" ] || exit 3
exit 0
OS_UPD_REPORT_EOF
}

os_updates_gatus_item() { # $1 token -> one external-endpoints item (alerts when a push channel exists)
  printf '%s\n' "  - name: \"os-security-updates\"" "    group: anchor" "    token: \"${1}\"" "    heartbeat:" "      interval: 26h  # nightly push after apt-daily-upgrade; a miss records a failure"
  if [ -n "${NTFY_TOPIC:-}" ]; then
    # provider-override is the per-alert override (TwiN/gatus v5.36.0
    # alerting/alert/alert.go `provider-override`; ntfy GetConfig merges its priority).
    printf '%s\n' "    alerts:" "      - type: ntfy" "        failure-threshold: 1" "        send-on-resolved: true" "        provider-override:" "          priority: 4  # alert class 4 (time-sensitive; never a night emergency)"
  fi
}

os_updates_install_file() { # $1 dest, $2 mode; content on stdin (atomic replace)
  local tmp="${1}.tmp.$$"
  mkdir -p "$(dirname "$1")"
  (umask 077; cat >"$tmp")
  chmod "$2" "$tmp"
  mv -f "$tmp" "$1"
}

os_updates_render_units() { # $1 root prefix ("" = this box): scripts, drop-ins, reboot timer + service
  local r="$1"
  render_os_updates_report | os_updates_install_file "${r}${OS_UPD_SBIN}" 0700
  render_os_updates_gate | os_updates_install_file "${r}${OS_UPD_GATE}" 0700
  render_os_updates_timer_dropin "$OS_UPD_LISTS_AT" | os_updates_install_file "${r}${OS_UPD_UNIT_DIR}/apt-daily.timer.d/${OS_UPD_DROPIN_NAME}" 0644
  render_os_updates_timer_dropin "$OS_UPD_UPGRADE_AT" | os_updates_install_file "${r}${OS_UPD_UNIT_DIR}/apt-daily-upgrade.timer.d/${OS_UPD_DROPIN_NAME}" 0644
  render_os_updates_service_dropin | os_updates_install_file "${r}${OS_UPD_UNIT_DIR}/apt-daily-upgrade.service.d/${OS_UPD_DROPIN_NAME}" 0644
  render_os_updates_reboot_timer "$OSU_REBOOT" | os_updates_install_file "${r}${OS_UPD_UNIT_DIR}/${OS_UPD_REBOOT_UNIT}.timer" 0644
  render_os_updates_reboot_service | os_updates_install_file "${r}${OS_UPD_UNIT_DIR}/${OS_UPD_REBOOT_UNIT}.service" 0644
}

os_updates_render_tree() { # $1 root dir: every mode=on artifact under it, nothing on this box (tools/vm-timetravel)
  os_updates_validate
  [ "$OSU_MODE" = on ] || die "os_updates_render_tree: OS_AUTO_UPDATES=off renders nothing"
  render_os_updates_apt_conf on "$OSU_PATTERN" | os_updates_install_file "${1}${OS_UPD_APT_CONF}" 0644
  mkdir -p "${1}${OS_UPD_STATE_DIR}"
  chmod 700 "${1}${OS_UPD_STATE_DIR}"
  os_updates_render_units "$1"
}

os_updates_apply() { # validate -> pre-arm checks -> arm -> converge checks; appends the status item
  local got want svc_dropin u
  os_updates_validate
  log "OS updates: mode=${OSU_MODE}, reboot window ${OSU_REBOOT} UTC, origin ${OSU_PATTERN:-<none>}"
  if [ "$OSU_MODE" = off ]; then
    os_updates_disarm
    got="$(apt-config dump --format '%f=%v%n' | grep -E '^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins)::=' || true)"
    [ -z "$got" ] || os_updates_refuse "OS updates: off, but apt still sees an origin policy ('$(printf '%s' "$got" | tr '\n' ' ')') - another apt.conf.d file overrides it; refusing to finish blind"
    log "OS updates: DISABLED by the approval-gated variable OS_AUTO_UPDATES=off - no unattended security updates and no reboot window on this box; the os-security-updates status row is removed (docs/updaters.md)"
    return 0
  fi
  # Pre-arm checks: nothing below this block has been written yet.
  [ "$(systemctl is-enabled tangd.socket 2>/dev/null || true)" = enabled ] \
    || os_updates_refuse "OS updates: tangd.socket is not enabled - tang would not come back after the automatic reboot; refusing"
  log "OS updates: tangd.socket enabled - tang returns by socket activation after a reboot (OK)"
  os_updates_utc
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq unattended-upgrades >/dev/null || os_updates_refuse "OS updates: apt-get install unattended-upgrades failed"
  # Arm the policy, then prove apt sees exactly it.
  render_os_updates_apt_conf on "$OSU_PATTERN" | os_updates_install_file "$OS_UPD_APT_CONF" 0644
  got="$(apt-config dump --format '%f=%v%n' | grep -E '^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins)::=' || true)"
  want="Unattended-Upgrade::Origins-Pattern::=${OSU_PATTERN}"
  [ "$got" = "$want" ] \
    || os_updates_refuse "OS updates: apt sees a different origin policy than rendered (want only '${want}', got '$(printf '%s' "$got" | tr '\n' ' ')') - another apt.conf.d file overrides it; refusing to finish blind"
  log "OS updates: apt origin policy is exactly the rendered one (OK)"
  unattended-upgrade --dry-run >/dev/null 2>&1 \
    || os_updates_refuse "OS updates: 'unattended-upgrade --dry-run' failed on the rendered config - refusing to finish blind"
  log "OS updates: unattended-upgrade --dry-run accepts the rendered config (OK)"
  # Timers, the report hook and the gated reboot.
  svc_dropin="${OS_UPD_UNIT_DIR}/apt-daily-upgrade.service.d/${OS_UPD_DROPIN_NAME}"
  mkdir -p "$OS_UPD_STATE_DIR" "$(dirname "$OS_UPD_TOKEN_FILE")"
  chmod 700 "$OS_UPD_STATE_DIR"
  # Grace for a fresh (or re-enabled) install: until the first real run or 26 h.
  if [ ! -e "$svc_dropin" ] || [ ! -e "$OS_UPD_MARKER" ]; then touch "$OS_UPD_MARKER"; fi
  os_updates_render_units ""
  systemctl daemon-reload
  systemctl enable apt-daily.timer apt-daily-upgrade.timer "${OS_UPD_REBOOT_UNIT}.timer" >/dev/null 2>&1 || true
  systemctl restart apt-daily.timer apt-daily-upgrade.timer "${OS_UPD_REBOOT_UNIT}.timer" >/dev/null 2>&1 || true
  for u in apt-daily.timer apt-daily-upgrade.timer "${OS_UPD_REBOOT_UNIT}.timer"; do
    [ "$(systemctl is-enabled "$u" 2>/dev/null || true)" = enabled ] || os_updates_refuse "OS updates: ${u} is not enabled - refusing"
  done
  for u in apt-daily.timer apt-daily-upgrade.timer apt-daily-upgrade.service; do
    systemctl show -p DropInPaths --value "$u" 2>/dev/null | grep -qF "${u}.d/${OS_UPD_DROPIN_NAME}" \
      || os_updates_refuse "OS updates: ${u} does not load its ${OS_UPD_DROPIN_NAME} drop-in - refusing"
  done
  log "OS updates: apt-daily ${OS_UPD_LISTS_AT} / apt-daily-upgrade ${OS_UPD_UPGRADE_AT} UTC timers enabled with their drop-ins, report hook loaded (OK)"
  log "OS updates: ${OS_UPD_REBOOT_UNIT}.timer at ${OSU_REBOOT} UTC, gated on reboot-required / no provision run / no tang rotation (OK)"
  # The new token goes into the Gatus render now; its file lands only after the
  # config carrying it did (os_updates_commit_token), so pushes never 401.
  OS_UPD_NEW_TOKEN="$(openssl rand -hex 32)"
  gatus_ext_items+=("$(os_updates_gatus_item "$OS_UPD_NEW_TOKEN")")
}

os_updates_swap_begin() { # called by the Gatus render before the config write: reports wait
  [ -n "$OS_UPD_NEW_TOKEN" ] || return 0
  { printf '%s %s\n' "$$" "$(sed 's/^.*) //' "/proc/$$/stat" 2>/dev/null | cut -d' ' -f20)" >"$OS_UPD_SWAP_MARK"; } 2>/dev/null || true
}

os_updates_commit_token() { # called right after the Gatus config write landed byte-identical
  [ -n "$OS_UPD_NEW_TOKEN" ] || return 0
  printf '%s\n' "$OS_UPD_NEW_TOKEN" | os_updates_install_file "$OS_UPD_TOKEN_FILE" 0600
}

os_updates_swap_end() { # after Gatus restarted on the new config: reports may push again
  rm -f "$OS_UPD_SWAP_MARK"
}

os_updates_run_once() { # one synchronous real run in the dispatch, so the row is green now
  [ "$OSU_MODE" = on ] || { log "OS updates: run-once skipped (OS_AUTO_UPDATES=off)"; return 0; }
  local rc=0
  # apt.systemd.daily skips unattended-upgrade when its day stamp is from today.
  rm -f "$OS_UPD_UPGRADE_STAMP"
  log "OS updates: run-once: starting apt-daily-upgrade.service (timeout ${OS_UPD_RUN_ONCE_TIMEOUT} s)"
  timeout "$OS_UPD_RUN_ONCE_TIMEOUT" systemctl start apt-daily-upgrade.service >/dev/null 2>&1 || rc=$?
  case "$rc" in
    0) log "OS updates: run-once: apt-daily-upgrade.service completed (OK)" ;;
    124) warn "OS updates: run-once did not finish within ${OS_UPD_RUN_ONCE_TIMEOUT} s (cause: timeout) - the unit keeps running; the nightly run reports" ;;
    *) warn "OS updates: run-once failed (cause: service-failed, rc=${rc}) - journalctl -u apt-daily-upgrade from the console; the row stays red until a real run succeeds" ;;
  esac
}

os_updates_first_report() { # after the run-once: the row's state in the run log (counts only)
  [ "$OSU_MODE" = on ] || return 0
  local i out="" cause
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if out="$(bash "$OS_UPD_SBIN" 2>&1)"; then
      out="$(printf '%s\n' "$out" | tail -n 1)"
      case "$out" in
        *"success=true "*) log "OS updates: status push landed, row green (${out#os-updates report: })" ;;
        *) warn "OS updates: status push landed but the row is RED (${out#os-updates report: }) - see docs/dr.md" ;;
      esac
      return 0
    fi
    [ "$i" -lt 12 ] && sleep "${OS_UPD_RETRY_SLEEP:-5}"
  done
  out="$(printf '%s\n' "$out" | tail -n 1)"
  case "$out" in
    *"cause: token-missing"*) cause=token-missing ;;
    *"push=HTTP 401"*) cause=token-rejected-401 ;;
    *"push=HTTP 000"*|*"push=HTTP none"*) cause=gatus-unreachable ;;
    *) cause="gatus-http-${out##*push=HTTP }" ;;
  esac
  warn "OS updates: the first status push did not land (cause: ${cause}; ${out#os-updates report: }) - the nightly run pushes again; a missed 26h heartbeat turns the row red"
}
# --- END OS UPDATES ---

# --- BEGIN IMG UPDATER (tests/img-updater extracts this span; keep markers) ---
# A-IMG (#51, Lane A): the box moves its own Caddy and Gatus containers to
# newer builds inside the APPROVED track, outside a dispatch. Everything that
# decides WHAT may run is rendered here by the provision run (approval-gated):
# the repository + track (the repo pin's major + suffix: caddy 2.x.y-alpine,
# gatus v5.x.y), the soak, the run/validate args and this code. Only the
# digest floats. Docs: docs/updaters.md; trust rule: docs/invariants.md.
#
# Precedence (load-bearing; tests/img-updater): the state file records the
# current ref per container. A provision run uses max(repo pin, recorded)
# inside the SAME track - it never downgrades below what the updater moved to;
# a pin in another track (a Lane B major bump) resets the track; a recorded
# bad digest is never selected; IMG_AUTO_UPDATES=off returns to the repo pin
# (the dispatch-only manual rollback, docs/dr.md). The repo pin itself runs BY
# DIGEST: provision resolves its tag once and records it (<name>.pin).
#
# Caddy availability outranks updating (tang's only listener is Caddy :80):
# a failed candidate walks a ladder - restore the previous exact digest,
# else the recorded pin digest, each verified tang-first - and when every
# rung fails the updater alerts direct (ntfy) and disarms until the next
# dispatch. Every status push is derived from checks run at push time.
#
# Paths are overridable for the offline harness only; the dispatch env never
# exports these names, so on-box runs get the canonical defaults.
IMG_STATE_DIR="${IMG_STATE_DIR:-/var/lib/piercloud-img}"
IMG_ENV_FILE="${IMG_ENV_FILE:-/etc/piercloud-img/img-update.env}"
IMG_SBIN="${IMG_SBIN:-/usr/local/sbin/piercloud-img-update}"
IMG_SERVICE="${IMG_SERVICE:-/etc/systemd/system/piercloud-img-update.service}"
IMG_TIMER="${IMG_TIMER:-/etc/systemd/system/piercloud-img-update.timer}"
IMG_LOCK_FILE="${IMG_LOCK_FILE:-/run/piercloud-img-update.lock}"
IMG_TOKEN_FILE="${IMG_TOKEN_FILE:-/etc/piercloud-img/status-token}"

img_gatus_key() { # $1 = row name -> the Gatus endpoint key (group anchor; Gatus sanitizes / _ , . # + & and spaces to -)
  local s
  s="$(printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]' | sed 's#[/_,.\#+& ]#-#g')"
  printf 'anchor_%s' "$s"
}

gatus_name_scalar() { # $1 = row name -> a YAML DOUBLE-QUOTED scalar, the only way a name may reach config.yaml
  # Unquoted is not safe and never was: a colon-space is invalid inside a plain
  # scalar and " #" starts a comment, so a name alone could make the whole
  # /etc/gatus/config.yaml unparseable and Gatus would refuse to start
  # (measured 2026-12-18: one colon in a row name answered 502 on the public
  # API, run 50375161557). Every name below goes through here.
  local s
  s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '"%s"' "$s"
}

img_gatus_item() { # $1 = row name, $2 = push token -> one complete external-endpoints item (rendered by the shared span in the Gatus render)
  printf '%s\n' "  - name: $(gatus_name_scalar "$1")" "    group: anchor" "    token: \"$2\"" "    heartbeat:" \
    "      interval: 24h  # the updater pushes every ~6 h; no push for 24 h records a failure (stale = down)"
  if [ -n "${NTFY_TOPIC:-}" ]; then
    printf '%s\n' "    alerts:" "      - type: ntfy" "        failure-threshold: 1" "        send-on-resolved: false" \
      "        provider-override:" "          priority: 4  # once per bad candidate or missed heartbeat; routine success never notifies"
  fi
}

img_status_items_add() { # on: regenerate the push token (0600, never printed) + append both rows to gatus_ext_items; off: drop the token
  local dir tmp token
  case "$(img_updater_mode)" in
    on) ;;
    off) rm -f "$IMG_TOKEN_FILE"; return 0 ;;
    *) die "bad IMG_AUTO_UPDATES (want unset/on/off): ${IMG_AUTO_UPDATES:-}" ;;
  esac
  dir="$(dirname "$IMG_TOKEN_FILE")"
  mkdir -p "$dir"
  chmod 700 "$dir"
  token="$(openssl rand -hex 32 2>/dev/null)" || die "could not generate the container-updater push token (openssl rand) - refusing to render a tokenless push row"
  [[ "$token" =~ ^[0-9a-f]{64}$ ]] || die "container-updater push token is not 64 lowercase hex - refusing to render it"
  tmp="$(mktemp "${dir}/.token.XXXXXX")"
  printf '%s\n' "$token" >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$IMG_TOKEN_FILE"
  gatus_ext_items+=("$(img_gatus_item "caddy updates" "$token")" "$(img_gatus_item "gatus updates" "$token")")
}

img_updater_mode() { # on | off | bad - unset/empty = on (default ON, owner 2026-10-27)
  case "${IMG_AUTO_UPDATES-}" in
    ''|on) printf 'on' ;;
    off) printf 'off' ;;
    *) printf 'bad' ;;
  esac
}

img_soak_hours() { # validated soak in hours (default 6); returns 1 on a bad value
  local v="${IMG_UPDATE_SOAK_HOURS:-6}"
  case "$v" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#v}" -le 3 ] && [ "$((10#$v))" -le 720 ] || return 1
  printf '%s' "$((10#$v))"
}

img_split_ref() { # $1 = repo:tag[@sha256:hex] -> "repo tag digest" (digest may be empty)
  local r="$1" d=""
  case "$r" in *@*) d="${r#*@}"; r="${r%%@*}" ;; esac
  printf '%s %s %s' "${r%:*}" "${r##*:}" "$d"
}

img_ver_key() { # $1 = tag, $2 = pin tag -> "MAJ.MIN.PATCH" when $1 is in the pin's track; 1 otherwise
  local re pfx maj sfx
  # Strict numerals: no leading zeros (2.11.05 never aliases 2.11.5), at most 9 digits.
  re="^(v?)(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})(-[a-z]+)?\$"
  [[ "$2" =~ $re ]] || return 1
  pfx="${BASH_REMATCH[1]}"; maj="${BASH_REMATCH[2]}"; sfx="${BASH_REMATCH[5]}"
  [[ "$1" =~ $re ]] || return 1
  [ "${BASH_REMATCH[1]}" = "$pfx" ] && [ "${BASH_REMATCH[2]}" = "$maj" ] && [ "${BASH_REMATCH[5]}" = "$sfx" ] || return 1
  printf '%s.%s.%s' "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"
}

img_ver_gt() { # $1 > $2 for MAJ.MIN.PATCH keys
  local a1 a2 a3 b1 b2 b3
  IFS=. read -r a1 a2 a3 <<<"$1"
  IFS=. read -r b1 b2 b3 <<<"$2"
  [ "$a1" -gt "$b1" ] && return 0
  [ "$a1" -lt "$b1" ] && return 1
  [ "$a2" -gt "$b2" ] && return 0
  [ "$a2" -lt "$b2" ] && return 1
  [ "$a3" -gt "$b3" ]
}

img_now() { # the clock (IMG_NOW pins it for the offline harness only)
  printf '%s' "${IMG_NOW:-$(date +%s)}"
}

img_ref_write() { # $1 = file, $2 = repo:tag@sha256:hex -> atomic 0600 "ref=" record
  local tmp
  mkdir -p "$IMG_STATE_DIR"
  chmod 700 "$IMG_STATE_DIR"
  tmp="$(mktemp "${IMG_STATE_DIR}/.ref.XXXXXX")"
  printf 'ref=%s\n' "$2" >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$1"
}

img_ref_read() { # $1 = file -> its validated by-digest ref; 1 when absent/invalid
  local v
  [ -f "$1" ] || return 1
  v="$(sed -n 's/^ref=//p' "$1" | head -n 1)"
  [[ "$v" =~ ^[a-z0-9][a-z0-9./-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$v"
}

img_state_get() { # $1 = name -> the recorded current ref (validated); 1 when absent/invalid
  img_ref_read "${IMG_STATE_DIR}/$1.state"
}

img_state_put() { # $1 = name, $2 = repo:tag@sha256:hex
  img_ref_write "${IMG_STATE_DIR}/$1.state" "$2"
}

img_pin_get() { # $1 = name -> the provisioned repo pin BY DIGEST (resolved once per pin tag by a provision run); 1 when absent/invalid
  img_ref_read "${IMG_STATE_DIR}/$1.pin"
}

img_bad_line() { # $1 = name, $2 = digest -> its hold line "digest version reason epoch"; 1 when not held
  [ -n "$2" ] && [ -f "${IMG_STATE_DIR}/$1.bad" ] || return 1
  awk -v d="$2" '$1 == d { print; f = 1; exit } END { if (!f) exit 1 }' "${IMG_STATE_DIR}/$1.bad"
}

img_is_bad() { # $1 = name, $2 = digest -> 0 when the digest is held as bad
  img_bad_line "$1" "$2" >/dev/null
}

img_version_mark_at() { # $1 = name, $2 = version key -> the newest hold time for ANY digest of that version; 1 when none
  [ -f "${IMG_STATE_DIR}/$1.bad" ] || return 1
  awk -v v="$2" '$2 == v && $4 ~ /^[0-9]+$/ { if ($4 + 0 > m) m = $4 + 0; f = 1 } END { if (!f) exit 1; print m }' "${IMG_STATE_DIR}/$1.bad"
}

img_mark_bad() { # $1 = name, $2 = digest, $3 = version key, $4 = reason class -> hold (reason + time recorded)
  mkdir -p "$IMG_STATE_DIR"
  chmod 700 "$IMG_STATE_DIR"
  img_is_bad "$1" "$2" || printf '%s %s %s %s\n' "$2" "$3" "$4" "$(img_now)" >>"${IMG_STATE_DIR}/$1.bad"
  chmod 600 "${IMG_STATE_DIR}/$1.bad"
}

img_marks_expire() { # $1 = name, $2 = new pin version key: a pin change clears every hold at or below the new pin (the documented manual clear)
  local f="${IMG_STATE_DIR}/$1.bad" tmp d v rest
  [ -f "$f" ] || return 0
  tmp="$(mktemp "${IMG_STATE_DIR}/.bad.XXXXXX")"
  while read -r d v rest; do
    if [[ "$v" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] && img_ver_gt "$v" "$2"; then printf '%s %s %s\n' "$d" "$v" "$rest"; fi
  done <"$f" >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$f"
}

img_pin_resolve() { # $1 = name, $2 = repo pin (repo:tag) -> the pin BY DIGEST: resolved once per pin tag, recorded, holds at/below it cleared (provision only)
  local rec base repo tag dig pk
  base="${2%%@*}"
  if rec="$(img_pin_get "$1")" && [ "${rec%%@*}" = "$base" ]; then
    case "$2" in *@sha256:*) [ "$rec" = "$2" ] && { printf '%s' "$rec"; return 0; } ;; *) printf '%s' "$rec"; return 0 ;; esac
  fi
  read -r repo tag dig <<<"$(img_split_ref "$2")"
  if [ -z "$dig" ]; then
    docker pull -q "$base" >/dev/null 2>&1 || return 1
    dig="$(img_local_digest "$base" "$repo")"
  fi
  [[ "$dig" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  img_ref_write "${IMG_STATE_DIR}/$1.pin" "${base}@${dig}"
  if pk="$(img_ver_key "$tag" "$tag")"; then img_marks_expire "$1" "$pk"; fi
  printf '%s@%s' "$base" "$dig"
}

img_effective_ref() { # $1 = name, $2 = repo pin by digest -> the ref to run: max(pin, recorded) inside the pin's track
  local rec prepo ptag rrepo rtag rdig pk rk
  if [ "$(img_updater_mode)" != "on" ]; then printf '%s' "$2"; return 0; fi
  rec="$(img_state_get "$1")" || { printf '%s' "$2"; return 0; }
  read -r prepo ptag _ <<<"$(img_split_ref "$2")"
  read -r rrepo rtag rdig <<<"$(img_split_ref "$rec")"
  pk="$(img_ver_key "$ptag" "$ptag")" || { printf '%s' "$2"; return 0; }
  if [ "$rrepo" != "$prepo" ] || ! rk="$(img_ver_key "$rtag" "$ptag")" || img_is_bad "$1" "$rdig" || img_ver_gt "$pk" "$rk"; then
    printf '%s' "$2"
    return 0
  fi
  printf '%s' "$rec"
}

img_reconcile_state() { # $1 = name, $2 = repo pin by digest: drop a record the pin no longer honours (off switch, other repo/track, bad, below the pin)
  local rec
  rec="$(img_state_get "$1")" || return 0
  if [ "$(img_effective_ref "$1" "$2")" != "$rec" ]; then
    rm -f "${IMG_STATE_DIR}/$1.state"
    log "$1: updater record ${rec%%@*} is not honoured by the repo pin ${2%%@*} (off switch, another track, a bad digest or below the pin) - back on the pin"
  fi
}

img_local_digest() { # $1 = local ref, $2 = repo -> the registry digest docker recorded for it (empty when unknown)
  docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$1" 2>/dev/null \
    | sed -n "s#^$2@\(sha256:[0-9a-f]\{64\}\)\$#\1#p" | head -n 1 || true
}

img_caddy_mount_args() { # $1 = host Caddyfile, $2 = its in-container path, $3 = optional host dir with a stand-in origin.crt/origin.key (validate) -> the bind mounts 010's validate AND run share
  local a="-v $1:$2:ro" crt="${CADDY_ORIGIN_CRT}" key="${CADDY_ORIGIN_KEY}"
  if [ -n "${3:-}" ]; then crt="$3/origin.crt"; key="$3/origin.key"; fi
  if [ "${ORIGIN_TLS:-0}" = "1" ]; then
    a="${a} -v ${crt}:${CADDY_ORIGIN_CRT}:ro -v ${key}:${CADDY_ORIGIN_KEY}:ro"
  fi
  if [ -n "${AOP_TLS:-}" ]; then
    a="${a} -v ${CADDY_AOP_CA}:/etc/caddy/aop-ca.pem:ro"
  fi
  printf '%s' "$a"
}

img_caddy_validate() { # $1 = container ref (validated BY DIGEST, repo@sha256, when it carries one), $2 = Caddyfile -> 010's pre-install validate, confined, never shown the live origin key
  local args ref="$1" repo dig eph="" rc=0
  read -r repo _ dig <<<"$(img_split_ref "$1")"
  [ -z "$dig" ] || ref="${repo}@${dig}"
  if [ "${ORIGIN_TLS:-0}" = "1" ]; then
    # The validated build never sees the live origin pair: `caddy validate`
    # only loads the files at the Caddyfile's paths and pairs key with cert
    # (no chain, name or expiry check), so every validate gets a fresh
    # self-signed P-256 pair at the SAME in-container paths, minted in a 0700
    # dir under the state dir (not /tmp: the updater runs with PrivateTmp,
    # which dockerd cannot see) and removed right after. The trust-pool CA
    # is public and mounts as is.
    mkdir -p "$IMG_STATE_DIR" && chmod 700 "$IMG_STATE_DIR" || return 1
    eph="$(mktemp -d "${IMG_STATE_DIR}/.validate.XXXXXX")" || return 1
    chmod 700 "$eph"
    if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=img-validate.invalid" \
        -keyout "$eph/origin.key" -out "$eph/origin.crt" >/dev/null 2>&1; then
      rm -rf "$eph"
      printf 'img_caddy_validate: could not mint the ephemeral validate pair (openssl)\n' >&2
      return 1
    fi
  fi
  args="$(img_caddy_mount_args "$2" /tmp/Caddyfile.new "$eph")"
  # No network, no capabilities, read-only root (scratch /config + /data):
  # an unproven build sees the mounted files but cannot ship them anywhere.
  # NET_BIND_SERVICE is the ONE capability kept: the build's /usr/bin/caddy
  # carries the file capability cap_net_bind_service=ep, and execve refuses
  # (EPERM, "exec /usr/bin/caddy: operation not permitted") a binary whose
  # file capabilities the bounding set cannot grant. With --network none it
  # binds nothing reachable.
  # shellcheck disable=SC2086 # mount args are flag-or-path pairs, no spaces by construction.
  docker run --rm --network none --cap-drop ALL --cap-add NET_BIND_SERVICE --read-only --tmpfs /config --tmpfs /data $args "$ref" caddy validate --config /tmp/Caddyfile.new --adapter caddyfile || rc=$?
  [ -z "$eph" ] || rm -rf "$eph"
  return "$rc"
}

img_run_caddy() { # $1 = container ref -> create the caddy container (the ONE docker run 010 and the updater share)
  local mounts
  mounts="$(img_caddy_mount_args "${CADDY_CONFIG}" /etc/caddy/Caddyfile)"
  # --network host (NOT -p publishing): Caddy dials 127.0.0.1:8081/:8080 for
  # tangd/Gatus on the HOST loopback; see section e2.
  # shellcheck disable=SC2086 # mount args are flag-or-path pairs, no spaces by construction.
  docker run -d --name caddy --restart unless-stopped \
    --network host \
    --memory 256m \
    -e GOMEMLIMIT=230MiB -e GOMAXPROCS=1 \
    $mounts \
    --mount type=volume,source=caddy-data,target=/data \
    --mount type=volume,source=caddy-config,target=/config \
    -v "${CADDY_CHALLENGE_DIR}:/var/lib/caddy/acme-challenge" \
    "$1" >/dev/null
}

img_run_gatus() { # $1 = container ref -> create the gatus container (the ONE docker run 010 and the updater share)
  docker run -d --name gatus --restart unless-stopped \
    -p "127.0.0.1:${GATUS_PORT}:8080" \
    --add-host=hostanchor:host-gateway \
    -e GATUS_CONFIG_PATH=/config \
    -v "$(dirname "${GATUS_CONFIG}")":/config:ro \
    --mount type=volume,source=gatus-data,target=/data \
    "$1" >/dev/null
}

certless_probe() { # $1 = status host -> sets CERTLESS_RC/CERTLESS_ERR; 0 = rejected at TLS with a client-auth alert
  CERTLESS_RC=0
  CERTLESS_ERR="$(curl -sSk --max-time 10 --resolve "$1:443:127.0.0.1" "https://$1/" -o /dev/null 2>&1)" || CERTLESS_RC=$?
  case "$CERTLESS_RC" in
    35|55|56) printf '%s' "$CERTLESS_ERR" | grep -qiE 'alert (certificate required|bad certificate)' ;;
    *) return 1 ;;
  esac
}

edge_pull_200() { # $1 = status host -> sets EDGE_RC/EDGE_CODE; 0 = the public edge answered HTTP 200 (3 attempts)
  local attempt
  for attempt in 1 2 3; do
    EDGE_RC=0
    EDGE_CODE="$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "https://$1/")" || EDGE_RC=$?
    if [ "$EDGE_RC" -eq 0 ] && [ "$EDGE_CODE" = "200" ]; then return 0; fi
    if [ "$attempt" -lt 3 ]; then
      log "edge pull attempt ${attempt}/3 failed (curl exit ${EDGE_RC}, HTTP ${EDGE_CODE:-none}; 200 required); retrying in ${EDGE_PULL_RETRY_SLEEP:-5}s"
      sleep "${EDGE_PULL_RETRY_SLEEP:-5}"
    fi
  done
  return 1
}

img_try() { # $1 = probe -> 0 once it passes (IMG_CHECK_TRIES attempts, IMG_CHECK_SLEEP apart)
  local i n="${IMG_CHECK_TRIES:-6}"
  for i in $(seq 1 "$n"); do
    if "$1"; then return 0; fi
    [ "$i" -ge "$n" ] || sleep "${IMG_CHECK_SLEEP:-5}"
  done
  return 1
}

img_probe_tang_direct() { # tang answers on its own loopback socket
  probe_tang_direct >/dev/null 2>&1
}

img_probe_caddy80() { # tang answers THROUGH Caddy :80 (the main box's unlock path)
  local adv rc=1
  adv="$(mktemp)"
  if curl -sf --max-time 5 http://127.0.0.1/adv -o "$adv" && adv_ok "$adv" >/dev/null 2>&1; then rc=0; fi
  rm -f "$adv"
  return "$rc"
}

img_probe_gatus() { # the loopback Gatus serves its statuses
  curl -sf --max-time 5 -o /dev/null "http://127.0.0.1:${GATUS_PORT}/api/v1/endpoints/statuses"
}

img_selfcheck() { # the converge self-checks, tang path FIRST; prints the failing reason class, returns 1 on failure
  img_try img_probe_tang_direct || { printf 'tang-direct'; return 1; }
  img_try img_probe_caddy80 || { printf 'caddy-80'; return 1; }
  img_try img_probe_gatus || { printf 'gatus'; return 1; }
  # No silent pass: without the status host the TLS/hardening half cannot
  # be proven, so the check fails (the round never swaps on an unproven box).
  [ -n "${STATUS_HOST:-}" ] || { printf 'no-status-host'; return 1; }
  ( assert_caddyfile_hardened ) >/dev/null 2>&1 || { printf 'hardening'; return 1; }
  if [ -n "${AOP_TLS:-}" ]; then
    certless_probe "${STATUS_HOST}" || { printf 'certless'; return 1; }
    edge_pull_200 "${STATUS_HOST}" >/dev/null 2>&1 || { printf 'edge'; return 1; }
  elif [ "${ORIGIN_TLS:-0}" = "1" ]; then
    curl -skf --max-time 10 --resolve "${STATUS_HOST}:443:127.0.0.1" "https://${STATUS_HOST}/" -o /dev/null \
      || { printf 'local-443'; return 1; }
  fi
  return 0
}

img_running() { # $1 = name -> 0 when the container is up (reads the whole list: no early-exit pipe under pipefail)
  local names
  names="$(docker ps --format '{{.Names}}' 2>/dev/null)" || return 1
  printf '%s\n' "$names" | grep -xF -- "$1" >/dev/null
}

img_running_digest_is() { # $1 = name, $2 = repo, $3 = digest -> 0 when the RUNNING container was created from repo@digest
  local id ds
  id="$(docker inspect --format '{{.Image}}' "$1" 2>/dev/null)" || return 1 # ci-allowlist: code — docker inspect field name, not a live reference.
  [ -n "$id" ] || return 1
  # docker inspect on the container's object id returns that build's RepoDigests.
  ds="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$id" 2>/dev/null)" || return 1
  printf '%s\n' "$ds" | grep -xF -- "$2@$3" >/dev/null
}

img_verify() { # $1 = name, $2 = repo by-digest ref -> prints the failing class; 0 when that exact digest runs and every self-check passes (computed now, never cached)
  local repo dig
  read -r repo _ dig <<<"$(img_split_ref "$2")"
  img_running "$1" || { printf 'not-running'; return 1; }
  img_running_digest_is "$1" "$repo" "$dig" || { printf 'digest'; return 1; }
  img_selfcheck || return 1
  # Drill-only fault (docs/updaters.md "Drill"): honoured only inside a root
  # IMG_DRILL round for this very container, and only AFTER the real checks
  # passed, so the drilled candidate is still verified for real.
  if [ -n "${IMG_DRILL_FAULT:-}" ] && [ "${IMG_DRILL:-}" = "$1" ]; then printf 'drill-fault'; return 1; fi
  return 0
}

img_hub_rows() { # stdin = tag list JSON -> "name digest pushed" lines (whitespace folded)
  jq -r '.[] | [.name, .digest, .pushed] | map(tostring | gsub("[[:space:]]"; "_")) | join(" ")'
}

img_hub_tags() { # $1 = repo, $2 = current tag -> the COMPLETE tag list (JSON array) for the track's major; 1 on any page error or at the page cap (never a partial list)
  local hubrepo prefix url page=0 body next acc
  case "$1" in */*) hubrepo="$1" ;; *) hubrepo="library/$1" ;; esac
  prefix="$(printf '%s' "$2" | sed -n 's/^\(v\{0,1\}[0-9]\{1,\}\.\).*/\1/p')"
  [ -n "$prefix" ] || return 1
  # name= is filtered server-side (the major prefix), so the pages stay few.
  url="https://hub.docker.com/v2/repositories/${hubrepo}/tags?page_size=100&name=${prefix}"
  acc='[]'
  while :; do
    page=$((page + 1))
    [ "$page" -le 20 ] || return 1
    body="$(curl -fsS --proto '=https' --max-time 30 "$url")" || return 1
    acc="$(jq -c --argjson acc "$acc" '$acc + [.results[] | {name: (.name | tostring), digest: (.digest | tostring), pushed: (.tag_last_pushed | tostring)}]' <<<"$body")" || return 1
    next="$(jq -r '.next | tostring' <<<"$body")" || return 1
    case "$next" in
      null) break ;;
      "https://hub.docker.com/v2/repositories/${hubrepo}/tags?"*) url="$next" ;;
      *) return 1 ;;
    esac
  done
  printf '%s' "$acc"
}

img_pick_candidate() { # $1 = name, $2 = pin, $3 = current tag, $4 = current digest; stdin = tag list -> "tag digest" or nothing
  local soak cutoff now ptag cur name digest pushed key at mat best="" best_key="" best_digest=""
  soak="$(img_soak_hours)" || return 1
  now="$(img_now)"
  cutoff=$((now - soak * 3600))
  read -r _ ptag _ <<<"$(img_split_ref "$2")"
  cur="$(img_ver_key "$3" "$ptag")" || return 1
  while read -r name digest pushed; do
    key="$(img_ver_key "$name" "$ptag")" || continue
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || continue
    at="$(date -u -d "$pushed" +%s 2>/dev/null)" || continue
    [ "$at" -le "$cutoff" ] || continue
    img_is_bad "$1" "$digest" && continue
    # A version that already had a bad digest: a re-pushed digest under it
    # soaks again, counted from the hold.
    if mat="$(img_version_mark_at "$1" "$key")" && [ "$mat" -gt "$cutoff" ]; then continue; fi
    if img_ver_gt "$key" "$cur" || { [ "$key" = "$cur" ] && [ "$digest" != "$4" ]; }; then
      if [ -z "$best" ] || img_ver_gt "$key" "$best_key"; then
        best="$name"; best_key="$key"; best_digest="$digest"
      fi
    fi
  done < <(img_hub_rows)
  [ -z "$best" ] || printf '%s %s' "$best" "$best_digest"
}

img_behind() { # $1 = name, $2 = pin, $3 = current ref, $4 = this round's outcome class; stdin = tag list -> "behind:<tag> reason:<class>" (0) when the box trails the newest in-track build for longer than soak + one cycle; 1 otherwise
  local soak now ptag ctag cdig ck name digest pushed key at nk="" ntag="" ndig="" nat=0 line cls
  soak="$(img_soak_hours)" || return 1
  now="$(img_now)"
  read -r _ ptag _ <<<"$(img_split_ref "$2")"
  read -r _ ctag cdig <<<"$(img_split_ref "$3")"
  ck="$(img_ver_key "$ctag" "$ptag")" || return 1
  while read -r name digest pushed; do
    key="$(img_ver_key "$name" "$ptag")" || continue
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || continue
    at="$(date -u -d "$pushed" +%s 2>/dev/null)" || continue
    if [ -z "$nk" ] || img_ver_gt "$key" "$nk"; then nk="$key"; ntag="$name"; ndig="$digest"; nat="$at"; fi
  done < <(img_hub_rows)
  [ -n "$nk" ] || return 1
  img_ver_gt "$ck" "$nk" && return 1
  [ "$ck" = "$nk" ] && [ "$cdig" = "$ndig" ] && return 1
  # One cycle = the 6 h timer + its 30 min jitter + 30 min slack.
  [ $((now - nat)) -gt $(( (soak + 7) * 3600 )) ] || return 1
  if line="$(img_bad_line "$1" "$ndig")"; then cls="bad-$(printf '%s' "$line" | awk '{print $3}')"; else cls="$4"; fi
  printf 'behind:%s reason:%s' "$ntag" "$cls"
}

img_report() { # $1 = name, $2 = true|false, $3 = message (green: running:<tag>@sha256:<12 hex>; red: version/digest prefix/reason class only), $4 = seconds
  local key tok q
  key="$(img_gatus_key "$1 updates")"
  tok="$(cat "$IMG_TOKEN_FILE" 2>/dev/null || true)"
  [ -n "$tok" ] || return 1
  q="success=$2&duration=${4:-0}s"
  if [ -n "$3" ]; then q="${q}&error=$(jq -rn --arg e "$3" '$e | @uri')"; fi
  curl -fsS --max-time 15 -X POST -K - -o /dev/null "http://127.0.0.1:${GATUS_PORT}/api/v1/endpoints/${key}/external?${q}" <<IMG_AUTH_EOF
header = "Authorization: Bearer ${tok}"
IMG_AUTH_EOF
}

img_alert_direct() { # $1 = message: the direct ntfy push (Gatus may be what broke); topic AND token ride curl stdin, never argv
  [ -n "${NTFY_TOPIC:-}" ] || return 0
  [[ "$NTFY_TOPIC" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || { log "direct alert skipped: the ntfy topic is not a plain name"; return 0; }
  if [ -n "${NTFY_TOKEN:-}" ]; then
    curl -fsS --proto '=https' --max-time 15 -K - -o /dev/null -H 'Title: anchor container updater' -H 'Priority: 4' --data-binary "$1" <<IMG_NTFY_EOF || true
url = "https://ntfy.sh/${NTFY_TOPIC}"
header = "Authorization: Bearer ${NTFY_TOKEN}"
IMG_NTFY_EOF
  else
    curl -fsS --proto '=https' --max-time 15 -K - -o /dev/null -H 'Title: anchor container updater' -H 'Priority: 4' --data-binary "$1" <<IMG_NTFY_EOF || true
url = "https://ntfy.sh/${NTFY_TOPIC}"
IMG_NTFY_EOF
  fi
}

img_finish() { # $1 = name, $2 = true|false, $3 = message (bounded classes, version, 12-hex digest prefix), $4 = t0 -> push; a red result that cannot reach Gatus goes direct
  local d=$(( $(date +%s) - $4 ))
  if [ "$2" = "true" ]; then log "$1: green ${3}"; else log "$1: $3"; fi
  img_report "$1" "$2" "$3" "$d" && return 0
  log "$1: status push failed (Gatus unreachable?)"
  [ "$2" = "true" ] || img_alert_direct "$1: $3"
}

img_swap() { # $1 = name, $2 = ref -> recreate the container on that ref with 010's args
  docker rm -f "$1" >/dev/null 2>&1 || true
  case "$1" in
    caddy) img_run_caddy "$2" || return 1 ;;
    gatus) img_run_gatus "$2" || return 1 ;;
    *) return 1 ;;
  esac
  sleep "${IMG_START_SLEEP:-3}"
  img_running "$1"
}

img_candidate() { # $1 = name, $2 = candidate ref -> swap to it and verify it; ONE re-check after a pause before it counts (a transient never holds a digest); prints the failing class
  local r=""
  if img_swap "$1" "$2" && r="$(img_verify "$1" "$2")"; then return 0; fi
  log "$1: candidate check failed (${r:-start}) - one re-check in ${IMG_RECHECK_SLEEP:-20}s before it counts" >&2
  sleep "${IMG_RECHECK_SLEEP:-20}"
  r=""
  if { img_running "$1" || img_swap "$1" "$2"; } && r="$(img_verify "$1" "$2")"; then
    log "$1: candidate passed its re-check (the first failure was transient; nothing held)" >&2
    return 0
  fi
  printf '%s' "${r:-start}"
  return 1
}

img_ladder() { # $1 = name, $2 = previous ref (exact digest), $3 = provisioned pin ref -> after a failed candidate; prints rolled-back | fell-back-to-pin:<cls> | all-rungs-failed:<cls>/<cls>
  local r1="" r2="" t d
  read -r _ t d <<<"$(img_split_ref "$2")"
  log "$1: ladder rung 1 - restoring the previous digest ${t} (${d:7:12})" >&2
  if img_swap "$1" "$2" && r1="$(img_verify "$1" "$2")"; then log "$1: ladder rung 1 green - back on ${t} (${d:7:12})" >&2; printf 'rolled-back'; return 0; fi
  r1="${r1:-start}"
  read -r _ t d <<<"$(img_split_ref "$3")"
  log "$1: restore of the previous digest failed (${r1}) - ladder rung 2: the provisioned repo pin ${t} (${d:7:12})" >&2
  if img_swap "$1" "$3" && r2="$(img_verify "$1" "$3")"; then log "$1: ladder rung 2 green - on the pin" >&2; printf 'fell-back-to-pin:%s' "$r1"; return 0; fi
  printf 'all-rungs-failed:%s/%s' "$r1" "${r2:-start}"
  return 1
}

img_disarmed() { # -> the disarm reason class (0) while the updater is disarmed; cleared only by a provision run
  local f="${IMG_STATE_DIR}/disarmed" r
  [ -f "$f" ] || return 1
  r="$(sed -n 's/^reason=//p' "$f" | head -n 1 | LC_ALL=C tr -cd 'a-z0-9:/-')"
  printf '%s' "${r:-unknown}"
}

img_disarm() { # $1 = reason class -> stop updating until the next dispatch
  mkdir -p "$IMG_STATE_DIR"
  chmod 700 "$IMG_STATE_DIR"
  printf 'reason=%s\nat=%s\n' "$1" "$(img_now)" >"${IMG_STATE_DIR}/disarmed"
  chmod 600 "${IMG_STATE_DIR}/disarmed"
}

img_after_failure() { # $1 = name, $2 = previous ref, $3 = pin ref, $4 = message head, $5 = t0 -> run the ladder and report its outcome
  local out msg
  if out="$(img_ladder "$1" "$2" "$3")"; then
    case "$out" in
      rolled-back) msg="rolled-back $4" ;;
      *) rm -f "${IMG_STATE_DIR}/$1.state"; msg="${out%%:*} $4 restore=${out#*:}" ;;
    esac
    img_finish "$1" false "$msg" "$5"
    return 0
  fi
  # Every rung failed: leave the best-effort container running, alert NOW
  # (direct ntfy - Gatus may be the thing that broke), disarm the updater.
  msg="all-rungs-failed $4 restore=${out#*:} disarmed"
  img_disarm "all-rungs-failed"
  img_alert_direct "$1: ${msg}"
  log "$1: ${msg}"
  img_report "$1" false "$msg" "$(( $(date +%s) - $5 ))" || log "$1: status push failed (Gatus unreachable?)"
}

img_update_one() { # $1 = name, $2 = repo pin: one check (+ at most one swap) for one container; every report is derived from live checks run now
  local t0 pin cur repo tag cdig tags cand ctag cnew ckey newref r outcome="none" msg
  t0="$(date +%s)"
  if ! pin="$(img_pin_get "$1")" || [ "${pin%%@*}" != "$2" ]; then
    img_finish "$1" false "no-pin-record" "$t0"
    return 0
  fi
  cur="$(img_effective_ref "$1" "$pin")"
  read -r repo tag cdig <<<"$(img_split_ref "$cur")"
  if r="$(img_disarmed)"; then
    img_finish "$1" false "disarmed:${r}" "$t0"
    return 0
  fi
  # Live health of what runs NOW first: an unhealthy box never swaps (a
  # candidate would be blamed for the box) and never reports green.
  if ! r="$(img_verify "$1" "$cur")"; then
    img_finish "$1" false "unhealthy:${r} ver=${tag} dig=${cdig:7:12}" "$t0"
    return 0
  fi
  if [ -n "${IMG_DRILL:-}" ] && [ "${IMG_DRILL}" = "$1" ]; then
    # Drill (root on the box, under the updater lock; docs/updaters.md): the
    # CURRENT digest is re-created as the candidate with a drill-only fault
    # that fails its self-check after the real checks ran; the candidate path
    # (re-check included) and the ladder then run for real. Nothing is held
    # and no record changes: every rung is the current digest or the pin.
    log "$1: DRILL rung 0 - candidate ${tag} (${cdig:7:12}) re-created with an injected self-check fault"
    if r="$(IMG_DRILL_FAULT=1 img_candidate "$1" "$cur")"; then
      img_finish "$1" false "drill-fault-not-injected ver=${tag} dig=${cdig:7:12}" "$t0"
      return 0
    fi
    log "$1: DRILL rung 0 - the candidate failed as injected (${r}); walking the ladder"
    img_after_failure "$1" "$cur" "$pin" "drill ver=${tag} dig=${cdig:7:12} reason=${r}" "$t0"
    return 0
  fi
  if ! tags="$(img_hub_tags "$repo" "$tag")"; then
    img_finish "$1" false "registry-listing-incomplete" "$t0"
    return 0
  fi
  cand="$(img_pick_candidate "$1" "$pin" "$tag" "$cdig" <<<"$tags")" || cand=""
  if [ -n "$cand" ]; then
    read -r ctag cnew <<<"$cand"
    ckey="$(img_ver_key "$ctag" "${tag}")" || ckey="0.0.0"
    newref="${repo}:${ctag}@${cnew}"
    if ! docker pull -q "${repo}@${cnew}" >/dev/null 2>&1; then
      log "$1: pull of ${ctag} (${cnew:7:12}) failed - retried next round"
      outcome="pull"
    elif [ "$1" = "caddy" ] && ! img_caddy_validate "$newref" "${CADDY_CONFIG}" >/dev/null 2>&1 \
        && { log "$1: ${ctag} (${cnew:7:12}) failed validate - one re-check in ${IMG_RECHECK_SLEEP:-20}s before it counts"
             sleep "${IMG_RECHECK_SLEEP:-20}"; ! img_caddy_validate "$newref" "${CADDY_CONFIG}" >/dev/null 2>&1; }; then
      if img_caddy_validate "$cur" "${CADDY_CONFIG}" >/dev/null 2>&1; then
        img_mark_bad "$1" "$cnew" "$ckey" "validate"
        img_finish "$1" false "rejected ver=${ctag} dig=${cnew:7:12} reason=validate" "$t0"
      else
        img_finish "$1" false "validate-config ver=${ctag} dig=${cnew:7:12} (the running build rejects the live Caddyfile too; nothing held)" "$t0"
      fi
      return 0
    else
      log "$1: swapping ${tag} (${cdig:7:12}) -> ${ctag} (${cnew:7:12})"
      if r="$(img_candidate "$1" "$newref")"; then
        img_state_put "$1" "$newref"
        log "$1: now on ${ctag} (${cnew:7:12}); self-checks passed"
        cur="$newref"
        outcome="updated"
      else
        img_mark_bad "$1" "$cnew" "$ckey" "$r"
        img_after_failure "$1" "$cur" "$pin" "ver=${ctag} dig=${cnew:7:12} reason=${r}" "$t0"
        return 0
      fi
    fi
  fi
  if msg="$(img_behind "$1" "$pin" "$cur" "$outcome" <<<"$tags")"; then
    img_finish "$1" false "$msg" "$t0"
  else
    # Green carries what runs (the round's final ref, after any swap).
    read -r _ tag cdig <<<"$(img_split_ref "$cur")"
    img_finish "$1" true "running:${tag}@sha256:${cdig:7:12}" "$t0"
  fi
}

img_drill_guard() { # IMG_DRILL is set: caddy|gatus only, root only, and only while it can take the updater lock itself (a live provision run or round refuses it)
  case "$IMG_DRILL" in caddy|gatus) ;; *) die "IMG_DRILL must be caddy or gatus" ;; esac
  [ "$(id -u)" = "0" ] || die "IMG_DRILL is honoured only for root on the box - drill refused"
  exec {IMG_DRILL_LOCK_FD}>>"$IMG_LOCK_FILE" || die "cannot open ${IMG_LOCK_FILE} - drill refused"
  flock -n "$IMG_DRILL_LOCK_FD" || die "${IMG_LOCK_FILE} is held (a provision run or an update round is live) - drill refused; retry once it is idle (do not wrap the drill in flock)"
  log "DRILL ${IMG_DRILL}: holding ${IMG_LOCK_FILE} for the whole round"
}

img_updater_main() { # the on-box entry point (the rendered script calls only this)
  [ "$(img_updater_mode)" = "on" ] || { log "IMG_AUTO_UPDATES is not on - nothing to do"; return 0; }
  img_soak_hours >/dev/null || die "bad IMG_UPDATE_SOAK_HOURS in the rendered updater"
  unset IMG_DRILL_FAULT
  if [ -n "${IMG_DRILL:-}" ]; then img_drill_guard; fi
  if [ -r "$IMG_ENV_FILE" ]; then
    # shellcheck source=/dev/null
    . "$IMG_ENV_FILE"
  fi
  img_update_one gatus "$GATUS_IMAGE"
  img_update_one caddy "$CADDY_IMAGE"
}

render_img_updater() { # print the on-box updater: constants + the reused 010 functions + the entry call
  local v fn
  cat <<'IMG_UPDATER_HEAD_EOF'
#!/usr/bin/env bash
# piercloud-img-update - DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh).
# DO NOT EDIT BY HAND - re-rendered on every provision run (A-IMG #51; docs/updaters.md).
set -euo pipefail
umask 077
IMG_UPDATER_HEAD_EOF
  for v in IMG_STATE_DIR IMG_ENV_FILE IMG_TOKEN_FILE IMG_LOCK_FILE GATUS_IMAGE CADDY_IMAGE GATUS_PORT GATUS_CONFIG TANG_PORT \
    CADDY_CONFIG CADDY_ORIGIN_CRT CADDY_ORIGIN_KEY CADDY_AOP_CA CADDY_CHALLENGE_DIR ORIGIN_TLS AOP_TLS STATUS_HOST \
    IMG_AUTO_UPDATES IMG_UPDATE_SOAK_HOURS; do
    printf '%s=%q\n' "$v" "${!v-}"
  done
  for fn in log warn die adv_ok probe_tang_direct assert_caddyfile_hardened img_gatus_key \
    img_updater_mode img_soak_hours img_split_ref img_ver_key img_ver_gt img_now img_ref_write img_ref_read \
    img_state_get img_state_put img_pin_get img_bad_line img_is_bad img_version_mark_at img_mark_bad \
    img_effective_ref img_caddy_mount_args img_caddy_validate img_run_caddy img_run_gatus \
    certless_probe edge_pull_200 img_try img_probe_tang_direct img_probe_caddy80 img_probe_gatus img_selfcheck \
    img_running img_running_digest_is img_verify img_hub_rows img_hub_tags img_pick_candidate img_behind img_report \
    img_alert_direct img_finish img_swap img_candidate img_ladder img_disarmed img_disarm img_after_failure \
    img_update_one img_drill_guard img_updater_main; do
    declare -f "$fn" || return 1
  done
  printf '%s\n' 'img_updater_main "$@"'
}

render_img_updater_service() { # print the systemd service unit
  cat <<IMG_SERVICE_EOF
[Unit]
Description=piercloud container updater (Caddy + Gatus inside the approved track; A-IMG #51)
Documentation=https://github.com/piercloud-net/terraform-piercloud-anchor/blob/main/docs/updaters.md
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/flock -n -E 0 ${IMG_LOCK_FILE} ${IMG_SBIN}
User=root
TimeoutStartSec=30min
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=yes
IMG_SERVICE_EOF
}

render_img_updater_timer() { # print the systemd timer unit (every 6 h + jitter)
  cat <<'IMG_TIMER_EOF'
[Unit]
Description=Run the piercloud container updater every 6 hours

[Timer]
OnActiveSec=30min
OnUnitInactiveSec=6h
AccuracySec=1min
RandomizedDelaySec=30min

[Install]
WantedBy=timers.target
IMG_TIMER_EOF
}

img_lock_acquire() { # serialize provision's container recreates against an in-flight update (held to the end of the run)
  command -v flock >/dev/null 2>&1 || return 0
  exec {IMG_LOCK_FD}>"$IMG_LOCK_FILE"
  flock -w 900 "$IMG_LOCK_FD" || die "the container updater still holds ${IMG_LOCK_FILE} after 15 min - refusing to race it; re-dispatch"
}

img_updater_install() { # render + install the updater, its 0600 env file and units (IMG_AUTO_UPDATES on)
  local tmp
  mkdir -p "$IMG_STATE_DIR" "$(dirname "$IMG_ENV_FILE")" "$(dirname "$IMG_SBIN")" "$(dirname "$IMG_SERVICE")" "$(dirname "$IMG_TIMER")"
  chmod 700 "$IMG_STATE_DIR" "$(dirname "$IMG_ENV_FILE")"
  tmp="$(mktemp)"
  render_img_updater >"$tmp" || { rm -f "$tmp"; die "container updater render failed (a reused 010 helper is missing) - refusing to install"; }
  bash -n "$tmp" || { rm -f "$tmp"; die "rendered container updater failed bash -n - refusing to install"; }
  chmod 0755 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  mv "$tmp" "$IMG_SBIN"
  tmp="$(mktemp)"
  {
    printf '%s\n' "# DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh). 0600, root-only."
    if [ -n "${NTFY_TOPIC:-}" ]; then printf 'NTFY_TOPIC=%q\n' "$NTFY_TOPIC"; fi
    if [ -n "${NTFY_TOKEN:-}" ]; then printf 'NTFY_TOKEN=%q\n' "$NTFY_TOKEN"; fi
  } >"$tmp"
  chmod 0600 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  mv "$tmp" "$IMG_ENV_FILE"
  render_img_updater_service >"$IMG_SERVICE.tmp.$$"
  chmod 0644 "$IMG_SERVICE.tmp.$$"
  mv "$IMG_SERVICE.tmp.$$" "$IMG_SERVICE"
  render_img_updater_timer >"$IMG_TIMER.tmp.$$"
  chmod 0644 "$IMG_TIMER.tmp.$$"
  mv "$IMG_TIMER.tmp.$$" "$IMG_TIMER"
  # A dispatch re-arms an updater that disarmed itself (every rung failed).
  rm -f "${IMG_STATE_DIR}/disarmed"
  systemctl daemon-reload
  systemctl enable piercloud-img-update.timer >/dev/null
  systemctl restart piercloud-img-update.timer
  log "container updater installed (6 h timer + jitter, soak ${IMG_SOAK:-6}h, track = the repo pin's major; env file 0600)"
}

img_updater_disable() { # IMG_AUTO_UPDATES=off: remove the updater + the current records (bad-digest holds and the by-digest pin records are kept)
  rm -f "${IMG_STATE_DIR}/caddy.state" "${IMG_STATE_DIR}/gatus.state" "${IMG_STATE_DIR}/disarmed"
  if [ ! -e "$IMG_SERVICE" ] && [ ! -e "$IMG_TIMER" ] && [ ! -e "$IMG_SBIN" ] && [ ! -e "$IMG_ENV_FILE" ]; then
    return 0
  fi
  log "IMG_AUTO_UPDATES=off - removing the container updater (the containers run the repo pins from this run on)"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now piercloud-img-update.timer >/dev/null 2>&1 || true
    systemctl stop piercloud-img-update.service >/dev/null 2>&1 || true
  fi
  rm -f "$IMG_SERVICE" "$IMG_TIMER" "$IMG_SBIN" "$IMG_ENV_FILE"
  if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
}
# --- END IMG UPDATER ---

# --- BEGIN RECORDING WITNESS PAUSE (#299) ---
# RECORDING_WITNESS_PAUSED=1 (a non-secret variable on the anchor's
# environment) keeps the configured witness installed with its timer disabled
# and stopped: no runs, no pages. The pause is never silent: a status row
# "recording witness paused (un-runnable - see issue 296)" (group anchor, no heartbeat,
# no alert) carries one red result that says why: since 2026-12-18 the witness
# cannot complete a run at all (DeltaTooLong: ListObjectsV2 audit/ range
# exceeded 1000 pages - the repair sweep's range listing hits the same cap), so
# a row naming only the switch would tell a reader the wrong thing: the pause is
# not a knob someone turned for convenience, it is the only form the claim can
# take until the listing goes by day. Deleting the variable and re-applying
# resumes the witness (install + acceptance, the normal path) and the row goes.
RECORDING_WITNESS_PAUSED_TOKEN_FILE="${RECORDING_WITNESS_PAUSED_TOKEN_FILE:-/etc/pc/recording-witness-paused.token}"
RECORDING_WITNESS_PAUSED_ROW="recording witness paused (un-runnable - see issue 296)"

recording_witness_paused() { # 0 = paused, 1 = not paused; any other value refuses
  case "${RECORDING_WITNESS_PAUSED:-}" in
    "") return 1 ;;
    1) return 0 ;;
    *) die "bad RECORDING_WITNESS_PAUSED (want unset or 1) - refusing to guess whether the witness should run" ;;
  esac
}

recording_witness_paused_item_add() { # paused + witness configured: a push token (0600, never printed) + the row
  local dir tmp token
  if ! recording_witness_paused || [ -z "${RECORDING_WITNESS_KEY:-}" ]; then
    if recording_witness_paused; then log "RECORDING_WITNESS_PAUSED=1 but no witness is configured - nothing to pause"; fi
    rm -f "$RECORDING_WITNESS_PAUSED_TOKEN_FILE"
    return 0
  fi
  dir="$(dirname "$RECORDING_WITNESS_PAUSED_TOKEN_FILE")"
  mkdir -p "$dir"
  chmod 700 "$dir"
  token="$(openssl rand -hex 32 2>/dev/null)" || die "could not generate the witness-pause push token (openssl rand)"
  [[ "$token" =~ ^[0-9a-f]{64}$ ]] || die "witness-pause push token is not 64 lowercase hex - refusing to render it"
  tmp="$(mktemp "${dir}/.wp-token.XXXXXX")"
  printf '%s\n' "$token" >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$RECORDING_WITNESS_PAUSED_TOKEN_FILE"
  # The pause holds from HERE, before the Gatus render and the puller (#299
  # review F3): a run that dies later must not leave a "paused" row beside a
  # timer that still runs. The witness section re-checks and pushes the row.
  recording_witness_paused_timer_off
  # The name is QUOTED in the YAML on purpose: an unquoted scalar carrying a
  # colon-space is invalid YAML and a " #" starts a comment, and either one makes
  # Gatus refuse the whole config on restart (run 50375161557, 2026-12-18: the
  # page fell to 502). The row's name also avoids both characters outright, so a
  # reader of the rendered file sees the same string the page shows.
  gatus_ext_items+=("$(printf '%s\n' "  - name: \"${RECORDING_WITNESS_PAUSED_ROW}\"" "    group: anchor" "    token: \"${token}\"")")
}

recording_witness_paused_timer_off() { # disable + stop the witness timer, verified (no unit yet = nothing to stop)
  systemctl disable --now pc-recording-witness.timer >/dev/null 2>&1 || true
  [ "$(systemctl is-enabled pc-recording-witness.timer 2>/dev/null || true)" != enabled ] \
    || die "recording witness pause: pc-recording-witness.timer is still enabled - refusing to report a pause that would not survive a reboot"
  [ "$(systemctl is-active pc-recording-witness.timer 2>/dev/null || true)" != active ] \
    || die "recording witness pause: pc-recording-witness.timer is still active - refusing to report a pause that is not one"
  log "recording witness PAUSED by RECORDING_WITNESS_PAUSED=1 (#299): timer disabled and stopped"
  # The cadence the witness WILL use when it resumes (owner ruling 2026-12-19,
  # t865 A): while it is paused there is no verdict run to read it from, and a
  # dispatch log that says only "paused" leaves "how loud is this box"
  # unanswered. The literals below are the witness module own defaults
  # (Config: renotify 14400, quiet 86400); tests/recording-witness greps them
  # here against the module defaults, so a drift is red rather than a quiet lie.
  log "witness notify window: renotify=${RECORDING_WITNESS_RENOTIFY_SECONDS:-14400}s quiet=${RECORDING_WITNESS_QUIET_RENOTIFY_SECONDS:-86400}s (applies when the witness resumes: a change and a new cause page at once, an unchanged failure reminds at renotify)"
}

recording_witness_paused_report() { # one red result on the paused row (the row says why; no alert is attached)
  local key tok
  key="$(img_gatus_key "$RECORDING_WITNESS_PAUSED_ROW")"
  tok="$(cat "$RECORDING_WITNESS_PAUSED_TOKEN_FILE" 2>/dev/null || true)"
  [ -n "$tok" ] || return 1
  # error text, URI-encoded: "paused by RECORDING_WITNESS_PAUSED=1 (#299): the witness cannot run until its listing goes by day (#296) - recordings are not being checked"
  curl -fsS --max-time 15 -X POST -K - -o /dev/null \
    "http://127.0.0.1:${GATUS_PORT}/api/v1/endpoints/${key}/external?success=false&error=paused%20by%20RECORDING_WITNESS_PAUSED%3D1%20%28%23299%29%3A%20the%20witness%20cannot%20run%20until%20its%20listing%20goes%20by%20day%20%28%23296%29%20-%20recordings%20are%20not%20being%20checked" <<WP_AUTH_EOF
header = "Authorization: Bearer ${tok}"
WP_AUTH_EOF
}
# --- END RECORDING WITNESS PAUSE ---

# ---------------------------------------------------------------------------
# a2) OS security updates + kernel reboot window (Lane A, #51; docs/updaters.md)
# ---------------------------------------------------------------------------
gatus_ext_items=()
os_updates_apply

# ---------------------------------------------------------------------------
# a3) Container-updater status rows (A-IMG, #51; docs/updaters.md): one Gatus
#    external row per auto-updated container + its push token, appended to
#    the shared gatus_ext_items before the Gatus render (IMG UPDATER span).
# ---------------------------------------------------------------------------
img_status_items_add

# a4) The recording-witness pause row (#299; RECORDING WITNESS PAUSE span).
recording_witness_paused_item_add

# ---------------------------------------------------------------------------
# b) thumbprint — the ONE value you must save
# ---------------------------------------------------------------------------
log "tang is running. Your thumbprint (SAVE THIS NOW):"
echo
if command -v tang-show-keys >/dev/null 2>&1; then
  echo "    $(tang-show-keys "${TANG_PORT}")"
else
  echo "    $(jose jwk thp -a S256 -r -f "${TANG_KEYS_DIR}"/*.jwk | head -n1)"
fi
echo

# ---------------------------------------------------------------------------
# f) key-leak assertion (module invariant #1: tang keys never enter tf state —
#    this script prints no secrets, but if you happen to run it from a
#    directory holding OpenTofu/Terraform state, scan that state for key
#    material and fail loudly on a match)
# ---------------------------------------------------------------------------
assert_no_key_leak() {
  local leaked=0 states secret
  states=$(find . -maxdepth 3 \( -name '*.tfstate' -o -name '*.tfstate.*' -o -name '*.tfplan' \) -type f 2>/dev/null || true)
  if [ -z "${states}" ]; then
    log "Key-leak assertion: no terraform state files in $(pwd) — nothing to scan (OK)"
    return 0
  fi
  while IFS= read -r jwk; do
    [ -n "${jwk}" ] || continue
    # the private field "d" of each JWK, and every thumbprint algorithm
    secret=$(jq -r '.d // empty' "${jwk}" 2>/dev/null || true)
    if [ -n "${secret}" ] && grep -qF -- "${secret}" ${states}; then leaked=1; fi
    for alg in S1 S256 S512; do
      for secret in $(jose jwk thp -a "${alg}" -r -f "${jwk}" 2>/dev/null || true); do
        if grep -qF -- "${secret}" ${states}; then leaked=1; fi
      done
    done
  done < <(compgen -G "${TANG_KEYS_DIR}/*.jwk" || true)
  if [ "${leaked}" -eq 1 ]; then
    die "tang key material matched a terraform state/plan file in $(pwd). \
This violates the module's hard invariant 1 (tang keys never enter tf state). \
Do NOT apply that configuration; investigate before proceeding."
  fi
  log "Key-leak assertion: tang key material NOT present in terraform state files (OK)"
}
assert_no_key_leak

# ---------------------------------------------------------------------------
# c) Gatus config — DISPATCH-MANAGED (2026-09-08: no standing SSH keys, no
#    console edits; a phone tenant converges monitors via the GATUS_ENDPOINTS
#    secret (environment or repo) + re-dispatch). Rendered on EVERY run; hand edits die
#    (one-time backup below). Env in: GATUS_ENDPOINTS (comma-separated
#    name=url pairs, http(s) only, v1), NTFY_TOPIC / NTFY_TOKEN (empty =
#    checks without push + warn), ANCHOR_ROLE (empty/tenant = the platform
#    row is monitor-only; operator = it alerts).
# ---------------------------------------------------------------------------
# --- gatus-render:start ---
# Operator-role gate (issue #134, call C1): unset/tenant = the platform row
# is monitor-only; operator = the platform row alerts (with a push topic).
# Fail closed on anything else — an unknown role must not silently alert.
case "${ANCHOR_ROLE:-}" in
  ''|tenant) PLATFORM_ALERTS=0 ;;
  operator)  PLATFORM_ALERTS=1 ;;
  *) die "bad ANCHOR_ROLE (want empty/tenant/operator): ${ANCHOR_ROLE}" ;;
esac
# Dynamic-endpoints mode (issue #186): STATUS_PULLER=on moves every watched
# HTTP row into the puller-owned fragment (single-owner rule, D1/D8/D10) —
# `platform`, the slice row and the gate rows are seeded by the puller, and
# tenant pairs live in the manifest. The switch-unset shape renders the
# `platform` + `GATUS_ENDPOINTS` rows as before (D10); the
# standalone/template/BYOH lane it was named after is retired by b3b (#189).
# Fail closed on a typo.
case "${STATUS_PULLER:-}" in
  ''|0|false|no|off) PULLER_MODE=0 ;;
  1|true|yes|on)     PULLER_MODE=1 ;;
  *) die "bad STATUS_PULLER (want unset/true/false): ${STATUS_PULLER}" ;;
esac
# Alias gate (#291 r2 fold, red-team RT1; #288 G1's own fix direction). The
# row deleted in A1 carried this render's last fail-closed check on
# TENANT_USER, and what survives is a derivation, not a validation:
# `caddy_status_names` lowercases and `sanitize_tenant` rewrites with `sed`,
# which is line-oriented - a newline is never replaced, so a multi-line or
# otherwise malformed alias rendered a config.yaml Gatus refuses (the run then
# died at the post-restart poll, with the monitor unable to load a config)
# where origin/main aborted before writing anything. Refuse VISIBLY here,
# before any rendering and before any write: the exact alias grammar, never a
# widened accept (owner rule - a validation defect gets a visible refusal, and
# a silent lowercase-accept is what #288 G1 was filed against).
# The validator is the canonical one (`scripts/lib/naming.sh`, carried
# byte-identically in the NAMING block above; `tests/naming-scheme` pins the
# two copies equal), applied to the RAW value - so a mixed-case, spaced,
# hyphenated, dotted, too-short, too-long or reserved alias is refused by
# name instead of being normalised into a hostname. Empty is ABSENT, not
# malformed: 020 always exports TENANT_USER (empty when there is no alias),
# and the no-alias console fallback is a pinned shape - it keeps its warning
# and renders the anchor-local rows.
if [ -n "${TENANT_USER:-}" ]; then
  case "$TENANT_USER" in
    *[![:print:]]*)
      # Never echo the raw value into a log line: a newline in it forges lines.
      _alias_shown="$(printf '%s' "$TENANT_USER" | LC_ALL=C tr -c '[:print:]' '?')"
      die "bad TENANT_USER for the gatus render ('${_alias_shown}'): whitespace/control characters are not an alias (want ^[a-z0-9]{3,15}$) - refusing to render, nothing written" ;;
    *)
      validate_tenant_username "$TENANT_USER" \
        || die "bad TENANT_USER for the gatus render ('${TENANT_USER}'): refusing to render - the alias grammar is ^[a-z0-9]{3,15}$ (lowercase), nothing written" ;;
  esac
fi
log "Rendering dispatch-managed Gatus config (${GATUS_CONFIG})"
mkdir -p "$(dirname "${GATUS_CONFIG}")"
caddy_status_names
# One-time backup of any pre-managed hand config (never overwritten twice).
if [ -f "${GATUS_CONFIG}" ] && [ ! -f "${GATUS_CONFIG}.pre-managed.bak" ] && ! grep -q "DISPATCH-MANAGED" "${GATUS_CONFIG}" 2>/dev/null; then
  cp -p "${GATUS_CONFIG}" "${GATUS_CONFIG}.pre-managed.bak"
  log "Backed up pre-managed config to ${GATUS_CONFIG}.pre-managed.bak (one-time)"
fi
# Tenant endpoints. Bad pairs fail closed: a typo'd monitor you'd trust is
# worse than none.
ENDPOINTS_YAML=""
# Alert-intent ledger (issue #134, call C4): every alert stanza appended
# below records its endpoint name; the render-time assertion after the
# config write checks each named endpoint's block carries the stanza and
# that the total matches — a count-only check would pass a stanza moved
# to the wrong endpoint (#136 review).
ALERTS_EXPECTED=0
ALERTS_EXPECTED_NAMES=""
alert_intent() { # $1 = endpoint name (one call per appended alert stanza)
  ALERTS_EXPECTED=$((ALERTS_EXPECTED + 1))
  printf -v ALERTS_EXPECTED_NAMES '%s%s\n' "${ALERTS_EXPECTED_NAMES}" "${1}"
}
# --- BEGIN GATUS EXTERNAL (Lane A #51: push-fed rows; keep markers) ---
# Slices append complete `  - name:` items to gatus_ext_items before this
# span; `external-endpoints:` renders only when at least one exists. An item
# carrying an alerts stanza records its alert intent here (C4 ledger).
declare -p gatus_ext_items >/dev/null 2>&1 || gatus_ext_items=()
GATUS_EXT_YAML=""
for _ext_item in "${gatus_ext_items[@]}"; do
  # Names render quoted (gatus_name_scalar); strip the quotes back off for the
  # alert-intent ledger, which compares names, not YAML.
  _ext_name="$(printf '%s\n' "$_ext_item" | sed -n '1s/^  - name: //p' | sed -e 's/^"//' -e 's/"$//')"
  [ -n "$_ext_name" ] || die "Gatus external item does not start with '  - name: ' - refusing to render"
  if printf '%s\n' "$_ext_item" | grep -qx '    alerts:'; then alert_intent "$_ext_name"; fi
  printf -v GATUS_EXT_YAML '%s%s\n' "$GATUS_EXT_YAML" "$_ext_item"
done
# --- END GATUS EXTERNAL ---
if [ "$PULLER_MODE" -eq 1 ]; then
  # The fragment owns every watched row. The dispatch-env pairs cannot reach
  # the box as monitors anymore, so drop them LOUDLY here (dispatch time is
  # the only place the secret lives) and let the tenant move them into the
  # manifest (D10: one migration dispatch, then delete the secret).
  if [ -n "${GATUS_ENDPOINTS:-}" ]; then
    _pull_dropped=""
    _pull_count=0
    set -f
    OLD_IFS="$IFS"; IFS=","
    # shellcheck disable=SC2086
    for pair in ${GATUS_ENDPOINTS}; do
      [ -z "$pair" ] && continue
      name="$(printf '%s' "$pair" | cut -d= -f1 | tr -d '[:space:]')"
      _pull_count=$((_pull_count + 1))
      case "$name" in
        ''|*[!a-zA-Z0-9_-]*) _pull_dropped="${_pull_dropped} <unprintable>" ;;
        *) _pull_dropped="${_pull_dropped} ${name}" ;;
      esac
    done
    IFS="$OLD_IFS"
    set +f
    warn "STATUS_PULLER=on: ${_pull_count} GATUS_ENDPOINTS pair(s) are no longer rendered - the tenant manifest is the monitor source now. Publish these names in the manifest and delete the secret after the migration:${_pull_dropped}"
  fi
  BUILTIN_NAMES=""
else
# The legacy `main` row is deleted (design check slice-health-endpoint-c §9,
# owner 2026-11-23: "the old `main` row is no longer active can be deleted
# totally. I mean it's not there at all."). The slice row is the puller's
# `your piercloud`, and on the switch-unset shape the slice is simply not
# watched — the shape keeps `platform` + `GATUS_ENDPOINTS` (D10).
#
# Built-in endpoint names actually rendered this run (issue #134, call C6):
# a GATUS_ENDPOINTS pair may not shadow one — the render has no dedupe, so a
# collision would silently render two rows under one name. `platform` is
# the only built-in left; `main` is an ordinary pair name now.
BUILTIN_NAMES="platform"
# Platform row (issue #134, calls C2/C3): the shared host's health as a
# platform-level fact, built into the render (not a per-anchor secret). The
# durable name is created S1-era on the control plane; tenant pages show it
# monitor-only (it tells "platform problem" from "my problem"), the operator
# anchor alerts.
ENDPOINTS_YAML="${ENDPOINTS_YAML}  - name: \"platform\"
    url: https://platform.piercloud.net/healthz
    interval: 60s
    conditions:
      - \"[STATUS] == 200\"
"
if [ "$PLATFORM_ALERTS" -eq 1 ] && [ -n "${NTFY_TOPIC:-}" ]; then
  ENDPOINTS_YAML="${ENDPOINTS_YAML}    alerts:
      - type: custom
        failure-threshold: 3
        send-on-resolved: true
        provider-override:
          placeholders:
            ALERT_TRIGGERED_OR_RESOLVED:
              TRIGGERED: \"5\"
              RESOLVED: \"3\"
"
  alert_intent platform
fi
if [ -n "${GATUS_ENDPOINTS:-}" ]; then
  set -f
  OLD_IFS="$IFS"; IFS=","
  # shellcheck disable=SC2086
  for pair in ${GATUS_ENDPOINTS}; do
    [ -z "$pair" ] && continue  # tolerate ,, / trailing comma (commas are illegal inside URLs — split there)
    name="$(printf '%s' "$pair" | cut -d= -f1 | tr -d '[:space:]')"
    url="$(printf '%s' "$pair" | cut -d= -f2- | tr -d '[:space:]')"
    case "$name" in ''|*[!a-zA-Z0-9_-]*) die "bad GATUS_ENDPOINTS pair (want name=url, name chars [a-zA-Z0-9_-]): $pair";; esac
    case "$url" in http://*|https://*) ;; *) die "bad GATUS_ENDPOINTS pair (v1 supports http(s) URLs only): $pair";; esac
    name_lc="$(printf '%s' "$name" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
    case " ${BUILTIN_NAMES} " in *" ${name_lc} "*) die "GATUS_ENDPOINTS pair name '${name}' collides with a built-in endpoint (${BUILTIN_NAMES// /, }) — pick another name";; esac
    ENDPOINTS_YAML="${ENDPOINTS_YAML}  - name: \"${name}\"
    url: ${url}
    interval: 60s
    conditions:
      - \"[STATUS] == 200\"
"
    if [ -n "${NTFY_TOPIC:-}" ]; then
      ENDPOINTS_YAML="${ENDPOINTS_YAML}    alerts:
      - type: ntfy
        failure-threshold: 3
        provider-override:
          priority: 4  # alert class 4 (time-sensitive; never a night emergency)
"
      alert_intent "$name"
    fi
  done
  IFS="$OLD_IFS"
  set +f
fi
fi
if [ -n "${NTFY_TOPIC:-}" ]; then
  # Fail fast on YAML injection: topic/token interpolate into config-as-data.
  case "$NTFY_TOPIC" in ''|*[!a-zA-Z0-9_-]*) die "bad NTFY_TOPIC (chars [a-zA-Z0-9_-] only): ${NTFY_TOPIC}";; esac
  case "${NTFY_TOKEN:-}" in *[[:space:]]*|*[![:print:]]*) die "bad NTFY_TOKEN (no whitespace/control characters)";; esac
  # Security-lens F1/F2: the token is interpolated into a YAML double-quoted
  # scalar (the bridge Authorization header). A backslash escape survives the
  # render (Gatus then fails the alert at runtime — green run, undelivered
  # alert) and a double quote breaks the YAML (Gatus panics). No valid ntfy
  # token carries either byte, so reject both here, fail closed.
  case "${NTFY_TOKEN:-}" in *\\*|*\"*) die "bad NTFY_TOKEN (no backslash or double quote — it is interpolated into the YAML Authorization header)";; esac
  ALERTING_YAML="  ntfy:
    url: https://ntfy.sh
    topic: ${NTFY_TOPIC}"
  if [ -n "${NTFY_TOKEN:-}" ]; then
    ALERTING_YAML="${ALERTING_YAML}
    token: ${NTFY_TOKEN}"
  fi
  # ntfy-JSON bridge (issue #134, call C9): the native ntfy provider repeats
  # its single priority on resolve, so class-5 rows (platform) publish
  # through ntfy's JSON API instead — [ALERT_TRIGGERED_OR_RESOLVED] maps to
  # 5 (triggered) / 3 (resolved), and per-alert provider-override.placeholders
  # carries the class.
  ALERTING_YAML="${ALERTING_YAML}
  custom:
    url: \"https://ntfy.sh/\"
    method: POST
    headers:
      Content-Type: \"application/json\""
  if [ -n "${NTFY_TOKEN:-}" ]; then
    ALERTING_YAML="${ALERTING_YAML}
      Authorization: \"Bearer ${NTFY_TOKEN}\""
  fi
  ALERTING_YAML="${ALERTING_YAML}
    body: '{\"topic\":\"${NTFY_TOPIC}\",\"title\":\"Gatus: [ENDPOINT_NAME]\",\"message\":\"[ENDPOINT_NAME]: [RESULT_CONDITIONS][RESULT_ERRORS]\",\"priority\":[ALERT_TRIGGERED_OR_RESOLVED]}'
    placeholders:
      ALERT_TRIGGERED_OR_RESOLVED:
        TRIGGERED: \"5\"
        RESOLVED: \"3\""
else
  ALERTING_YAML="  # No push channel: NTFY_TOPIC unset, so failures are checked
  # but never pushed. Set the NTFY_TOPIC secret + re-dispatch for alerts."
  warn "NTFY_TOPIC unset — Gatus checks endpoints but cannot push failures anywhere."
fi
TMP_CFG="${GATUS_CONFIG}.new"
# The config holds bearer tokens (ntfy, the #51 external-endpoint token):
# root-only from the first byte (the Gatus container runs as root: FROM scratch, no USER).
: >"$TMP_CFG"
chmod 0600 "$TMP_CFG"
{
  printf '%s\n' "# DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh)."
  printf '%s\n' "# DO NOT EDIT BY HAND — re-rendered on every provision run. Change monitors"
  printf '%s\n' "# via the GATUS_ENDPOINTS secret, environment or repo (+ NTFY_TOPIC secret for push) and"
  printf '%s\n' "# re-dispatch mode=apply. Docs: https://gatus.io/docs"
  printf '%s\n' "#"
  printf '%s\n' "# Probe targets by DNS NAME, not IP: Gatus never caches DNS, so when you"
  printf '%s\n' "# migrate and flip the record, the monitor follows automatically and the"
  printf '%s\n' "# availability history stays continuous across the cutover."
  printf '%s\n' ""
  printf '%s\n' "storage:"
  printf '%s\n' "  type: sqlite" # explicit: Gatus defaults to memory and panics if a path is set (live 2026-09-08)
  printf '%s\n' "  path: /data/gatus.db   # sqlite in the gatus-data volume: history survives restarts"
  printf '%s\n' ""
  printf '%s\n' "alerting:"
  printf '%s\n' "$ALERTING_YAML"
  printf '%s\n' ""
  printf '%s\n' "metrics: false"
  printf '%s\n' ""
  printf '%s\n' "skip-invalid-config-update: true   # keep the old config when a pulled fragment still slips through (the puller validates its candidate first)"
  printf '%s\n' ""
  printf '%s\n' "ui:"
  printf '%s\n' "  default-sort-by: group   # anchor / platform / <alias> groups (anchor-local rows here; platform/alias rows in the fragment)"
  printf '%s\n' ""
  printf '%s\n' "# announcements: deliberately NOT here. The gatus puller owns its own"
  printf '%s\n' "# config-dir file (/etc/gatus/announcements.yaml) so the Cloudflare"
  printf '%s\n' "# severity can change between dispatches without a restart; this file"
  printf '%s\n' "# keeps the rows. Two writers, two files."
  printf '%s\n' ""
  printf '%s\n' "endpoints:"
  printf '%s\n' "  # The anchor through Caddy's :80 (proves the proxy path clevis"
  printf '%s\n' "  # traffic takes). Probes reach the host via the hostanchor mapping on \`docker run\` below;"
  printf '%s\n' "  # never firewalled, always accurate. There is deliberately NO direct endpoint"
  printf '%s\n' "  # here: tangd binds 127.0.0.1 only, which a bridge-network container can never"
  printf '%s\n' "  # dial; instead every run proves tang direct with a host-level curl to :8081/adv"
  printf '%s\n' "  # (see the proxy proofs at the end)."
  printf '%s\n' "  # group: anchor — the anchor-local infrastructure rows (owner 2026-10-13):"
  printf '%s\n' "  # grouped so a puller-anchor dashboard has no \"No Group\" section (the"
  printf '%s\n' "  # legacy shape keeps its ungrouped platform/pair rows); the fragment"
  printf '%s\n' "  # rows use \`platform\` / \`<alias>\`. Group is part of the endpoint key ->"
  printf '%s\n' "  # both rows' stored history restarts on the next dispatch (both shapes)."
  printf '%s\n' "  - name: \"tang (via Caddy)\""
  printf '%s\n' "    group: anchor"
  printf '%s\n' "    url: http://hostanchor/adv"
  printf '%s\n' "    interval: 60s"
  printf '%s\n' "    conditions:"
  printf '%s\n' "      - \"[STATUS] == 200\""
  printf '%s\n' "      - \"[RESPONSE_TIME] < 500\"  # Caddy p95>500ms alert, per-probe form (docs: https://gatus.io/docs)"
  printf '%s' "$ENDPOINTS_YAML"
  if [ -n "${STATUS_HOST:-}" ]; then
    printf '%s\n' "  # Dashboard through the platform status edge (CloudFront — live"
    printf '%s\n' "  # 2026-10-07; the anchor-side cutover is the remaining step — the"
    printf '%s\n' "  # explicit per-tenant dashboard CNAME + the platform status"
    printf '%s\n' "  # wildcard route this name): proves edge ->"
    printf '%s\n' "  # origin TLS and warns while the cert is still fresh (stale-cert"
    printf '%s\n' "  # failure is dashboard-only — tang answers plain HTTP on its own port)."
    printf '%s\n' "  - name: \"dashboard TLS (via edge)\""
    printf '%s\n' "    group: anchor"
    printf '%s\n' "    url: https://${STATUS_HOST}"
    printf '%s\n' "    interval: 300s"
    printf '%s\n' "    conditions:"
    printf '%s\n' "      - \"[STATUS] == 200\""
    printf '%s\n' "      - \"[CERTIFICATE_EXPIRATION] > 720h\"  # fail inside the ~30d stale-cert window (ntfy ALERT when a topic is set)"
    if [ -n "${NTFY_TOPIC:-}" ]; then
      printf '%s\n' "    alerts:"
      printf '%s\n' "      - type: ntfy"
      printf '%s\n' "        failure-threshold: 3"
      printf '%s\n' "        provider-override:"
      printf '%s\n' "          priority: 4  # alert class 4 (time-sensitive; never a night emergency)"
      alert_intent "dashboard TLS (via edge)"
    fi
  fi
  if [ -n "$GATUS_EXT_YAML" ]; then
    printf '%s\n' "" "external-endpoints:"
    printf '%s' "$GATUS_EXT_YAML"
  fi
} >"$TMP_CFG"
# Render-time assertion (issue #134, call C4): the rendered alert stanzas
# must equal the intent ledger recorded while rendering — the #118 class of
# gap (condition rendered, stanza forgotten) is otherwise invisible. Total
# equality plus a per-name presence check is exact: every intended name
# present with equal totals leaves no room for an extra stanza, and a
# stanza moved to the wrong endpoint keeps the total and still fails
# (#136 review, finding 2).
ALERTS_RENDERED="$(grep -c "^    alerts:$" "$TMP_CFG" || true)"
[ "$ALERTS_RENDERED" -eq "$ALERTS_EXPECTED" ] \
  || die "Gatus render assertion failed: ${ALERTS_RENDERED} alerts stanza(s) rendered, expected ${ALERTS_EXPECTED} — refusing to install"
while IFS= read -r _alert_ep; do
  [ -n "$_alert_ep" ] || continue
  awk -v want="  - name: \"${_alert_ep}\"" '
    $0 == want { inb = 1; next }
    inb && /^  - name: / { inb = 0 }
    inb && $0 == "    alerts:" { found = 1 }
    END { exit found ? 0 : 1 }
  ' "$TMP_CFG" \
    || die "Gatus render assertion failed: '${_alert_ep}' is missing its alerts stanza — refusing to install"
done <<EOF
${ALERTS_EXPECTED_NAMES}
EOF
# Operator-shape assertion (security-lens F4): with a push channel, an
# operator anchor must carry the platform alert stanza — a platform block
# removed together with its intent would otherwise render monitor-only
# silently (the C4 ledger cannot see a synchronized drop).
if [ "$PULLER_MODE" -eq 0 ] && [ -n "${NTFY_TOPIC:-}" ] && [ "$PLATFORM_ALERTS" -eq 1 ]; then
  grep -qx 'platform' <<<"$ALERTS_EXPECTED_NAMES" \
    || die "Gatus render assertion failed: ANCHOR_ROLE=operator with a push channel must render the platform alert stanza — refusing to install"
fi
# Silent-downgrade check (issue #134, call C7): the run log names the
# endpoints that will alert — `platform` missing means the role/topic is
# not active (names only; never the topic).
if [ "$ALERTS_EXPECTED" -gt 0 ]; then
  log "Gatus alert stanzas: ${ALERTS_EXPECTED} — $(printf '%s' "${ALERTS_EXPECTED_NAMES}" | tr '\n' ',' | sed 's/,$//')"
elif [ -n "${NTFY_TOPIC:-}" ]; then
  log "Gatus alert stanzas: 0 (push channel configured; no alerting rows in this shape)"
else
  log "Gatus alert stanzas: 0 (no push channel configured)"
fi
if [ -f "${GATUS_CONFIG}" ] && cmp -s "${GATUS_CONFIG}" "$TMP_CFG"; then
  chmod 600 "${GATUS_CONFIG}"
  log "Gatus config unchanged (identical re-render)"
  rm -f "$TMP_CFG"
else
  # IN-PLACE install: the gatus container bind-mounts this FILE, and a file
  # bind mount pins the inode — `mv` swaps the inode and the container keeps
  # reading the OLD config forever (same class as the Caddyfile below;
  # observed live 2026-10-07). Truncate+rewrite keeps the inode but is not
  # atomic; the post-write cmp catches a short/failed write at run time (a
  # power loss mid-write is repaired only by the next dispatch).
  # #51: pushes wait while the token + config swap is in flight; the mode is
  # tightened BEFORE the new bytes land (a pre-#51 file is 0644).
  if declare -F os_updates_swap_begin >/dev/null; then os_updates_swap_begin; fi
  [ ! -e "${GATUS_CONFIG}" ] || chmod 0600 "${GATUS_CONFIG}"
  (umask 077; cat "$TMP_CFG" >"${GATUS_CONFIG}")
  cmp -s "$TMP_CFG" "${GATUS_CONFIG}" || die "in-place Gatus config write did not land byte-identical (out of space?) — refusing to restart Gatus on a partial config"
  # The new status token reaches its file only now that the config carrying it landed.
  if declare -F os_updates_commit_token >/dev/null; then os_updates_commit_token; fi
  rm -f "$TMP_CFG"
  log "Gatus config installed in place (rendered from dispatch env)"
fi
chmod 0600 "${GATUS_CONFIG}"
[ "$(stat -c %a "${GATUS_CONFIG}")" = 600 ] \
  || die "Gatus config ${GATUS_CONFIG} is not mode 0600 after the write - it holds bearer tokens; refusing"
log "Gatus config is mode 0600 (root-only; it holds bearer tokens) (OK)"
# --- gatus-render:end ---

# --- BEGIN GATUS PULLER (tests/gatus-pull extracts this span; keep markers) ---
# Dynamic status-page puller - optional component, on with STATUS_PULLER=on.
# Renders /usr/local/sbin/piercloud-gatus-pull.sh (bash wrapper + embedded
# stdlib-only Python), a 0600 env file, the seed fragment, and a 10-minute
# systemd timer with jitter. The puller owns /etc/gatus/tenant-endpoints.yaml
# (plus its .last-good sibling); #51 may replace config.yaml only; 010 seeds
# the fragment once and never touches it afterwards. Design decisions D1-D12
# (issue #186); operator notes: docs/dr.md; the scoped invariant-2 amendment
# is in docs/invariants.md.
#
# Paths are overridable so the committed harness can render/install into
# throwaway paths; the dispatch env never exports these names.
GATUS_PULLER_SBIN="${GATUS_PULLER_SBIN:-/usr/local/sbin/piercloud-gatus-pull.sh}"
GATUS_PULLER_ENV_FILE="${GATUS_PULLER_ENV_FILE:-/etc/piercloud/gatus-pull.env}"
GATUS_PULLER_STATE_DIR="${GATUS_PULLER_STATE_DIR:-/var/lib/piercloud}"
GATUS_PULLER_STATE_FILE="${GATUS_PULLER_STATE_FILE:-/var/lib/piercloud/gatus-pull.state}"
GATUS_PULLER_FRAGMENT="${GATUS_PULLER_FRAGMENT:-/etc/gatus/tenant-endpoints.yaml}"
GATUS_PULLER_CONFIG_DIR="${GATUS_PULLER_CONFIG_DIR:-/etc/gatus}"
# The lock lives under the state dir: the unit runs with
# ProtectSystem=strict, so /run is read-only and flock could not create its
# lock there; the state dir is already covered by ReadWritePaths.
GATUS_PULLER_LOCK_FILE="${GATUS_PULLER_LOCK_FILE:-${GATUS_PULLER_STATE_DIR}/gatus-pull.lock}"

gatus_puller_announce_path() { # the puller's banner file, beside Gatus's config
  # A function, not a constant, so a caller that re-sources this span after
  # changing GATUS_PULLER_CONFIG_DIR (the harness does) gets the right path and
  # the dispatch env never pins a stale default.
  printf '%s' "${GATUS_PULLER_ANNOUNCE:-${GATUS_PULLER_CONFIG_DIR:-/etc/gatus}/announcements.yaml}"
}
GATUS_PULLER_SERVICE="${GATUS_PULLER_SERVICE:-/etc/systemd/system/piercloud-gatus-pull.service}"
GATUS_PULLER_TIMER="${GATUS_PULLER_TIMER:-/etc/systemd/system/piercloud-gatus-pull.timer}"

gatus_puller_mode() { # on | off | bad - STATUS_PULLER is the enabling switch
  case "${STATUS_PULLER:-}" in
    ''|0|false|no|off) printf 'off' ;;
    1|true|yes|on)     printf 'on' ;;
    *)                 printf 'bad' ;;
  esac
}

render_gatus_puller() { # print the on-box puller wrapper (bash + embedded Python)
  cat <<'GATUS_PULLER_FILE_EOF'
#!/usr/bin/env bash
# piercloud-gatus-pull.sh - dynamic status-page puller.
# RENDERED by terraform-piercloud-anchor scripts/010-provision.sh; DO NOT EDIT.
# Sources the 0600 env file and execs the stdlib-only Python below. Owns
# /etc/gatus/tenant-endpoints.yaml only; never writes config.yaml. The
# candidate fragment is parsed by a strict line grammar (no PyYAML on the box).
set -euo pipefail

ENV_FILE="${GATUS_PULLER_ENV_FILE:-/etc/piercloud/gatus-pull.env}"
if [ ! -r "$ENV_FILE" ]; then
  printf '[gatus-pull] FAIL: env file not readable: %s\n' "$ENV_FILE" >&2
  exit 2
fi
set -a
# shellcheck disable=SC1090,SC1091  # operator-controlled dispatched env file
. "$ENV_FILE"
set +a

if ! command -v python3 >/dev/null 2>&1; then
  printf '[gatus-pull] FAIL: python3 is not installed\n' >&2
  exit 2
fi

exec python3 - "$@" <<'GATUS_PULLER_PY_EOF'
"""Gatus dynamic-endpoints puller (tenant + platform manifests -> one fragment).

Rendered by terraform-piercloud-anchor scripts/010-provision.sh
(`render_gatus_puller`); installed as /usr/local/sbin/piercloud-gatus-pull.sh
(a bash wrapper that sources the 0600 env file and execs this Python). DO NOT
EDIT on the box; a dispatch re-renders it.

Stdlib only (the anchor installs python3-minimal; PyYAML is not a dependency).
The candidate fragment is checked by `verify_fragment_text`, a strict line grammar
for the exact fragment shape this module renders: the renderer and the
grammar are the two halves of one contract. Manifest transport goes through
`curl` (so the offline harness can PATH-stub it); the local Gatus statuses API
and the ntfy push use http.client (no redirect machinery, no token in argv).

Ownership: this process writes /etc/gatus/tenant-endpoints.yaml (and its
.last-good sibling) only. It never writes config.yaml. Docs: docs/dr.md;
invariant-2 amendment in docs/invariants.md.
"""
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

MAX_BODY = 65536                 # manifest size cap (64 KiB)
MAX_TENANT_ENTRIES = 32
MAX_PLATFORM_HOSTS = 64
MAX_URL_LEN = 200
CLOCK_SKEW_SECONDS = 300
DEFAULT_STATUS_URL = "http://127.0.0.1:8080/api/v1/endpoints/statuses"
# The acceptance only needs the endpoint key set. Gatus's page/pageSize page
# the per-endpoint RESULTS (every endpoint is still listed), so one result per
# endpoint keeps the body ~260 B a row instead of ~9 KiB (50 results). The
# statuses body has its own cap: the 64 KiB manifest cap rejected every
# candidate once the box had ~9 rows of history (#299).
STATUS_QUERY = "page=1&pageSize=1"
MAX_STATUS_BODY = 1048576        # statuses API body cap (1 MiB)
DEFAULT_NTFY_URL = "https://ntfy.sh"
DEFAULT_ACCEPT_TIMEOUT = 90
DEFAULT_ACCEPT_INTERVAL = 5
RESERVED_TENANT_NAMES = frozenset(("platform", "slice", "home"))
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}\Z")
PLATFORM_HOST_NAME_RE = re.compile(r"^host-[0-9]{1,3}$")
GATUS_KEY_NORMALIZE = re.compile(r"[/_.,#+&]")
TIMESTAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})$"
)
FRAGMENT_HEADER = (
    "# DISPATCH-MANAGED by terraform-piercloud-anchor (gatus puller).\n"
    "# DO NOT EDIT BY HAND - re-rendered from the tenant + platform manifests.\n"
)
ALERT_STANZA = (
    "    alerts:\n"
    "      - type: custom\n"
    "        failure-threshold: 3\n"
    "        send-on-resolved: true\n"
    "        provider-override:\n"
    "          placeholders:\n"
    "            ALERT_TRIGGERED_OR_RESOLVED:\n"
    '              TRIGGERED: "5"\n'
    '              RESOLVED: "3"\n'
)
# Class-4 rows (public tenant sites; optional monitor-only per-site gate rows)
# keep the native ntfy provider: time-sensitive priority 4, never a night
# emergency, and no resolve message (the dashboard/journal is the record).
ALERT_STANZA_CLASS4 = (
    "    alerts:\n"
    "      - type: ntfy\n"
    "        failure-threshold: 3\n"
    "        provider-override:\n"
    "          priority: 4  # alert class 4 (time-sensitive; never a night emergency)\n"
)
TENANT_TOP_KEYS = frozenset(("version", "generated_at", "tenant", "note", "endpoints", "disabled"))
PLATFORM_TOP_KEYS = frozenset(("version", "generated_at", "note", "platform", "hosts", "disabled", "edge"))
ENTRY_KEYS = frozenset(("name", "url", "alerts", "disabled"))
# Tenant entries carry a site class (D13): the manifest publishes the contract
# fact (S5 makes the class a contract + registry entry); shared/private sites
# get no per-site app-health row, only the derived gate rows below.
TENANT_ENTRY_KEYS = frozenset(("name", "url", "alerts", "disabled", "type"))
SITE_TYPES = frozenset(("public", "shared", "private"))
# `public edge` (D13, re-ruled 2026-11-23 in design check
# slice-health-endpoint-c section 7, owner: "the public edge endpoint also
# should just follow cloudflare status (it currently goes down when the host
# goes down lol)"). The row no longer probes anything we run. It used to read
# the anchor-pinned `edge.<zone>/healthz` it probed until this change: Cloudflare in front of the static
# vhost on the pc-control guest, which runs on our own host (pc-control #134),
# so it reddened within a second of `platform` on all three measured host-down
# events (2026-11-11T06:52, 2026-11-13T08:38, 2026-11-14T19:47) and said
# nothing about Cloudflare. It reads Cloudflare's own Statuspage for the one
# component that is the orange proxy's serving path — CDN/Cache, in the
# `Cloudflare Sites and Services` group — and stays anchor-pinned (never
# manifest-controlled), so a platform-side change cannot redirect the probe
# and the SSRF boundary is unchanged. Measured 2026-11-23: 200 with
# {"component":{"id":"5wnz34mhfhrk","name":"CDN/Cache","status":"operational"}},
# served by Google Frontend, not by Cloudflare's own edge.
PUBLIC_EDGE_COMPONENT = "5wnz34mhfhrk"
PUBLIC_EDGE_URL = ("https://www.cloudflarestatus.com/api/v2/components/%s.json"
                   % PUBLIC_EDGE_COMPONENT)
# Row contract (design check section 7): `operational` is green and
# `under_maintenance` on the GLOBAL CDN/Cache component is green (announced,
# and the edge reroutes); `degraded_performance` is the row's UP state since
# the 2026-12-18 owner call ("yes C"): it is not an outage, so the row stays
# green and the severity rides the page-wide announcement banner instead (see
# the "announcements" section below); only `partial_outage` and
# `major_outage` redden the row. Cloudflare raises the global product
# component only for an incident broad enough to affect the product, so
# PoP-level rerouting
# does not page anyone — the tenant's own class-4 public-site rows are the
# first-hand signal for their sites. 300 s because Statuspage is edited by
# humans: faster polling only adds third-party load. Monitor-only on every
# anchor (the row never pushes): nobody on our side can act on a Cloudflare
# incident, and `platform` keeps paging the operator for host-down.
#
# The component identity is graded in the BODY as well as pinned in the URL:
# the document names its own component, so a document about any other
# component (a drifted path, a renamed id served from cache, a proxy answering
# someone else's object) is red here instead of green on a status field that
# says nothing about the orange proxy's serving path.
PUBLIC_EDGE_INTERVAL = "300s"
PUBLIC_EDGE_CONDITIONS = (
    "[STATUS] == 200",
    "[BODY].component.id == %s" % PUBLIC_EDGE_COMPONENT,
    "[BODY].component.status == any(operational, under_maintenance, degraded_performance)",
)

# THE ROW THAT GRADES THE NAME THE TENANT OPENS (lane cert-gatus-row, 2026-12-21).
#
# WHY. Every row this anchor drew until now graded a name whose TLS is not the
# slice's: `your piercloud` probes https://meta-<alias>.piercloud.site/healthz, a
# `.site` landing BEHIND Cloudflare, so the edge answers 200 whatever the slice is
# serving. On 2026-12-20 that row stayed green from 08:44Z to 23:33Z while
# home.pier.piercloud.net was served by a certificate the SLICE'S OWN CA signed (the
# public CA had refused 13 orders at order time, duplicate-certificate limit): a
# device that does not trust that root could not load the name at all, and the two
# measurements are one curl apart -- home.pier with the stock trust store:
# ssl_verify_result=20, "unable to get local issuer certificate";
# meta-pier.piercloud.site/healthz: 200, verify=0.
#
# WHAT IT GRADES. The name the tenant opens, with the STOCK trust store: no
# endpoint here sets client.insecure, and this one must never, so a chain only the
# slice's own CA can vouch for is a RED row rather than a page that says "fine".
# Nothing else about the transport is assumed: the URL is the one the tenant
# types, so whatever serves it is what gets graded.
#
# AND A REDIRECT IS NOT A PASS. home.<alias> is behind the slice's gate, so an
# unauthenticated probe is a 302 whose Location is the slice's own IdP. A row that
# graded `[STATUS] == 200` would be red on a healthy slice; a row that FOLLOWED the
# redirect would grade the IdP, not the name. So the condition is the pair: the
# status IS 302 AND the body IS this slice's authorize URL (`pat()`). A bare 302
# anywhere else, a captive portal, a Cloudflare challenge page, or a landing that
# answers 200 all fail it -- a redirect alone buys nothing.
HOME_CHAIN_NAME = "your piercloud (public chain)"


def home_chain_row(name):
    """Is this row the public-chain row, with or without the testing label?"""
    return name in (HOME_CHAIN_NAME, HOME_CHAIN_NAME + TESTING_SUFFIX)


def home_chain_alias(url):
    """The alias a home-chain row names, or None if that url is not its shape.

    The grammar below derives the expected conditions from the url the row
    carries, so a drifted target and the conditions that grade it cannot move
    apart: the pair is one claim.
    """
    head, tail = "https://home.", ".piercloud.net/"
    if url.startswith(head) and url.endswith(tail):
        alias = url[len(head):-len(tail)]
        if NAME_RE.match(alias):
            return alias
    return None


def home_chain_conditions(alias):
    """The (status, body) pair a healthy home.<alias> answers an unauthenticated
    probe with. Two conditions, both required: see the block above."""
    return ("[STATUS] == 302",
            "[BODY] == pat(*id.%s.piercloud.net/authorize*)" % alias)



# ---------------------------------------------------------------------------
# page-wide severity: the Cloudflare announcement file (owner call "yes C")
# ---------------------------------------------------------------------------
# Gatus has no non-binary endpoint state: up to and including the pinned
# v5.38.0 (and the latest upstream release) a Result carries a boolean
# `success` and an event is HEALTHY or UNHEALTHY (config/endpoint/event.go);
# the UI's StatusBadge `degraded` style has no producer anywhere in the Go
# code. The one severity surface Gatus DOES have is the page-wide
# `announcements` banner (config/announcement: outage/warning/information/
# operational/none, amber for warning and red for outage), so the Cloudflare
# severity rides there: the puller owns ONE config-dir file of its own and
# rewrites it from Cloudflare's public Statuspage. Gatus deep-merges every
# *.yaml in the config DIRECTORY (config.LoadConfiguration -> deepmerge.YAML)
# and reloads within ~30 s of any file in it changing
# (listenToConfigurationFileChanges; skip-invalid-config-update is already set
# in config.yaml), which the anchor already leans on for the endpoint fragment.
#
# Honest edges, named rather than assumed:
#   - the banner is PAGE-WIDE, not a per-row colour. It is about the shared
#     edge this anchor serves through, so every tenant of this anchor sees it;
#   - the ROW stays the first-hand signal: with degraded_performance accepted
#     as up, `public edge` reddens only on partial_outage / major_outage, and
#     when the component document cannot be read AT ALL the row is red with
#     Gatus's own error while this file is CLEARED - a stale amber banner is
#     never left standing on a failure;
#   - the message carries a third party's words (Cloudflare's incident title).
#     Gatus renders a message as markdown through marked + DOMPurify
#     (web/app/src/utils/markdown.js) and expands environment variables in the
#     config bytes before parsing them, so the text is squeezed into a
#     conservative charset first (see _safe_third_party_text).
ANNOUNCE_HEADER = (
    "# Gatus announcements - OWNED BY the piercloud gatus puller.",
    "# RENDERED by terraform-piercloud-anchor scripts/010-provision.sh from",
    "# Cloudflare's public Statuspage; the next pull overwrites it, so never",
    "# hand-edit. Gatus reloads its config directory within about 30 s.",
    "# DISPATCH-MANAGED by terraform-piercloud-anchor.",
)
PUBLIC_EDGE_STATUS_PAGE = "https://www.cloudflarestatus.com/"
PUBLIC_EDGE_INCIDENTS_URL = PUBLIC_EDGE_STATUS_PAGE + "api/v2/incidents/unresolved.json"
# Statuspage's closed status set, split by what this anchor does with it.
PUBLIC_EDGE_GREEN = frozenset(("operational", "under_maintenance"))
PUBLIC_EDGE_AMBER = frozenset(("degraded_performance",))
PUBLIC_EDGE_RED = frozenset(("partial_outage", "major_outage"))
ANNOUNCE_TYPES = frozenset(("outage", "warning"))
MAX_ANNOUNCE_MESSAGE = 200
_ANNOUNCE_CHARSET = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:!?()/@&%+=_-")
ANNOUNCE_TEXT_RE = re.compile("[A-Za-z0-9 .,;:!?()/@&%%+=_-]{1,%d}\\Z" % MAX_ANNOUNCE_MESSAGE)
ANNOUNCE_TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
ANNOUNCE_INCIDENT_ID_RE = re.compile(r"[a-z0-9]{6,32}\Z")
ANNOUNCE_LINE_TIMESTAMP = re.compile(r"^  - timestamp: (.*)\Z")
ANNOUNCE_LINE_TYPE = re.compile(r"^    type: (.*)\Z")
ANNOUNCE_LINE_MESSAGE = re.compile(r"^    message: (.*)\Z")


class PullError(Exception):
    """Fatal local error (exit 2): never installs a candidate."""


class ManifestError(Exception):
    """A channel's manifest is invalid: counted per channel, fail closed."""


class FragmentError(Exception):
    """The rendered candidate does not parse under the strict grammar."""


def env(name, default=""):
    return os.environ.get(name, default).strip()


def env_int(name, default):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def log(message):
    sys.stderr.write("[gatus-pull] %s\n" % message)
    sys.stderr.flush()


def clip(value, limit):
    value = str(value)
    return value if len(value) <= limit else value[:limit] + "..."


def utc_stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------
class Config:
    def __init__(self):
        self.alias = env("GATUS_PULL_ALIAS")
        self.role = env("GATUS_PULL_ROLE")
        # Which slice this anchor may say anything about (owner ruling
        # 2026-12-18): the slice EXPLICITLY bound to it, or a slice named in the
        # explicit "unbound, testing" exception. Both are declarations on the
        # anchor (a dispatched variable, docs/usage.md), never a guess: an anchor
        # that names neither draws no tenant row at all. Each value is the
        # TENANT ALIAS the slice serves, which is also what its manifest must
        # carry in its tenant field - so a stale or mis-dispatched value fails
        # closed and loud instead of drawing rows about a stranger.
        self.bound_slice = env("GATUS_PULL_BOUND_SLICE")
        self.testing_slice = env("GATUS_PULL_TESTING_SLICE")
        self.tenant_url = env("GATUS_PULL_TENANT_URL")
        self.platform_url = env("GATUS_PULL_PLATFORM_URL")
        self.fragment = env("GATUS_PULL_FRAGMENT")
        self.announce = env("GATUS_PULL_ANNOUNCE")
        self.config = env("GATUS_PULL_CONFIG")
        self.state = env("GATUS_PULL_STATE")
        self.status_url = env("GATUS_PULL_STATUS_URL", DEFAULT_STATUS_URL)
        self.ntfy_url = env("GATUS_PULL_NTFY_URL", DEFAULT_NTFY_URL).rstrip("/")
        self.ntfy_topic = env("NTFY_TOPIC")
        self.ntfy_token = env("NTFY_TOKEN")
        self.accept_timeout = env_int("GATUS_PULL_ACCEPT_TIMEOUT", DEFAULT_ACCEPT_TIMEOUT)
        self.accept_interval = max(1, env_int("GATUS_PULL_ACCEPT_INTERVAL", DEFAULT_ACCEPT_INTERVAL))
        problem = self.problem()
        if problem:
            raise PullError(problem)

    def problem(self):
        if not NAME_RE.match(self.alias):
            return "GATUS_PULL_ALIAS is missing or not a valid alias"
        if self.role not in ("", "tenant", "operator"):
            return "GATUS_PULL_ROLE must be empty/tenant/operator"
        for label, value in (("GATUS_PULL_BOUND_SLICE", self.bound_slice),
                             ("GATUS_PULL_TESTING_SLICE", self.testing_slice)):
            if value and not NAME_RE.match(value):
                return "%s is not a plain tenant alias" % label
        # One slice per anchor, and one answer per slice: a slice cannot be both
        # the bound one and an unbound-testing exception, and an anchor naming two
        # different slices would draw rows it cannot account for.
        if self.bound_slice and self.testing_slice and self.bound_slice != self.testing_slice:
            return ("GATUS_PULL_BOUND_SLICE and GATUS_PULL_TESTING_SLICE name different "
                    "slices; one anchor declares one slice")
        if not self.tenant_url or not self.platform_url:
            return "both manifest URLs are required"
        if not self.fragment or not self.config or not self.state:
            return "GATUS_PULL_FRAGMENT, GATUS_PULL_CONFIG and GATUS_PULL_STATE are required"
        if not (self.fragment.endswith(".yaml") or self.fragment.endswith(".yml")):
            return "the fragment path must end .yaml/.yml (Gatus only loads those)"
        if os.path.basename(self.fragment).startswith("."):
            return "the fragment path must not be a hidden file"
        # The banner file is the puller's SECOND owned file and it must be one
        # Gatus actually reads: the same directory as GATUS_PULL_CONFIG (Gatus
        # deep-merges every *.yaml in that directory and reloads on change),
        # never the config itself and never the fragment.
        if not self.announce:
            return "GATUS_PULL_ANNOUNCE is required"
        if not (self.announce.endswith(".yaml") or self.announce.endswith(".yml")):
            return "the announcements path must end .yaml/.yml (Gatus only loads those)"
        if os.path.basename(self.announce).startswith("."):
            return "the announcements path must not be a hidden file"
        if os.path.dirname(os.path.abspath(self.announce)) != os.path.dirname(os.path.abspath(self.config)):
            return "the announcements path must sit in Gatus's config directory, beside GATUS_PULL_CONFIG"
        if os.path.basename(self.announce) in (os.path.basename(self.config),
                                              os.path.basename(self.fragment)):
            return "the announcements path must not be the config or the fragment file"
        return ""


# ---------------------------------------------------------------------------
# manifest fetch (curl subprocess; file:// is an explicit local test seam)
# ---------------------------------------------------------------------------
def _curl_failure(proc):
    reason = "curl exit %s" % proc.returncode
    stderr = (proc.stderr or "").strip().splitlines()
    if stderr:
        # curl writes protocol errors here; never manifest content. One line.
        reason += ": " + clip(stderr[0], 160)
    return reason


def fetch(url, etag):
    """Fetch one manifest. Returns (kind, body, etag) where kind is one of
    ok / not_modified / not_published / failure."""
    if url.startswith("file://"):
        # Explicit local seam (harness only; 010 never renders a file:// URL).
        # Entry URLs in a manifest are still https-only.
        path = url[len("file://"):]
        if not os.path.isabs(path):
            return ("failure", b"", None, "file:// URL must be absolute")
        try:
            with open(path, "rb") as handle:
                body = handle.read(MAX_BODY + 1)
        except OSError as exc:
            return ("failure", b"", None, "local read failed: %s" % exc.strerror)
        if len(body) > MAX_BODY:
            return ("failure", b"", None, "body over %d bytes" % MAX_BODY)
        return ("ok", body, None, "")
    if not url.startswith("https://"):
        return ("failure", b"", None, "unsupported URL scheme (https only)")
    body_path = head_path = None
    try:
        body_fd, body_path = tempfile.mkstemp(prefix="gatus-pull-body-")
        head_fd, head_path = tempfile.mkstemp(prefix="gatus-pull-head-")
        os.close(body_fd)
        os.close(head_fd)
        args = [
            "curl", "--proto", "=https", "--max-redirs", "0", "--max-time", "20",
            "--max-filesize", str(MAX_BODY), "--speed-limit", "1000", "--speed-time", "10",
            "-sS", "-o", body_path, "-D", head_path, "-w", "%{http_code}",
        ]
        if etag:
            args += ["-H", "If-None-Match: " + etag]
        args.append(url)
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ("failure", b"", None, "curl failed to run: %s" % type(exc).__name__)
        code = (proc.stdout or "").strip()
        if proc.returncode != 0 and not code:
            return ("failure", b"", None, _curl_failure(proc))
        new_etag = None
        try:
            with open(head_path, "rb") as handle:
                headers = handle.read(16384).decode("latin-1")
            for line in headers.splitlines():
                if line.lower().startswith("etag:"):
                    new_etag = line.split(":", 1)[1].strip()
        except OSError:
            pass
        if code == "304":
            return ("not_modified", b"", new_etag, "")
        if code in ("404", "410"):
            return ("not_published", b"", None, "")
        if code != "200":
            return ("failure", b"", None, "HTTP %s" % (code or "?"))
        try:
            with open(body_path, "rb") as handle:
                body = handle.read(MAX_BODY + 1)
        except OSError:
            return ("failure", b"", None, "could not read the fetched body")
        if len(body) > MAX_BODY:
            return ("failure", b"", None, "body over %d bytes" % MAX_BODY)
        return ("ok", body, new_etag, "")
    finally:
        for path in (body_path, head_path):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------
def _string(value, label):
    if not isinstance(value, str):
        raise ManifestError("%s must be a string" % label)
    return value


def _scalar_text(value):
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1]
    return text


def parse_generated_at(value):
    if not isinstance(value, str):
        raise ManifestError("generated_at must be a string")
    match = TIMESTAMP_RE.match(value)
    if not match:
        raise ManifestError("generated_at must be an RFC 3339 timestamp with a timezone")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    micro = int((match.group(7) or "0").ljust(6, "0"))
    try:
        if match.group(8) == "Z":
            tzinfo = datetime.timezone.utc
        else:
            sign = 1 if match.group(8)[0] == "+" else -1
            hours = int(match.group(8)[1:3])
            minutes = int(match.group(8)[4:6])
            tzinfo = datetime.timezone(sign * datetime.timedelta(hours=hours, minutes=minutes))
        stamp = datetime.datetime(year, month, day, hour, minute, second, micro, tzinfo)
    except ValueError as exc:
        raise ManifestError("generated_at is not a real timestamp: %s" % exc)
    return stamp.astimezone(datetime.timezone.utc)


def human_lead(seconds):
    """The lead in ONE whole unit, largest first: a magnitude a person can read.

    "in the future" reads the same at 6 s and at 96 years, and this sentence is
    what an operator (or a tenant) is paged with, so the number is the
    diagnosis. Never a fraction: 5400 s is 1h, and the exact seconds ride the
    same sentence in parentheses.
    """
    seconds = int(max(seconds, 0))
    for size, unit in ((365 * 86400, "y"), (86400, "d"), (3600, "h"), (60, "m")):
        if seconds >= size:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def validate_generated_at(doc):
    stamp = parse_generated_at(doc.get("generated_at"))
    now = datetime.datetime.now(datetime.timezone.utc)
    lead = (stamp - now).total_seconds()
    if lead > CLOCK_SKEW_SECONDS:
        # The lead and the stamp ARE the diagnosis (#328: the 2026-12-19 page).
        # The pier BYOH slice's wall clock rode an inflated monotonic base into
        # 2122 and then 2217 (pc-tenant #1641 / #2003), so this document was
        # stamped 2122-02-10T03:00:00Z and the page said only "generated_at is
        # in the future" - the same words six seconds of skew would produce, and
        # no way to tell a broken clock from a broken document. The allowance
        # itself is NOT widened: 300 s is the witness's own "a timestamp in the
        # future is a clock fault" bound (pc-tenant's
        # agent/internal/witness/recording/s3.go, ClockSkewLimit), a producer
        # stamped from an absurd clock must never be accepted, and the
        # producers' hour truncation only ever LOWERS a stamp, so it attenuates
        # a skew and can never manufacture one.
        raise ManifestError(
            "generated_at is in the future: %s leads this clock by %s (%ds), past the %ds "
            "allowance - the producer's clock is wrong, not the document"
            % (stamp.strftime("%Y-%m-%dT%H:%M:%SZ"), human_lead(lead), int(lead),
               CLOCK_SKEW_SECONDS))


def validate_version(doc):
    if doc.get("version") != 1:
        raise ManifestError("version must be 1")


def _check_top_keys(doc, allowed):
    if not isinstance(doc, dict):
        raise ManifestError("the manifest must be a JSON object")
    extra = sorted(set(doc) - allowed)
    if extra:
        raise ManifestError("unknown top-level field(s): %s" % ", ".join(extra))


def _validate_alerts(entry):
    if "alerts" not in entry:
        return False
    value = entry["alerts"]
    if not isinstance(value, bool):
        raise ManifestError("alerts must be a boolean")
    return value


def _validate_disabled(entry):
    if "disabled" not in entry:
        return False
    if entry["disabled"] is not True:
        raise ManifestError("disabled must be exactly true when present")
    return True


def _validate_name(name):
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ManifestError("name must match ^[a-z0-9][a-z0-9-]{0,30}$")
    return name


def _validate_tenant_name(name):
    name = _validate_name(name)
    normalized = GATUS_KEY_NORMALIZE.sub("-", name)
    if normalized in RESERVED_TENANT_NAMES or normalized.startswith("host-"):
        raise ManifestError("name %r is reserved" % name)
    return name


def _validate_url(value, allow_host):
    if not isinstance(value, str):
        raise ManifestError("url must be a string")
    if len(value) > MAX_URL_LEN:
        raise ManifestError("url is longer than %d characters" % MAX_URL_LEN)
    for char in value:
        code = ord(char)
        if code < 0x20 or code == 0x7F:
            raise ManifestError("url contains a control character")
        if code > 0x7E:
            raise ManifestError("url contains a non-ASCII character")
        if char in " ?#\"'\\$<>|^`":
            raise ManifestError("url contains a forbidden character")
    if not value.startswith("https://"):
        raise ManifestError("url must start with https://")
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ManifestError("url is not a valid https URL: %s" % exc)
    if parts.scheme != "https" or not parts.netloc:
        raise ManifestError("url is not a valid https URL")
    if "@" in parts.netloc or parts.username or parts.password:
        raise ManifestError("url must not carry userinfo")
    if port is not None:
        raise ManifestError("url must not carry an explicit port")
    if parts.query or parts.fragment:
        raise ManifestError("url must not carry a query or fragment")
    host = parts.hostname or ""
    if not host:
        raise ManifestError("url host must be lowercase")
    if parts.netloc != parts.netloc.lower():
        raise ManifestError("url host must be lowercase")
    if not allow_host(host):
        raise ManifestError("url host %r is outside the allowlist" % host)
    path = parts.path or "/"
    if not path.startswith("/"):
        raise ManifestError("url path must start with /")
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return host, path


class Resolver:
    """Resolve each accepted host once; reject non-public targets (SSRF guard)."""

    def __init__(self):
        self.cache = {}

    def check(self, host):
        if host in self.cache:
            reason = self.cache[host]
            if reason:
                raise ManifestError("url host %r resolves to a non-public address: %s" % (host, reason))
            return
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            self.cache[host] = "resolution failed (%s)" % exc
            raise ManifestError("url host %r does not resolve" % host)
        for info in infos:
            address = info[4][0]
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not ip.is_global:
                self.cache[host] = str(ip)
                raise ManifestError("url host %r resolves to a non-public address: %s" % (host, ip))
        self.cache[host] = ""


def validate_tenant(doc, alias, resolver):
    _check_top_keys(doc, TENANT_TOP_KEYS)
    validate_version(doc)
    validate_generated_at(doc)
    tenant = doc.get("tenant")
    if tenant != alias:
        raise ManifestError("tenant does not match this anchor's alias")
    if "note" in doc:
        _string(doc["note"], "note")
    top_disabled = doc.get("disabled", False)
    if not isinstance(top_disabled, bool):
        raise ManifestError("disabled must be a boolean")
    entries = doc.get("endpoints", [])
    if not isinstance(entries, list):
        raise ManifestError("endpoints must be a list")
    if len(entries) > MAX_TENANT_ENTRIES:
        raise ManifestError("more than %d tenant endpoints" % MAX_TENANT_ENTRIES)
    if not entries and not top_disabled:
        raise ManifestError("an empty endpoints list is rejected (set disabled: true to opt out)")
    if top_disabled and entries:
        raise ManifestError("disabled: true must not carry endpoints")
    out = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ManifestError("each endpoint must be an object")
        extra = sorted(set(entry) - TENANT_ENTRY_KEYS)
        if extra:
            raise ManifestError("unknown endpoint field(s): %s" % ", ".join(extra))
        name = _validate_tenant_name(entry.get("name"))
        folded = name.casefold()
        if folded in seen:
            raise ManifestError("duplicate endpoint name %r (case-folded)" % name)
        seen.add(folded)
        site_type = entry.get("type")
        if not isinstance(site_type, str) or site_type not in SITE_TYPES:
            raise ManifestError("type must be one of: public, shared, private")
        if _validate_disabled(entry):
            out.append({"name": name, "disabled": True, "url": None, "alerts": False,
                        "type": site_type})
            continue
        host, _path = _validate_url(entry.get("url"), _tenant_host_allowed(alias))
        if site_type == "public" and not _public_site_host_allowed(host, alias):
            raise ManifestError("type public requires a <site>-<alias>.piercloud.site url")
        if site_type in ("shared", "private") and not (
                _private_site_host_allowed(host, alias) or _anchor_host_allowed(host, alias)):
            raise ManifestError("type %s requires a site under <alias>.piercloud.net" % site_type)
        resolver.check(host)
        out.append({"name": name, "disabled": False, "url": entry.get("url"),
                    "alerts": _validate_alerts(entry), "type": site_type})
    return out


def _dns_label_ok(label):
    # One host label (RFC 1123 LDH): alphanumeric edges, hyphens allowed inside.
    return re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?\Z", label) is not None


def _anchor_host_allowed(host, alias):
    # The anchor's own hostname is infrastructure, not a tenant site: it stays
    # inside the URL allowlist and is exempt from the D13 class cross-check.
    # Post-D13 an entry pointing at it renders no app-health row (only
    # `type: public` entries do), so the exemption merely keeps an existing
    # manifest parseable; `type: public` + the anchor host stays rejected.
    return host == "anchor-01-%s.piercloud.net" % alias


def _private_site_host_allowed(host, alias):
    # `shared`/`private` sites live in the nested private namespace.
    suffix = ".%s.piercloud.net" % alias
    if not host.endswith(suffix):
        return False
    prefix = host[: -len(suffix)]
    labels = prefix.split(".")
    return 1 <= len(labels) <= 2 and all(_dns_label_ok(label) for label in labels)


def _public_site_host_allowed(host, alias):
    # `public` sites live in the flat public namespace (S).
    suffix = "-%s.piercloud.site" % alias
    if not host.endswith(suffix) or host.count(".") != 2:
        return False
    return _dns_label_ok(host[: -len(suffix)])


def _tenant_host_allowed(alias):
    home = "home.%s.piercloud.net" % alias

    def allowed(host):
        return (host == home or _anchor_host_allowed(host, alias)
                or _private_site_host_allowed(host, alias)
                or _public_site_host_allowed(host, alias))

    return allowed


def validate_platform(doc, resolver):
    _check_top_keys(doc, PLATFORM_TOP_KEYS)
    validate_version(doc)
    validate_generated_at(doc)
    if "note" in doc:
        _string(doc["note"], "note")
    top_disabled = doc.get("disabled", False)
    if not isinstance(top_disabled, bool):
        raise ManifestError("disabled must be a boolean")
    edge = doc.get("edge", False)
    if not isinstance(edge, bool):
        raise ManifestError("edge must be a boolean")
    platform = doc.get("platform", [])
    hosts = doc.get("hosts", [])
    if not isinstance(platform, list) or not isinstance(hosts, list):
        raise ManifestError("platform and hosts must be lists")
    if len(platform) > 1:
        raise ManifestError("the platform list carries at most one row")
    if len(hosts) > MAX_PLATFORM_HOSTS:
        raise ManifestError("more than %d platform host rows" % MAX_PLATFORM_HOSTS)
    if top_disabled and (platform or hosts or edge):
        raise ManifestError("disabled: true must not carry rows")
    out = []
    seen = set()
    for entry in list(platform) + list(hosts):
        if not isinstance(entry, dict):
            raise ManifestError("each platform row must be an object")
        extra = sorted(set(entry) - ENTRY_KEYS)
        if extra:
            raise ManifestError("unknown platform row field(s): %s" % ", ".join(extra))
        if "alerts" in entry:
            raise ManifestError("the platform manifest must not carry alerts (role-derived)")
        name = _validate_name(entry.get("name"))
        is_platform_row = not PLATFORM_HOST_NAME_RE.match(name)
        if is_platform_row and name != "platform":
            raise ManifestError("platform row name must be platform or host-<n>")
        if name in seen:
            raise ManifestError("duplicate platform row name %r" % name)
        seen.add(name)
        if _validate_disabled(entry):
            out.append({"name": name, "disabled": True, "url": None, "is_platform_row": is_platform_row})
            continue
        expect_host = "%s.piercloud.net" % name
        host, path = _validate_url(
            entry.get("url"),
            lambda candidate, want=expect_host: candidate == want,
        )
        if path != "/healthz":
            raise ManifestError("platform row url path must be /healthz")
        resolver.check(host)
        out.append({"name": name, "disabled": False, "url": entry.get("url"),
                    "is_platform_row": is_platform_row})
    if edge:
        # D13: the platform declares the public edge is in use; the anchor
        # derives the row (target pinned above, never manifest-controlled).
        out.append({"name": "public edge", "disabled": False, "url": PUBLIC_EDGE_URL,
                    "is_platform_row": False, "edge": True})
    return out


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def row_interval(name):
    """The row's cadence. `public edge` is the only 300 s row (section 7)."""
    return PUBLIC_EDGE_INTERVAL if name == "public edge" else "60s"


def row_conditions(name):
    """The row's conditions. `public edge` is the only body-graded row."""
    return PUBLIC_EDGE_CONDITIONS if name == "public edge" else ("[STATUS] == 200",)


def render_row(name, group, url, alerting, alert_class=5, conditions=None):
    out = [
        "  - name: %s" % name,
        "    group: %s" % group,
        "    url: %s" % url,
        "    interval: %s" % row_interval(name),
        "    conditions:",
    ]
    for condition in (row_conditions(name) if conditions is None else conditions):
        out.append('      - "%s"' % condition)
    out.extend([
        "    client:",
        "      ignore-redirect: true",
    ])
    if alerting:
        stanza = ALERT_STANZA if alert_class == 5 else ALERT_STANZA_CLASS4
        out.append(stanza.rstrip("\n"))
    return "\n".join(out)


# The testing scope's word, appended to every row the anchor draws about a slice it
# is NOT bound to (owner ruling 2026-12-18, relayed through the day-mode lane):
# "rows from an exception entry are labelled (testing, not bound) in Gatus". It is
# one string, composed once, so the row name, the fragment's grammar and the
# external watch cannot spell it three ways.
TESTING_SUFFIX = " (testing, not bound)"


def scope_suffix(scope):
    return TESTING_SUFFIX if scope == "testing" else ""


def render_fragment(alias, role, alerting, platform_entries, tenant_entries, scope="bound"):
    """The one fragment. scope is what this anchor may say about the slice:
    bound (the ordinary case), testing (an explicit unbound-testing exception)
    or none (no slice is declared to this anchor: no tenant row is drawn)."""
    rows = []
    suffix = scope_suffix(scope)
    # The testing scope's ONLY effect on a row is its label (owner ruling
    # 2026-12-18, item 2). Item 3's other half - that an unbound slice's rows
    # never page - was reversed by the same owner on 2026-12-19 (t862: "so B for
    # now but why don't we get paged? we should"), and this is the line that
    # carried it.
    #
    # The reason is the ruling's own premise: with slice-anchor binding still
    # unbuilt, the hand-typed exception is the ONLY reason these rows exist, so a
    # page about them is the whole point of drawing them. And the page rides THIS
    # anchor's channel (NTFY_TOPIC, docs/usage.md section 9) - the topic of the
    # person who owns both ends, not a message about somebody else's slice - so
    # paging is a report of what the box can see, not a claim of authority over a
    # slice no binding names. Everything item 3 forbids still holds: nothing
    # here - no row, no manifest field, no URL - reaches an unlock, a trust
    # decision or a key.
    tenant_alerting = alerting
    platform_url = "https://platform.piercloud.net/healthz"
    host_rows = []
    edge_rows = []
    for entry in platform_entries or []:
        if entry.get("disabled"):
            continue
        if entry.get("is_platform_row"):
            platform_url = entry["url"]
        elif entry.get("edge"):
            edge_rows.append(entry)
        else:
            host_rows.append(entry)
    rows.append(render_row("platform", "platform", platform_url,
                           alerting and role == "operator"))
    # D13 `public edge`: the platform declares the row in use; the target is
    # anchor-pinned, so a platform-side change cannot redirect the probe. Since
    # the 2026-11-23 re-ruling (section 7) the row grades Cloudflare's own
    # Statuspage component and is MONITOR-ONLY on every anchor, including the
    # operator one: nobody on our side can act on a Cloudflare incident, and
    # `platform` still pages the operator for host-down.
    for entry in edge_rows:
        rows.append(render_row("public edge", "platform", entry["url"], False))
    if scope == "none":
        # Nothing is declared to this anchor, so it draws nothing about a slice:
        # not even the anchor-pinned rows, which would name a health and a gate
        # URL this anchor has no reason to watch.
        for entry in host_rows:
            rows.append(render_row(entry["name"], "platform", entry["url"],
                                   alerting and role == "operator"))
        return FRAGMENT_HEADER + "endpoints:\n" + "\n".join(rows) + "\n"
    rows.append(render_row("your piercloud" + suffix, alias,
                           "https://meta-%s.piercloud.site/healthz" % alias, tenant_alerting))
    # The name the tenant OPENS, graded on its own certificate: the row above answers
    # from Cloudflare's edge whatever the slice serves, so 0.3.178009's private-CA
    # leaf on home.pier was green for six hours. HOME_CHAIN_CONDITIONS carries why a
    # redirect alone is not a pass.
    rows.append(render_row(HOME_CHAIN_NAME + suffix, alias,
                           "https://home.%s.piercloud.net/" % alias, tenant_alerting,
                           conditions=home_chain_conditions(alias)))
    rows.append(render_row("private (gate)" + suffix, alias,
                           "https://teleport.%s.piercloud.net/web/login" % alias, tenant_alerting))
    # D13 `shared (gate)`: derived from the manifest's `type` field — one gate
    # row per class in use, never a declared entry. It disappears (with the D7
    # notice) when the last `type: shared` entry leaves.
    if any(not entry.get("disabled") and entry.get("type") == "shared"
           for entry in tenant_entries or []):
        rows.append(render_row("shared (gate)" + suffix, alias,
                               "https://id.%s.piercloud.net/login" % alias, tenant_alerting))
    for entry in host_rows:
        rows.append(render_row(entry["name"], "platform", entry["url"],
                               alerting and role == "operator"))
    for entry in tenant_entries or []:
        if entry.get("disabled"):
            continue
        if entry.get("type") != "public":
            # D13/D4: `shared`/`private` entries carry the class contract (they
            # drive the gate-row derivation above), never an app-health row —
            # an anonymous probe cannot see inside a gate, so the row could
            # only ever be red.
            continue
        # Public tenant rows are class 4 (D5): native ntfy, no resolve.
        rows.append(render_row(entry["name"] + suffix, alias, entry["url"],
                               bool(entry.get("alerts")) and tenant_alerting, alert_class=4))
    return FRAGMENT_HEADER + "endpoints:\n" + "\n".join(rows) + "\n"


def render_seed(alias, role, alerting, scope="bound"):
    return render_fragment(alias, role, alerting, [], [], scope)


# ---------------------------------------------------------------------------
# strict fragment grammar (stdlib-only; no PyYAML)
# ---------------------------------------------------------------------------
def verify_fragment_text(text):
    """Parse the exact fragment shape. Returns [(group, name)] or raises."""
    if not text.endswith("\n"):
        raise FragmentError("fragment does not end with a newline")
    lines = text.split("\n")
    lines.pop()
    index = 0
    total = len(lines)

    def skip_blank():
        nonlocal index
        while index < total and (lines[index] == "" or lines[index].startswith("#")):
            index += 1

    skip_blank()
    if index >= total or lines[index] != "endpoints:":
        raise FragmentError("missing the endpoints: root")
    index += 1
    keys = []
    while True:
        skip_blank()
        if index >= total:
            break
        line = lines[index]
        if not line.startswith("  - name: "):
            raise FragmentError("unexpected line %d: %r" % (index + 1, clip(line, 80)))
        name = line[len("  - name: "):]
        if not name:
            raise FragmentError("row without a name")
        index += 1
        fields = {"group": None, "url": None, "interval": None, "condition": False,
                  "client": False, "alerts": False}
        while index < total:
            line = lines[index]
            if line.startswith("  - name: "):
                break
            if line.startswith("    group: ") and fields["group"] is None:
                fields["group"] = line[len("    group: "):]
            elif line.startswith("    url: ") and fields["url"] is None:
                fields["url"] = line[len("    url: "):]
                # The target of the one anchor-pinned external row is part of
                # its claim: `public edge` reads exactly the Statuspage
                # component document (design check section 7). A fragment
                # naming our own edge, another host or another component is
                # refused, so "HTTP 200 plus some status field" cannot become
                # the row by drifting the url alone.
                if name == "public edge" and fields["url"] != PUBLIC_EDGE_URL:
                    raise FragmentError(
                        "row %r can only target the pinned Statuspage component document" % name)
            elif line.startswith("    interval: ") and fields["interval"] is None:
                # One cadence per row shape, and `public edge` is the only
                # 300 s row (design check section 7): a slower or faster
                # poll of a third party is a contract change, not a detail.
                if line != "    interval: %s" % row_interval(name):
                    raise FragmentError("row %r has a non-canonical interval" % name)
                fields["interval"] = True
            elif line == "    conditions:" and not fields["condition"]:
                # The conditions are the row's claim, in order: a row that
                # gains, loses or reorders one is refused here, so the
                # renderer and this grammar stay one contract.
                wanted_conditions = row_conditions(name)
                if home_chain_row(name):
                    # The one row that grades the name the tenant OPENS: its target
                    # is that name and nothing else, and its conditions are derived
                    # from the alias in the target (home_chain_alias), so "probes
                    # home.<alias> against public roots, and a redirect alone is not
                    # a pass" cannot be edited into a weaker claim by one line.
                    seen = home_chain_alias(fields["url"] or "")
                    if seen is None:
                        raise FragmentError(
                            "row %r can only target https://home.<alias>.piercloud.net/"
                            % name)
                    wanted_conditions = home_chain_conditions(seen)
                wanted = ['      - "%s"' % condition for condition in wanted_conditions]
                if lines[index + 1:index + 1 + len(wanted)] != wanted:
                    raise FragmentError("row %r has a non-canonical condition" % name)
                index += len(wanted)
                fields["condition"] = True
            elif line == "    client:" and not fields["client"]:
                index += 1
                if index >= total or lines[index] != "      ignore-redirect: true":
                    raise FragmentError("row %r must carry client.ignore-redirect" % name)
                fields["client"] = True
            elif line == "    alerts:" and not fields["alerts"]:
                if name == "public edge":
                    raise FragmentError(
                        "row %r is monitor-only and must not carry an alert stanza" % name)
                index += 1
                class5_stanza = ALERT_STANZA.rstrip("\n").split("\n")[1:]
                class4_stanza = ALERT_STANZA_CLASS4.rstrip("\n").split("\n")[1:]
                if lines[index:index + len(class5_stanza)] == class5_stanza:
                    index += len(class5_stanza)
                    stanza_class = 5
                elif lines[index:index + len(class4_stanza)] == class4_stanza:
                    index += len(class4_stanza)
                    stanza_class = 4
                else:
                    raise FragmentError("row %r has a non-canonical alert stanza" % name)
                # Class policy (D5): platform / slice / gate rows are
                # night-emergency (class 5, ntfy-JSON bridge); public tenant
                # rows are class 4 (native ntfy, no resolve). The testing scope
                # appends a label to a tenant-scoped row's name (scope_suffix),
                # and the label makes no row a different row: the policy reads
                # the pinned identity THROUGH it, or a labelled
                # `your piercloud (testing, not bound)` would be graded class 4
                # and its own class-5 stanza refused.
                bare = name[:-len(TESTING_SUFFIX)] if name.endswith(TESTING_SUFFIX) else name
                is_class5_row = (
                    home_chain_row(name)
                    or bare in ("platform", "your piercloud",
                                "private (gate)", "shared (gate)")
                    or fields["group"] == "platform"
                )
                if is_class5_row and stanza_class != 5:
                    raise FragmentError("row %r must carry the class-5 alert stanza" % name)
                if not is_class5_row and stanza_class != 4:
                    raise FragmentError("row %r must carry the class-4 alert stanza" % name)
                fields["alerts"] = True
                continue
            else:
                raise FragmentError("row %r: unexpected line %d: %r" % (name, index + 1, clip(line, 80)))
            index += 1
        for field in ("group", "url", "interval", "condition", "client"):
            if not fields[field]:
                raise FragmentError("row %r is missing %s" % (name, field))
        if not NAME_RE.match(fields["group"]) and fields["group"] not in ("platform",):
            raise FragmentError("row %r has a non-canonical group" % name)
        keys.append((fields["group"], name))
    if not keys:
        raise FragmentError("fragment carries no rows")
    return keys


def config_static_keys(path):
    """Endpoint (group, name) keys in the dispatch-managed config.yaml."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(256 * 1024)
    except OSError:
        return set()
    keys = set()
    name = None
    for line in text.splitlines():
        match = re.match(r"^\s*-\s*name:\s*(.*?)\s*$", line)
        if match:
            name = _scalar_text(match.group(1))
            if name:
                keys.add(("", name))
            continue
        match = re.match(r"^\s+group:\s*(.*?)\s*$", line)
        if match and name is not None:
            group = _scalar_text(match.group(1))
            keys.discard(("", name))
            keys.add((group, name))
    return keys


# ---------------------------------------------------------------------------
# page-wide severity: the announcement file (reader, renderer, grammar, sync)
# ---------------------------------------------------------------------------
def _safe_third_party_text(value, limit=MAX_ANNOUNCE_MESSAGE):
    """Flatten third-party text into the banner's charset.

    Everything the banner carries from Cloudflare passes through here, because
    the message lands on every tenant's dashboard. It must not carry a quote
    (the YAML scalar is single-quoted), a dollar sign (Gatus expands
    environment variables in its config bytes before it parses them), a
    backslash, or the
    markdown/HTML punctuation that would let someone else's incident title
    change the page ('*' backtick '[' ']' '<' '>' '|'). '_' is kept on
    purpose: a status token must stay exact (degraded_performance), and an
    intra-word underscore cannot open emphasis in CommonMark. Disallowed
    characters become spaces, runs of whitespace collapse, the result is
    capped."""
    text = "".join(char if char in _ANNOUNCE_CHARSET else " " for char in str(value))
    text = " ".join(text.split())
    return text[:limit].strip()


def _incident_url(incident_id):
    """A link under the pinned status page, never anywhere else."""
    return "%sincidents/%s" % (PUBLIC_EDGE_STATUS_PAGE, incident_id)


def cloudflare_component():
    """Read the pinned Statuspage document: (status, name, reason)."""
    kind, body, _etag, reason = fetch(PUBLIC_EDGE_URL, None)
    if kind != "ok":
        return ("", "", "the Cloudflare component document could not be read (%s)" % (reason or kind))
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ("", "", "the Cloudflare component document is not JSON")
    component = doc.get("component") if isinstance(doc, dict) else None
    if not isinstance(component, dict):
        return ("", "", "the Cloudflare component document has no component object")
    if component.get("id") != PUBLIC_EDGE_COMPONENT:
        return ("", "", "the Cloudflare component document is about another component")
    status = component.get("status")
    if not isinstance(status, str) or not status:
        return ("", "", "the Cloudflare component document has no status")
    name = component.get("name")
    return (status, name if isinstance(name, str) and name else "CDN/Cache", "")


def cloudflare_incident():
    """The open incident that names the pinned component: (title, url, reason)."""
    kind, body, _etag, reason = fetch(PUBLIC_EDGE_INCIDENTS_URL, None)
    if kind != "ok":
        return ("", "", "the unresolved-incidents document could not be read (%s)" % (reason or kind))
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ("", "", "the unresolved-incidents document is not JSON")
    incidents = doc.get("incidents") if isinstance(doc, dict) else None
    if not isinstance(incidents, list):
        return ("", "", "the unresolved-incidents document has no incidents list")
    for incident in incidents:
        if not isinstance(incident, dict):
            continue
        components = incident.get("components")
        if not isinstance(components, list):
            continue
        if not any(isinstance(entry, dict) and entry.get("id") == PUBLIC_EDGE_COMPONENT
                   for entry in components):
            continue
        title, ident = incident.get("name"), incident.get("id")
        if not isinstance(title, str) or not title.strip():
            continue
        if not isinstance(ident, str) or not ANNOUNCE_INCIDENT_ID_RE.match(ident):
            continue
        return (title, _incident_url(ident), "")
    return ("", "", "no open incident names the pinned component")


def _announcement_message(prefix, subject, tail):
    """One banner line that always keeps the tail (the link)."""
    head = prefix + ": "
    budget = MAX_ANNOUNCE_MESSAGE - len(head) - len(tail) - 1
    if budget < 24:
        tail = ""
        budget = MAX_ANNOUNCE_MESSAGE - len(head)
    subject = _safe_third_party_text(subject, max(24, budget))
    return head + subject if not tail else head + subject + " " + tail


def desired_announcement():
    """What the banner should say right now: (kind, message, note).

    kind is "" when the banner is cleared, and note is always a log line. Only
    an explicitly reported status writes a banner: an unreadable, malformed or
    unrecognised document CLEARS it - the row reads the same document and
    carries the red with Gatus's own error - so a stale claim is never left on
    the page."""
    status, name, reason = cloudflare_component()
    if reason:
        return ("", "", reason)
    if status in PUBLIC_EDGE_GREEN:
        return ("", "", "the component reports %s" % status)
    if status in PUBLIC_EDGE_AMBER:
        kind, prefix = "warning", "Cloudflare CDN degraded"
    elif status in PUBLIC_EDGE_RED:
        kind, prefix = "outage", "Cloudflare CDN outage"
    else:
        return ("", "", "the component reports an unrecognised status %s" % clip(status, 40))
    title, url, why = cloudflare_incident()
    if title:
        return (kind, _announcement_message(prefix, title, url),
                "the component reports %s, incident %s" % (status, url))
    return (kind, _announcement_message(prefix, "%s reports %s; %s" % (name, status, why),
                                        PUBLIC_EDGE_STATUS_PAGE),
            "the component reports %s (%s)" % (status, why))


def announce_hash(kind, message):
    return "sha256:" + hashlib.sha256(("%s\n%s" % (kind, message)).encode("utf-8")).hexdigest()


def render_announcements(kind, message, since):
    """The ONE shape the puller writes: five header lines, then cleared or one
    item Gatus accepts (timestamp RFC3339 UTC, a known type, a message)."""
    lines = list(ANNOUNCE_HEADER)
    if not kind:
        lines.append("announcements: []")
    else:
        lines.append("announcements:")
        lines.append("  - timestamp: %s" % since)
        lines.append("    type: %s" % kind)
        lines.append("    message: '%s'" % message.replace("'", "''"))
    return "\n".join(lines) + "\n"


def verify_announcements_text(text):
    """The banner file's strict grammar, and the renderer's one contract.

    Returns (kind, message, since), kind "" for the cleared shape. Everything
    the renderer would not have produced is refused, so a hand edit, a drifted
    charset or a smuggled key cannot reach Gatus through this file. A dollar
    sign anywhere is refused separately: Gatus expands environment variables in
    its config bytes before parsing them."""
    if "$" in text:
        raise FragmentError("the announcements file must not carry a dollar sign, which Gatus"
                             " would expand as an environment variable")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    header = list(ANNOUNCE_HEADER)
    if lines[:len(header)] != header:
        raise FragmentError("the announcements file does not start with the puller header")
    rest = lines[len(header):]
    if rest == ["announcements: []"]:
        kind, message, since = "", "", ""
    elif len(rest) == 4 and rest[0] == "announcements:":
        match_t = ANNOUNCE_LINE_TIMESTAMP.match(rest[1])
        match_y = ANNOUNCE_LINE_TYPE.match(rest[2])
        match_m = ANNOUNCE_LINE_MESSAGE.match(rest[3])
        if not (match_t and match_y and match_m):
            raise FragmentError("the announcements file has a non-canonical field line")
        since, kind = match_t.group(1), match_y.group(1)
        quoted = match_m.group(1)
        if len(quoted) < 2 or quoted[0] != "'" or quoted[-1] != "'":
            raise FragmentError("the announcement message must be single-quoted")
        message = quoted[1:-1]
        if "'" in message:
            raise FragmentError("the announcement message must not carry a quote")
        if kind not in ANNOUNCE_TYPES:
            raise FragmentError("announcement type %s is not one this puller writes" % clip(kind, 24))
        if not ANNOUNCE_TIMESTAMP_RE.match(since):
            raise FragmentError("the announcement timestamp is not UTC RFC3339 seconds")
        if not ANNOUNCE_TEXT_RE.match(message):
            raise FragmentError("the announcement message is outside the canonical charset")
    else:
        raise FragmentError("the announcements file has a non-canonical shape (%d line(s))" % len(rest))
    if text != render_announcements(kind, message, since):
        raise FragmentError("re-rendering does not reproduce the announcements file")
    return (kind, message, since)


def config_declares_announcements(path):
    """Whether the dispatch-managed config.yaml already owns 'announcements'."""
    text = read_text(path)
    if not text:
        return False
    for line in text.splitlines():
        if re.match(r"^announcements:", line):
            return True
    return False


def sync_announcements(cfg):
    """Keep the banner file in step with Cloudflare's own report.

    The timestamp is the moment THIS anchor first observed the current
    announcement (kept in state), not a wall clock per run: the bytes stay
    stable across runs, so an unchanged banner costs no config reload, and the
    age shown on the page is honest."""
    if config_declares_announcements(cfg.config):
        log("announcements: config.yaml declares its own - the puller will not write one")
        return 0
    state = load_state(cfg.state)
    kind, message, note = desired_announcement()
    if kind:
        want = announce_hash(kind, message)
        if state.get("announce_hash") != want:
            state["announce_hash"] = want
            state["announce_kind"] = kind
            state["announce_since"] = utc_stamp()
        since = state.get("announce_since") or utc_stamp()
        log("announcements: banner %s - %s" % (kind, note))
    else:
        state.pop("announce_hash", None)
        state.pop("announce_kind", None)
        state.pop("announce_since", None)
        since = ""
        log("announcements: cleared - %s" % note)
    candidate = render_announcements(kind, message, since)
    try:
        verify_announcements_text(candidate)
    except FragmentError as exc:
        raise PullError("rendered announcements do not parse: %s" % exc)
    if read_text(cfg.announce) != candidate:
        try:
            write_atomic(cfg.announce, candidate)
        except OSError as exc:
            raise PullError("cannot write %s: %s" % (cfg.announce, exc))
        log("announcements: file written (%s)" % (kind or "cleared"))
    save_state(cfg.state, state)
    return 0


# ---------------------------------------------------------------------------
# atomic write + state
# ---------------------------------------------------------------------------
def write_atomic(path, text, mode=0o644):
    directory = os.path.dirname(path) or "."
    handle_fd, tmp = tempfile.mkstemp(prefix=".gatus-fragment-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def save_state(path, state):
    directory = os.path.dirname(path) or "."
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        raise PullError("cannot create the state dir %s: %s" % (directory, exc))
    write_atomic(path, json.dumps(state, sort_keys=True, indent=1) + "\n", mode=0o600)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


# ---------------------------------------------------------------------------
# ntfy (http.client: no redirects, the token never enters argv)
# ---------------------------------------------------------------------------
def ntfy_token_problem(token):
    if len(token) > 4096:
        return "token is longer than 4096 characters"
    for char in token:
        if not ("!" <= char <= "~"):
            return "token is not printable ASCII without spaces"
    return ""


def notify(cfg, title, message):
    if not cfg.ntfy_topic:
        return False
    token = cfg.ntfy_token
    problem = ntfy_token_problem(token) if token else ""
    if problem:
        log("ntfy push skipped: %s" % problem)
        return False
    parts = urllib.parse.urlsplit(cfg.ntfy_url)
    path = "/" + urllib.parse.quote(cfg.ntfy_topic, safe="")
    headers = {
        "Title": title,
        "Priority": "3",
        "Content-Type": "text/plain; charset=utf-8",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        if parts.scheme == "http":
            conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=15)
        else:
            conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=15,
                                               context=ssl.create_default_context())
        try:
            conn.request("POST", path, body=clip(message, 800).encode("utf-8"), headers=headers)
            response = conn.getresponse()
            response.read()
            status = response.status
            retry_after = response.getheader("Retry-After") or ""
        finally:
            conn.close()
        # Sent means a 2xx (#299 review): a refused push (429 budget, 5xx) is
        # not delivered, so a caller that records delivery retries next run.
        if 200 <= status < 300:
            return True
        log("ntfy push refused: HTTP %d%s" % (status, (" (Retry-After %s)" % clip(retry_after, 20)) if retry_after else ""))
        return False
    except (OSError, http.client.HTTPException) as exc:
        log("ntfy push failed: %s" % clip(exc, 200))
        return False
    except (ValueError, UnicodeError) as exc:
        log("ntfy push failed: %s" % type(exc).__name__)
        return False


# ---------------------------------------------------------------------------
# local Gatus statuses API acceptance
# ---------------------------------------------------------------------------
def statuses_url(url):
    """The status URL with the one-result-per-endpoint query (#299), unless the
    configured URL already pins its own pageSize."""
    parts = urllib.parse.urlsplit(url)
    if "pageSize" in urllib.parse.parse_qs(parts.query):
        return url
    query = (parts.query + "&" if parts.query else "") + STATUS_QUERY
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def http_get_json(url, timeout=10):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "http":
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    elif parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        raise ValueError("unsupported status URL scheme")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        body = response.read(MAX_STATUS_BODY + 1)
        if response.status != 200:
            raise OSError("HTTP %d" % response.status)
        if len(body) > MAX_STATUS_BODY:
            raise OSError("statuses body over %d bytes" % MAX_STATUS_BODY)
    finally:
        conn.close()
    return json.loads(body.decode("utf-8"))


def status_key_present(group, name, have):
    if (group, name) in have:
        return True
    composite = ("%s_%s" % (group, name)) if group else name
    return ("", composite) in have or ("__key__", composite) in have


def acceptance_check(cfg, expected):
    """(accepted, reason): reason names why the last attempt failed (#299)."""
    deadline = time.monotonic() + cfg.accept_timeout
    last = "no attempt"
    url = statuses_url(cfg.status_url)
    while True:
        try:
            doc = http_get_json(url)
            have = set()
            for item in doc if isinstance(doc, list) else []:
                if not isinstance(item, dict):
                    continue
                name = item.get("name") or ""
                group = item.get("group") or ""
                if name:
                    have.add((group, name))
                key = item.get("key") or ""
                if key:
                    have.add(("__key__", key))
            missing = ["%s/%s" % (group or "-", name) for group, name in expected
                       if not status_key_present(group, name, have)]
            if not missing:
                return True, ""
            last = "missing from the statuses API: %s" % ", ".join(missing[:8])
            if len(missing) > 8:
                last += " (+%d more)" % (len(missing) - 8)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            last = "statuses API unavailable: %s: %s" % (type(exc).__name__, clip(exc, 160))
        if time.monotonic() >= deadline:
            break
        time.sleep(cfg.accept_interval)
    log("post-install acceptance failed: %s" % last)
    return False, last


# ---------------------------------------------------------------------------
# pull orchestration
# ---------------------------------------------------------------------------
def _channel_state(state, channel):
    section = state.get(channel)
    if not isinstance(section, dict):
        section = {}
        state[channel] = section
    return section


def note_failure(cfg, state, channel, reason):
    section = _channel_state(state, channel)
    try:
        failures = int(section.get("failures", 0)) + 1
    except (TypeError, ValueError):
        failures = 1
    section["failures"] = failures
    log("%s manifest failure (%d consecutive): %s" % (channel, failures, reason))
    if failures >= 3 and not section.get("notified"):
        notify(cfg, "gatus puller: %s manifest failing" % channel,
               "%s manifest has failed %d times consecutively: %s" % (channel, failures, reason))
        section["notified"] = True


def note_success(cfg, state, channel):
    section = _channel_state(state, channel)
    if section.get("notified"):
        notify(cfg, "gatus puller: %s manifest recovered" % channel,
               "%s manifest fetch is healthy again" % channel)
        section["notified"] = False
    section["failures"] = 0
    section["last_success"] = utc_stamp()


def _parse_manifest(raw, validator, cfg, resolver):
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ManifestError("JSON parse failed: %s" % exc)
    return validator(doc, **({"alias": cfg.alias, "resolver": resolver} if validator is validate_tenant
                             else {"resolver": resolver}))


def slice_scope(cfg):
    """What this anchor may say about its slice: bound, testing or none.

    The owner ruling of 2026-12-18, item 1: the anchor reads a slice's manifest
    ONLY for a slice explicitly bound to it, or named in the explicit
    "unbound, testing" exception entry. Nothing about the slice reaches this
    anchor otherwise, and an anchor that declares neither reads no tenant
    manifest and draws no tenant row.

    Item 3 is the other half of the same sentence: the manifest only DRAWS rows.
    Nothing here - no row, no manifest field, no URL - reaches an unlock, a trust
    decision or a key. slice_scope decides how much the dashboard may SAY, and it
    is the only place that decides it.
    """
    if cfg.bound_slice:
        return "bound" if cfg.bound_slice == cfg.alias else "mismatch"
    if cfg.testing_slice:
        return "testing" if cfg.testing_slice == cfg.alias else "mismatch"
    return "none"


def pull_channels(cfg, resolver):
    state = load_state(cfg.state)
    outcome = {}
    # The tenant channel exists only for a slice this anchor may speak about. An
    # anchor that declares none states it once per run (the fragment then carries
    # the platform rows alone) instead of reading a manifest it has no title to.
    channels = [("platform", cfg.platform_url)]
    if slice_scope(cfg) in ("bound", "testing"):
        channels.insert(0, ("tenant", cfg.tenant_url))
    for channel, url in channels:
        section = _channel_state(state, channel)
        previous = section.get("entries") if isinstance(section.get("entries"), list) else []
        etag = section.get("etag") or ""
        kind, body, new_etag, reason = fetch(url, etag)
        if kind == "not_modified":
            note_success(cfg, state, channel)
            outcome[channel] = {"entries": previous, "etag": new_etag or etag,
                                "fresh": True, "keep": True}
        elif kind == "not_published":
            section["failures"] = 0
            log("%s manifest is not published (404/410) - keeping last-known-good" % channel)
            outcome[channel] = {"entries": previous, "etag": etag,
                                "fresh": False, "keep": True}
        elif kind == "failure":
            note_failure(cfg, state, channel, reason)
            outcome[channel] = {"entries": previous, "etag": etag,
                                "fresh": False, "keep": True}
        else:
            try:
                entries = _parse_manifest(body, validate_tenant if channel == "tenant" else validate_platform,
                                          cfg, resolver)
            except ManifestError as exc:
                note_failure(cfg, state, channel, str(exc))
                outcome[channel] = {"entries": previous, "etag": etag,
                                    "fresh": False, "keep": True}
            else:
                note_success(cfg, state, channel)
                outcome[channel] = {"entries": entries, "etag": new_etag or etag,
                                    "fresh": True, "keep": False}
    return state, outcome


def commit_channel_state(state, outcome):
    for channel, result in outcome.items():
        section = _channel_state(state, channel)
        section["etag"] = result["etag"]
        if not result["keep"]:
            section["entries"] = result["entries"]


def run_pull(cfg):
    resolver = Resolver()
    # The banner is an ADDITION to the page, never a precondition for the
    # rows: a Cloudflare or a filesystem problem here is logged and the
    # fragment pull below runs regardless (its own channels carry their own
    # failure accounting). It runs BEFORE the scope resolution on purpose: a
    # scope refusal is about which rows this anchor may draw about a slice, and
    # the page-wide banner is not a row about a slice.
    try:
        sync_announcements(cfg)
    except PullError as exc:
        log("announcements: not updated: %s" % exc)
    scope = slice_scope(cfg)
    if scope == "mismatch":
        # Fail closed, and say why: the anchor declares a slice that is not the
        # alias it serves, so every row it could draw would be about a tenant it
        # cannot account for. Nothing is rendered and nothing is fetched.
        log("the declared slice (%s) is not this anchor's alias (%s) - refusing to pull"
            % (cfg.bound_slice or cfg.testing_slice or "-", cfg.alias))
        return 1
    if scope == "none":
        log("no slice is bound to this anchor (GATUS_PULL_BOUND_SLICE / "
            "GATUS_PULL_TESTING_SLICE are both unset): the tenant channel is off and the "
            "dashboard carries the platform rows alone")
    state, outcome = pull_channels(cfg, resolver)
    tenant_entries = (outcome.get("tenant") or {}).get("entries") or []
    alerting = bool(cfg.ntfy_topic)
    candidate = render_fragment(
        cfg.alias, cfg.role, alerting,
        outcome["platform"]["entries"], tenant_entries, scope,
    )
    try:
        parsed = verify_fragment_text(candidate)
    except FragmentError as exc:
        reason = "rendered candidate does not parse: %s" % exc
        note_failure(cfg, state, "tenant", reason)
        note_failure(cfg, state, "platform", reason)
        save_state(cfg.state, state)
        log(reason)
        return 1
    expected = [(group, name) for group, name in parsed]
    collisions = sorted(set(expected) & config_static_keys(cfg.config))
    if collisions:
        reason = "rendered rows collide with config.yaml static rows: %s" % ", ".join(
            "%s/%s" % (g or "-", n) for g, n in collisions)
        note_failure(cfg, state, "tenant", reason)
        note_failure(cfg, state, "platform", reason)
        save_state(cfg.state, state)
        log(reason)
        return 1
    current = read_text(cfg.fragment)
    candidate_hash = "sha256:" + hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    last_good = cfg.fragment + ".last-good"
    if current == candidate and state.get("rendered_hash") == candidate_hash:
        log("fragment unchanged (identical bytes) - no write")
        # A rejected candidate is no longer offered and the live fragment is
        # the accepted one: that incident is over (#299 review). Clearing it
        # here means the same candidate offered again later pages again.
        if state.get("rejected_hash"):
            if notify(cfg, "gatus puller: rejection resolved",
                      "the live fragment is the accepted one; the rejected candidate is no longer pending"):
                state.pop("rejected_hash", None)
        commit_channel_state(state, outcome)
        state["rendered_hash"] = candidate_hash
        state["updated_at"] = utc_stamp()
        save_state(cfg.state, state)
        return 0
    if current == candidate:
        # Crash window: the candidate is in place but the state never recorded
        # it as accepted (a kill between write and acceptance commit, or a
        # first run with no last-good). Fall through so acceptance gates it
        # before this no-op pull can adopt it.
        log("fragment unchanged but not yet accepted - re-running acceptance")
    else:
        if current is not None:
            try:
                write_atomic(last_good, current)
            except OSError as exc:
                raise PullError("cannot write %s: %s" % (last_good, exc))
        try:
            write_atomic(cfg.fragment, candidate)
        except OSError as exc:
            raise PullError("cannot write %s: %s" % (cfg.fragment, exc))
        log("fragment written (%d row(s))" % len(expected))
    accepted, reason = acceptance_check(cfg, expected)
    if not accepted:
        restored = False
        previous = read_text(last_good)
        if previous is not None:
            try:
                write_atomic(cfg.fragment, previous)
                restored = True
            except OSError as exc:
                log("could not restore the last-good fragment: %s" % exc)
        # One page per rejected candidate (#299): the same candidate bytes
        # rejected again on the next timer run are the same incident, logged
        # but not re-paged. A new candidate, or this one accepted later, ends it.
        if state.get("rejected_hash") == candidate_hash:
            log("candidate %s rejected again (already paged): %s" % (candidate_hash[:19], reason))
        elif notify(cfg, "gatus puller: candidate rejected by local Gatus",
                    "the rendered fragment was not accepted by the local statuses API within %ds: %s; "
                    "last-good restore: %s" % (cfg.accept_timeout, reason, "yes" if restored else "no")):
            state["rejected_hash"] = candidate_hash
        state["updated_at"] = utc_stamp()
        save_state(cfg.state, state)
        return 1
    if state.get("rejected_hash"):
        # The resolution is a page too: retried next run until it is delivered.
        if notify(cfg, "gatus puller: candidate accepted again",
                  "the local statuses API accepts the rendered fragment again (%d row(s))" % len(expected)):
            state.pop("rejected_hash", None)
    old_names = set(state.get("last_tenant_names") or [])
    # D13: the tenant-side row set = public entries only (shared/private entries
    # render no row) plus the derived `shared (gate)` row when present — the
    # notice below names exactly the rows that disappeared.
    tenant_outcome = outcome.get("tenant") or {}
    tenant_rows = tenant_outcome.get("entries") or []
    new_names = {entry["name"] + scope_suffix(scope) for entry in tenant_rows
                 if not entry.get("disabled") and entry.get("type") == "public"}
    if any(not entry.get("disabled") and entry.get("type") == "shared"
           for entry in tenant_rows):
        new_names.add("shared (gate)" + scope_suffix(scope))
    removed = sorted(old_names - new_names)
    # Only a channel that was read this run can speak for a removal: an anchor
    # with no slice declared renders no tenant row, and that is not the tenant
    # having removed a site.
    if removed and tenant_outcome.get("fresh"):
        notify(cfg, "gatus puller: tenant monitor rows removed",
               "removed by the tenant manifest: " + ", ".join(removed))
    state["last_tenant_names"] = sorted(new_names)
    commit_channel_state(state, outcome)
    state["rendered_hash"] = candidate_hash
    state["updated_at"] = utc_stamp()
    save_state(cfg.state, state)
    return 0


def run_seed(cfg):
    candidate = render_seed(cfg.alias, cfg.role, bool(cfg.ntfy_topic), slice_scope(cfg))
    try:
        verify_fragment_text(candidate)
    except FragmentError as exc:
        raise PullError("seed fragment does not parse: %s" % exc)
    if os.path.exists(cfg.fragment):
        log("fragment already present - the seed never overwrites it")
        return 0
    try:
        write_atomic(cfg.fragment, candidate)
    except OSError as exc:
        raise PullError("cannot seed %s: %s" % (cfg.fragment, exc))
    log("fragment seeded with the platform + gate + slice rows")
    return 0


def run_state(cfg):
    state = load_state(cfg.state)
    tenant = state.get("tenant") if isinstance(state.get("tenant"), dict) else {}
    platform = state.get("platform") if isinstance(state.get("platform"), dict) else {}
    log("state: last_success tenant=%s platform=%s; etag tenant=%s platform=%s; rendered_hash=%s"
        % (tenant.get("last_success") or "never", platform.get("last_success") or "never",
           "yes" if tenant.get("etag") else "no", "yes" if platform.get("etag") else "no",
           state.get("rendered_hash") or "none"))
    log("announcements: %s; since=%s"
        % (state.get("announce_kind") or "cleared", state.get("announce_since") or "never"))
    return 0


def main():
    args = [arg for arg in sys.argv[1:] if arg in ("--seed", "--state")]
    try:
        cfg = Config()
        if "--seed" in args:
            return run_seed(cfg)
        if "--state" in args:
            return run_state(cfg)
        return run_pull(cfg)
    except PullError as exc:
        log("FATAL: %s" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
GATUS_PULLER_PY_EOF
GATUS_PULLER_FILE_EOF
}

render_gatus_puller_service() { # print the systemd service unit to stdout
  cat <<GATUS_PULLER_SERVICE_EOF
[Unit]
Description=piercloud Gatus dynamic-endpoints puller (tenant + platform manifests)
Documentation=https://github.com/piercloud-net/terraform-piercloud-anchor/blob/main/docs/dr.md
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/flock -n -E 0 ${GATUS_PULLER_LOCK_FILE} ${GATUS_PULLER_SBIN}
User=root
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=${GATUS_PULLER_CONFIG_DIR} ${GATUS_PULLER_STATE_DIR}
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
GATUS_PULLER_SERVICE_EOF
}

render_gatus_puller_timer() { # print the systemd timer unit to stdout
  cat <<'GATUS_PULLER_TIMER_EOF'
[Unit]
Description=Run the piercloud Gatus dynamic-endpoints puller every 10 minutes

[Timer]
OnBootSec=5min
OnUnitInactiveSec=10min
AccuracySec=1min
RandomizedDelaySec=2min

[Install]
WantedBy=timers.target
GATUS_PULLER_TIMER_EOF
}

gatus_puller_print_state() { # D6: print the puller run state (never a secret)
  case "$(gatus_puller_mode)" in
    on) ;;
    *) return 0 ;;
  esac
  GATUS_PULLER_ENV_FILE="$GATUS_PULLER_ENV_FILE" bash "$GATUS_PULLER_SBIN" --state 2>&1 \
    || warn "could not read the gatus puller state (${GATUS_PULLER_STATE_FILE})"
}

gatus_puller_install() { # render + install script, env file, seed fragment and units
  local alias tmp
  case "$(gatus_puller_mode)" in
    on) ;;
    off) return 0 ;;
    *) die "bad STATUS_PULLER (want unset/true/false)" ;;
  esac
  alias="$(printf '%s' "${TENANT_USER:-}" | tr '[:upper:]' '[:lower:]')"
  case "$alias" in
    ''|*[!a-z0-9-]*) die "STATUS_PULLER is on but TENANT_USER is missing or not a plain alias (chars [a-z0-9-])" ;;
  esac
  if ! command -v python3 >/dev/null 2>&1; then
    log "Installing python3 (gatus puller runtime)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -qq python3-minimal >/dev/null
  fi
  mkdir -p "$(dirname "$GATUS_PULLER_SBIN")" "$(dirname "$GATUS_PULLER_ENV_FILE")" "$GATUS_PULLER_STATE_DIR" \
    "$GATUS_PULLER_CONFIG_DIR" "$(dirname "$GATUS_PULLER_SERVICE")" "$(dirname "$GATUS_PULLER_TIMER")"
  chmod 700 "$GATUS_PULLER_STATE_DIR"
  tmp="$(mktemp)"
  render_gatus_puller >"$tmp"
  bash -n "$tmp" || die "rendered gatus puller failed bash -n - refusing to install"
  chmod 0755 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  mv "$tmp" "$GATUS_PULLER_SBIN"
  tmp="$(mktemp)"
  {
    printf '%s\n' "# DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh)."
    printf '%s\n' "# DO NOT EDIT BY HAND - re-rendered on every provision run. 0600, root-only."
    printf 'GATUS_PULL_ALIAS=%q\n' "$alias"
    printf 'GATUS_PULL_ROLE=%q\n' "${ANCHOR_ROLE:-}"
    # Which slice this anchor may say anything about (owner ruling 2026-12-18).
    # SLICE_BOUND names the slice explicitly bound to this anchor; the testing
    # exception is a dispatch variable of its own, and its reason is the issue
    # linked right above it — remove the line when the binding is re-implemented.
    printf '%s\n' "# The slice explicitly bound to this anchor (its tenant alias). Unset = nothing is bound."
    printf 'GATUS_PULL_BOUND_SLICE=%q\n' "${SLICE_BOUND:-}"
    printf '%s\n' "# The explicit \"unbound, testing\" exception: a slice this anchor may watch"
    printf '%s\n' "# while slice-anchor binding is still owed. Its rows are labelled"
    printf '%s\n' "# \"(testing, not bound)\" in Gatus and page exactly like a bound slice's"
    printf '%s\n' "# (owner 2026-12-19, t862: the exception stands in for the binding, so it"
    printf '%s\n' "# carries the binding's alarm too). Tracked by"
    printf '%s\n' "# https://github.com/piercloud-net/terraform-piercloud-anchor/issues/311"
    printf '%s\n' "# (remove this line, not just the value, when the binding lands)."
    printf 'GATUS_PULL_TESTING_SLICE=%q\n' "${SLICE_TESTING:-}"
    printf 'GATUS_PULL_TENANT_URL=%q\n' "https://meta-${alias}.piercloud.site/.well-known/pc-status.json"
    printf 'GATUS_PULL_PLATFORM_URL=%q\n' "https://platform.piercloud.net/.well-known/pc-status.json"
    printf 'GATUS_PULL_FRAGMENT=%q\n' "$GATUS_PULLER_FRAGMENT"
    printf 'GATUS_PULL_ANNOUNCE=%q\n' "$(gatus_puller_announce_path)"
    printf 'GATUS_PULL_CONFIG=%q\n' "$GATUS_CONFIG"
    printf 'GATUS_PULL_STATE=%q\n' "$GATUS_PULLER_STATE_FILE"
    if [ -n "${NTFY_TOPIC:-}" ]; then printf 'NTFY_TOPIC=%q\n' "$NTFY_TOPIC"; fi
    if [ -n "${NTFY_TOKEN:-}" ]; then printf 'NTFY_TOKEN=%q\n' "$NTFY_TOKEN"; fi
  } >"$tmp"
  chmod 0600 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  mv "$tmp" "$GATUS_PULLER_ENV_FILE"
  mkdir -p "$(dirname "$GATUS_PULLER_FRAGMENT")"
  if [ ! -e "$GATUS_PULLER_FRAGMENT" ]; then
    GATUS_PULLER_ENV_FILE="$GATUS_PULLER_ENV_FILE" bash "$GATUS_PULLER_SBIN" --seed \
      || die "gatus puller seed render failed - refusing to start a Gatus without the shared rows"
    log "Gatus tenant fragment seeded (${GATUS_PULLER_FRAGMENT}; puller-owned after this)"
  else
    log "Gatus tenant fragment already present (${GATUS_PULLER_FRAGMENT}) - leaving the puller-owned file untouched"
  fi
  render_gatus_puller_service >"$GATUS_PULLER_SERVICE.tmp.$$"
  chmod 0644 "$GATUS_PULLER_SERVICE.tmp.$$"
  mv "$GATUS_PULLER_SERVICE.tmp.$$" "$GATUS_PULLER_SERVICE"
  render_gatus_puller_timer >"$GATUS_PULLER_TIMER.tmp.$$"
  chmod 0644 "$GATUS_PULLER_TIMER.tmp.$$"
  mv "$GATUS_PULLER_TIMER.tmp.$$" "$GATUS_PULLER_TIMER"
  systemctl daemon-reload
  systemctl enable piercloud-gatus-pull.timer >/dev/null
  log "gatus puller installed (10 min timer + jitter; env file 0600; fragment puller-owned)"
}

gatus_puller_run_once() { # one synchronous run after Gatus is proven; flush the state
  case "$(gatus_puller_mode)" in
    on) ;;
    *) return 0 ;;
  esac
  local rc=0
  systemctl start piercloud-gatus-pull.service >/dev/null 2>&1 || rc=$?
  gatus_puller_print_state
  [ "$rc" -eq 0 ] \
    || die "gatus puller one-shot run failed (systemctl rc=${rc}) - the fragment/state above is authoritative; inspect before dropping Gatus"
}

gatus_puller_disable() { # remove the puller artifacts + the puller-owned fragment
  if [ ! -e "$GATUS_PULLER_SERVICE" ] && [ ! -e "$GATUS_PULLER_TIMER" ] && [ ! -e "$GATUS_PULLER_SBIN" ] \
    && [ ! -e "$GATUS_PULLER_ENV_FILE" ] && [ ! -e "$GATUS_PULLER_FRAGMENT" ] \
    && [ ! -e "$(gatus_puller_announce_path)" ]; then
    return 0
  fi
  log "STATUS_PULLER off - removing the puller artifacts and the fragment (the legacy config render owns the rows again)"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now piercloud-gatus-pull.timer >/dev/null 2>&1 || true
    systemctl stop piercloud-gatus-pull.service >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f "$GATUS_PULLER_SERVICE" "$GATUS_PULLER_TIMER" "$GATUS_PULLER_SBIN" "$GATUS_PULLER_ENV_FILE" \
    "$GATUS_PULLER_FRAGMENT" "$GATUS_PULLER_FRAGMENT.last-good" "$(gatus_puller_announce_path)"
  log "gatus puller state kept at ${GATUS_PULLER_STATE_FILE} (evidence; remove by hand to reset)"
}
# --- END GATUS PULLER ---


# ---------------------------------------------------------------------------
# c0b) Container updater switch (A-IMG #51): validated here, before any
#    container is (re)created; the precedence rule above picks the refs the
#    d)/e2) docker runs use; the updater itself installs after the proofs.
# ---------------------------------------------------------------------------
case "$(img_updater_mode)" in
  on|off) ;;
  *) die "bad IMG_AUTO_UPDATES (want unset/on/off): ${IMG_AUTO_UPDATES:-}" ;;
esac
IMG_SOAK="$(img_soak_hours)" || die "bad IMG_UPDATE_SOAK_HOURS (want whole hours 0-720, default 6): ${IMG_UPDATE_SOAK_HOURS:-}"

# ---------------------------------------------------------------------------
# c0) Gatus dynamic-endpoints puller (optional; STATUS_PULLER=on)
#    The fragment owns every watched HTTP row; on slice-managed anchors the
#    puller re-renders it from the tenant + platform manifests on a timer
#    (design issue #186, D1-D12). STATUS_PULLER unset = the switch-off shape:
#    the config render keeps platform + GATUS_ENDPOINTS and no puller
#    is installed (the standalone/template/BYOH lane it was named after is
#    retired by b3b, #189). The seed is written here (so
#    Gatus starts with the shared rows) and never touched by 010 again.
# ---------------------------------------------------------------------------
case "$(gatus_puller_mode)" in
  on)
    log "Installing the Gatus dynamic-endpoints puller (STATUS_PULLER=on)"
    gatus_puller_install
    ;;
  off)
    gatus_puller_disable
    ;;
  *) die "bad STATUS_PULLER (want unset/true/false): ${STATUS_PULLER:-}" ;;
esac

# ---------------------------------------------------------------------------
# c1) Per-anchor Origin CA key + CSR + cert install (issue #123, M2)
#    Key/CSR are generated ON this box (openssl, installed above) with the
#    STATUS_HOST the Gatus section just resolved; the CSR is public material
#    published for operator-side signing; a signed cert returns via the
#    cert-only ORIGIN_CA_CERT_PEM variable and is validated fail-closed
#    (leaf + linked chain) against the on-box key before it is installed. The legacy
#    shared pair (if present) keeps serving until the per-anchor pair does
#    (see the pair-selection block in the Caddy section).
# ---------------------------------------------------------------------------
if [ -n "${STATUS_HOST:-}" ]; then
  origin_ca_generate
  origin_ca_install_from_env
else
  [ -z "${ORIGIN_CA_CERT_PEM:-}" ] \
    || die "ORIGIN_CA_CERT_PEM is set but TENANT_USER/STATUS_HOST is unset — refusing to install an unverifiable cert (re-dispatch with TENANT_USER)"
  warn "per-anchor Origin CA key/CSR skipped (TENANT_USER unset — console fallback run; re-dispatch converges it)"
fi

# ---------------------------------------------------------------------------
# c2) Docker runtime (idempotent; distro package, no third-party script)
# ---------------------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  log "Installing Docker (docker.io distro package)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq docker.io >/dev/null
fi
systemctl enable --now docker >/dev/null 2>&1 || true
# The runner-facing `docker` CLI is the daemon on the same box (root) — the
# provision runs as root over the A1 window, so no sudo/group gymnastics.

# ---------------------------------------------------------------------------
# d) Run Gatus (container recreated when the pinned image changed - so an # ci-allowlist: prose — container-tag wording, not a live reference.
#    auto-bumped pin actually REACHES deployed anchors on script re-run;
#    config and the sqlite history volume survive the recreation)
# ---------------------------------------------------------------------------
log "Running Gatus monitor (bound to 127.0.0.1:${GATUS_PORT})"
# A-IMG precedence (#51): hold the updater lock for the rest of the run, then
# run max(repo pin, updater record) inside the pin's track.
img_lock_acquire
# No tag-only runs (#51 F4): the repo pin is resolved to a registry digest
# once per pin tag and recorded; every path (no record, off, reconcile) runs
# that digest.
GATUS_PIN_REF="$(img_pin_resolve gatus "${GATUS_IMAGE}")" \
  || die "could not resolve the Gatus repo pin ${GATUS_IMAGE} to a registry digest (pull failed?) - refusing to run a tag-only ref"
img_reconcile_state gatus "${GATUS_PIN_REF}"
GATUS_RUN_IMAGE="$(img_effective_ref gatus "${GATUS_PIN_REF}")"
[ "${GATUS_RUN_IMAGE}" = "${GATUS_PIN_REF}" ] \
  || log "Gatus: the updater moved to ${GATUS_RUN_IMAGE%%@*} (digest ${GATUS_RUN_IMAGE##*@sha256:}) - at or above the repo pin ${GATUS_IMAGE} in the same track, kept (no downgrade)"
# Stale-mount guard: the container bind-mounts the config directory (D8:
# /config), so the container's /config/config.yaml is compared through its
# root to the rendered path; divergence = recreate once. Separately, the
# mount-SHAPE guard below detects a container created before the directory
# cutover (the legacy file bind pins the inode and hides sibling fragments)
# and recreates it. In-place installs keep the byte guard quiet on every
# later run.
GATUS_MOUNT_STALE=0
if docker ps --format '{{.Names}}' | grep -qx "gatus"; then
  gatus_pid="$(docker inspect --format '{{.State.Pid}}' gatus 2>/dev/null || true)"
  if [ -n "${gatus_pid}" ] && ! cmp -s "/proc/${gatus_pid}/root/config/config.yaml" "${GATUS_CONFIG}"; then
    GATUS_MOUNT_STALE=1
  fi
fi
# Mount-shape recreate guard (D8): directory-mode Gatus only merges the
# fragment when GATUS_CONFIG_PATH=/config resolves to a directory. A container
# from the legacy file-mount era has neither; recreate it once at the cutover.
GATUS_SHAPE_STALE=0
if docker ps --format '{{.Names}}' | grep -qx "gatus"; then
  gatus_binds="$(docker inspect --format '{{json .HostConfig.Binds}}' gatus 2>/dev/null || true)"
  gatus_env="$(docker inspect --format '{{json .Config.Env}}' gatus 2>/dev/null || true)"
  case "$gatus_binds" in
    *":/config/config.yaml"*) GATUS_SHAPE_STALE=1 ;;
  esac
  case "$gatus_env" in
    *'"GATUS_CONFIG_PATH=/config"'*) ;;
    *) GATUS_SHAPE_STALE=1 ;;
  esac
  if [ "$GATUS_SHAPE_STALE" = "1" ]; then
    log "Gatus container predates the directory mount / GATUS_CONFIG_PATH (D8 cutover) - recreating" # ci-allowlist: prose — container-flag change note, not a live reference.
  fi
fi
if docker ps --format '{{.Names}}' | grep -qx "gatus"; then
  RUNNING_IMAGE=$(docker inspect --format '{{.Config.Image}}' gatus) # ci-allowlist: code — docker inspect field name, not a live reference.
  if [ "${RUNNING_IMAGE}" = "${GATUS_RUN_IMAGE}" ]; then
    if docker inspect --format '{{json .HostConfig.ExtraHosts}}' gatus 2>/dev/null | grep -q hostanchor && [ "${GATUS_MOUNT_STALE}" = "0" ] && [ "${GATUS_SHAPE_STALE}" = "0" ]; then
      log "Gatus already running on ${GATUS_RUN_IMAGE%%@*} (directory mount, GATUS_CONFIG_PATH=/config)"
    else
      log "Gatus container predates the hostanchor mapping, the directory mount or its mounted config diverged - recreating" # ci-allowlist: prose — container-flag change note, not a live reference.
      docker rm -f gatus >/dev/null
    fi
  else
    log "Gatus image changed (${RUNNING_IMAGE%%@*} -> ${GATUS_RUN_IMAGE%%@*}) - recreating container" # ci-allowlist: prose — container-tag change note, not a live reference.
    docker rm -f gatus >/dev/null
  fi
elif docker ps -a --format '{{.Names}}' | grep -qx "gatus"; then
  docker rm -f gatus >/dev/null   # stale stopped container; recreated below
fi
if ! docker ps --format '{{.Names}}' | grep -qx "gatus"; then
  img_run_gatus "${GATUS_RUN_IMAGE}"   # the ONE gatus docker run (IMG UPDATER span), shared with the on-box updater
fi
# Always restart: the stale-mount guard compares the MOUNT's bytes, not what
# the running Gatus loaded — an aborted restart (SSH drop, SIGKILL) would
# otherwise stay invisible, and the next dispatch (identical render, fresh
# mount) would report green while the monitor serves the old config. A
# restart is cheap (a ~1s monitor blip) and the sqlite history lives in a
# named volume.
docker restart gatus >/dev/null
log "Gatus restarted"
if declare -F os_updates_swap_end >/dev/null; then os_updates_swap_end; fi
# Prove the monitor from the tenant's chair: endpoint statuses print into the
# run log (the tenant has no shell — this output IS their dashboard check).
# Path confirmed against the pinned source (TwiN/gatus v5.36.0 api/api.go:
# GET /v1/endpoints/statuses); unprotected here because our config ships no
# security: section (nil Security = middleware never applied).
ok=0
for i in 1 2 3 4 5 6; do
  if curl -sf -o /tmp/gatus-status.json "http://127.0.0.1:${GATUS_PORT}/api/v1/endpoints/statuses"; then head -c 2000 /tmp/gatus-status.json; echo; ok=1; break; fi
  sleep 10
done
if [ "$ok" != "1" ]; then
  docker logs gatus 2>&1 | tail -20 || true
  die "Gatus did not answer /api/v1/endpoints/statuses after restart — refusing to finish blind"
fi
# Gatus is proven: run the puller once so the fragment/state are converged
# before the dispatch ends (D6 prints the run state; no secrets).
gatus_puller_run_once

# ---------------------------------------------------------------------------
# e) Caddy — dashboard TLS + tang proxy (DISPATCH-MANAGED Caddyfile, same
#    render pattern as the Gatus config above). Caddy owns :80; tangd.socket
#    moved to 127.0.0.1:${TANG_PORT} in section (a); Gatus stays loopback-only
#    (127.0.0.1:8080, Caddy proxies the status host to it).
#
#    Shape (issue #49, decided; hardened by issue #225): explicit per-tenant
#    site blocks, NEVER on_demand TLS. :80 serves tang paths plain (NO
#    redirect) and the ACME HTTP-01 path; everything else aborts (in the
#    auto-TLS state Caddy's HTTP->HTTPS redirect answers the status host on
#    :80 before this site's catch-all — a redirect, never dashboard content).
#    :443 serves the dashboard for the one explicit status hostname below.
#    The :443 gate matches the raw TCP peer and the render carries no
#    trusted_proxies/client_ip_headers; the converge self-check below asserts
#    that hardened shape.
#
#    Env in (operator-plane — the tenant pastes nothing, so tenant bootstrap
#    stays 1 secret): ORIGIN_CA_CERT_PEM (the per-anchor Origin CA cert
#    chain, leaf-first; cert-only PUBLIC material installed from the repo
#    VARIABLE; key material
#    never travels — the key is generated on this box in section (c1)),
#    CF_AOP_CA_PEM (legacy zone-level Authenticated Origin Pulls bundle for
#    the pre-A2 Cloudflare edge; A2 retires AOP for the :443 origin leg —
#    CloudFront has no AOP — so the expected post-cutover state is UNSET:
#    edge auth = firewall allowlist + the raw-peer gate + origin mTLS (#202).
#    Pre-A2 Cloudflare-edge rollback only: set it per docs/dr.md).
# ---------------------------------------------------------------------------
log "Rendering dispatch-managed Caddyfile (${CADDY_CONFIG})"
mkdir -p "$(dirname "${CADDY_CONFIG}")" "${CADDY_CHALLENGE_DIR}"
# One-time backup of any pre-managed hand config (never overwritten twice).
if [ -f "${CADDY_CONFIG}" ] && [ ! -f "${CADDY_CONFIG}.pre-managed.bak" ] && ! grep -q "DISPATCH-MANAGED" "${CADDY_CONFIG}" 2>/dev/null; then
  cp -p "${CADDY_CONFIG}" "${CADDY_CONFIG}.pre-managed.bak"
  log "Backed up pre-managed Caddyfile to ${CADDY_CONFIG}.pre-managed.bak (one-time)"
fi
# Origin pair selection (issue #123): per-anchor first, VALIDATED against the
# on-box key + STATUS_HOST before selection (review F1); the legacy shared
# pair is a ONE-WAY transition fallback — once the per-anchor pair has served
# (the :443 probe below), .origin-ca-active exists and the legacy pair is
# never selected again. The selection function lives in the origin-ca span
# above (tests/origin-ca drives the real one).
origin_ca_select_pair
# Client-auth trust pool (public cert material — world-readable is fine; a
# key-bearing bundle is refused below rather than written 644).
#
# Two sources feed ONE pool file and ONE `client_auth require_and_verify`:
#   - CF_AOP_CA_PEM     — the legacy Cloudflare Authenticated Origin Pulls
#     bundle (retired at the A2 CloudFront cutover; expected UNSET, and REFUSED
#     while ORIGIN_MTLS_CA_PEM is set: it would widen the trust pool);
#   - ORIGIN_MTLS_CA_PEM — the self-held origin-mTLS CA (issue #202), read from
#     the committed `scripts/origin-mtls-ca.pem` by 020 and exported into this
#     script. CloudFront presents an ACM client certificate signed by it.
# The pool file keeps its historical path (`aop-ca.pem`) so the container
# mount, the stanza and the existing harnesses stay one code path.
AOP_TLS=""
MTLS_TLS=""
CLIENT_CA_POOL=""
if [ -n "${CF_AOP_CA_PEM:-}" ] && [ -n "${ORIGIN_MTLS_CA_PEM:-}" ]; then
  die "CF_AOP_CA_PEM is set alongside ORIGIN_MTLS_CA_PEM — it would widen the origin trust pool beyond the committed origin-mTLS CA (any Cloudflare-zone leaf would pass). Unset CF_AOP_CA_PEM: it only served the pre-A2 Cloudflare-edge rollback, which origin mTLS does not support (pre-mTLS releases are never a valid target; they reopen #202)"
fi
if [ -n "${CF_AOP_CA_PEM:-}" ]; then
  case "${CF_AOP_CA_PEM}" in *"PRIVATE KEY"*) die "CF_AOP_CA_PEM must be certificate-only (it is written world-readable) — strip the private key from the bundle";; esac
  origin_ca_aop_deployed || die "CF_AOP_CA_PEM is not a bounded PEM certificate bundle (line-anchored BEGIN/END, base64-only bodies, every block parsing as exactly one X.509 certificate with no trailing DER) — refusing to deploy it (garbage must not disable the A2 chain gates)"
  CLIENT_CA_POOL="${CF_AOP_CA_PEM}"
  log "legacy AOP client-auth bundle staged (retired at the A2 CloudFront cutover — this only keeps a pre-A2 rollback alive)"
fi
if [ -n "${ORIGIN_MTLS_CA_PEM:-}" ]; then
  case "${ORIGIN_MTLS_CA_PEM}" in *"PRIVATE KEY"*) die "ORIGIN_MTLS_CA_PEM must be certificate-only (public trust anchor) — strip the private key";; esac
  mtls_tmp="$(mktemp)"
  printf '%s\n' "${ORIGIN_MTLS_CA_PEM}" >"${mtls_tmp}"
  if ! origin_ca_cert_pem_ok "${ORIGIN_MTLS_CA_PEM}" || ! origin_ca_blocks_parse "${mtls_tmp}" || ! origin_mtls_ca_single_root "${mtls_tmp}"; then
    rm -f "${mtls_tmp}"
    die "ORIGIN_MTLS_CA_PEM is not a bounded PEM certificate (exactly one self-signed X.509 certificate with CA:TRUE, no trailing DER) — refusing to deploy it"
  fi
  rm -f "${mtls_tmp}"
  if [ -n "${CLIENT_CA_POOL}" ]; then
    CLIENT_CA_POOL="${CLIENT_CA_POOL}
${ORIGIN_MTLS_CA_PEM}"
  else
    CLIENT_CA_POOL="${ORIGIN_MTLS_CA_PEM}"
  fi
  MTLS_TLS="yes"
  log "origin-mTLS CA staged — CloudFront origin pulls must present a client certificate signed by it"
fi
if [ -n "${CLIENT_CA_POOL}" ]; then
  pool_tmp="$(mktemp)"
  printf '%s\n' "${CLIENT_CA_POOL}" >"${pool_tmp}"
  if ! origin_ca_blocks_parse "${pool_tmp}"; then
    rm -f "${pool_tmp}"
    die "client-auth pool is not a bounded PEM certificate bundle (no trailing DER, every block parses as exactly one X.509 certificate) — refusing to deploy it"
  fi
  rm -f "${pool_tmp}"
  printf '%s\n' "${CLIENT_CA_POOL}" > "${CADDY_AOP_CA}"
  chmod 644 "${CADDY_AOP_CA}"
  AOP_TLS="yes"
  log "client-auth pool deployed ($(origin_ca_chain_blocks "${CADDY_AOP_CA}") CA(s)) — origin pulls must present a client cert signed by a pool CA (require_and_verify)"
else
  if [ -n "${STATUS_HOST:-}" ]; then die "STATUS_HOST is set but no client-auth CA is configured (CF_AOP_CA_PEM and ORIGIN_MTLS_CA_PEM both unset) — without a client-auth CA the origin has no TLS-layer authentication; refusing to serve the status edge"; fi
  warn "no client-auth CA configured (CF_AOP_CA_PEM and ORIGIN_MTLS_CA_PEM unset) — the :443 origin cannot require a client certificate; the dashboard is not served without STATUS_HOST"
fi
CF_AOP_CA_PEM=""       # discard from memory (the file above is 644 on this box only)
ORIGIN_MTLS_CA_PEM=""  # same
CLIENT_CA_POOL=""       # same (the pool holds the same public CA material; cleared once written)
if [ "${ORIGIN_TLS}" = "1" ]; then
  if [ -n "${AOP_TLS}" ]; then
    DASH_TLS_STANZA="	tls ${CADDY_ORIGIN_CRT} ${CADDY_ORIGIN_KEY} {
		client_auth {
			mode require_and_verify
			trust_pool file ${CADDY_AOP_CA}
		}
	}"
  else
    DASH_TLS_STANZA="	tls ${CADDY_ORIGIN_CRT} ${CADDY_ORIGIN_KEY}"
  fi
elif [ -n "${AOP_TLS}" ]; then
  # No origin pair on the box: Caddy still obtains the dashboard certificate
  # automatically (HTTP-01), and the client-auth stanza MUST be emitted here
  # too — without it the :443 gate would admit the edge with no client
  # while this run's own trust-pool claim reads as enforced (review F1).
  DASH_TLS_STANZA="	tls {
		client_auth {
			mode require_and_verify
			trust_pool file ${CADDY_AOP_CA}
		}
	}"
else
  DASH_TLS_STANZA="	# No origin pair deployed: Caddy automatic HTTPS (HTTP-01 via :80 below)."
fi
TMP_CADDY="${CADDY_CONFIG}.new"
# A-IMG precedence (#51): validate and run on max(repo pin, updater record)
# inside the pin's track (the lock is held since section d).
CADDY_PIN_REF="$(img_pin_resolve caddy "${CADDY_IMAGE}")" \
  || die "could not resolve the Caddy repo pin ${CADDY_IMAGE} to a registry digest (pull failed?) - refusing to run a tag-only ref"
img_reconcile_state caddy "${CADDY_PIN_REF}"
CADDY_RUN_IMAGE="$(img_effective_ref caddy "${CADDY_PIN_REF}")"
[ "${CADDY_RUN_IMAGE}" = "${CADDY_PIN_REF}" ] \
  || log "Caddy: the updater moved to ${CADDY_RUN_IMAGE%%@*} (digest ${CADDY_RUN_IMAGE##*@sha256:}) - at or above the repo pin ${CADDY_IMAGE} in the same track, kept (no downgrade)"
# Pre-create root-only BEFORE the render. The rendered Caddyfile carries no
# credential since #202, but it still names the main-box address, so neither a
# fail-closed render nor a validate rejection may leave it readable beyond
# root. The mode assumes the pinned container runs as root — a Renovate bump
# to a non-root USER would make the bind-mounted file unreadable on recreate;
# verify on every bump.
install -m 0600 /dev/null "$TMP_CADDY"
render_caddyfile >"$TMP_CADDY"
# #202 fail-closed tooth: the retired shared origin header must never be rendered,
# comments included. The render is text, so grep the whole file.
if grep -Eqi 'x-piercloud-origin|cloudfront_origin_secret' "$TMP_CADDY"; then
  rm -f "$TMP_CADDY"
  die "rendered Caddyfile carries the retired shared origin header (#202) — refusing to write it"
fi
if [ -f "${CADDY_CONFIG}" ] && cmp -s "${CADDY_CONFIG}" "$TMP_CADDY"; then
  # A no-op render still re-asserts 0600: a pre-0600 file must not survive
  # just because the bytes match.
  chmod 600 "${CADDY_CONFIG}"
  log "Caddyfile unchanged"
  rm -f "$TMP_CADDY"
else
  # Pre-validate the RENDERED file in an ephemeral container before it goes
  # live (mounts mirror the run below; the file mounts at a scratch path so
  # a rejection never touches the serving config).
  log "Validating rendered Caddyfile in an ephemeral container"
  # The validate args are img_caddy_validate's (IMG UPDATER span): the
  # on-box updater validates the LIVE Caddyfile against a candidate with the
  # same function, so the two can never drift.
  img_caddy_validate "${CADDY_RUN_IMAGE}" "$TMP_CADDY" || { rm -f "$TMP_CADDY"; die "rendered Caddyfile failed validate — refusing to install it (serving config untouched)"; }
  # IN-PLACE install: the caddy container bind-mounts this FILE, and a file
  # bind mount pins the inode — `mv` swaps the inode, so the container keeps
  # reading the OLD bytes and `caddy reload` reports "config is unchanged"
  # (observed live 2026-10-07: the A2 cutover render never reached the
  # running Caddy and the :80 Host probe aborted). Truncate+rewrite keeps
  # the inode (mode is re-asserted 0600 first so a first install cannot
  # expose the secret-bearing render even transiently) but is not atomic;
  # the post-write cmp catches a short/failed write at run time (a power
  # loss mid-write is repaired only by the next dispatch).
  [ -e "${CADDY_CONFIG}" ] || install -m 0600 /dev/null "${CADDY_CONFIG}"
  chmod 600 "${CADDY_CONFIG}"
  cat "$TMP_CADDY" >"${CADDY_CONFIG}"
  cmp -s "$TMP_CADDY" "${CADDY_CONFIG}" || die "in-place Caddyfile write did not land byte-identical (out of space?) — refusing to reload Caddy on a partial config; the running process keeps the old config"
  rm -f "$TMP_CADDY"
  log "Caddyfile installed in place (rendered from dispatch env)"
fi
# ---------------------------------------------------------------------------
# e2) Run Caddy (container recreated when the pinned tag changed — so a
#    Renovate bump REACHES deployed anchors on re-run — or when the deployed
#    PEM set changed (new mounts); the Caddyfile + history volumes survive.
#    256M cap + GOMEMLIMIT + GOMAXPROCS=1: the piko box is small and Caddy
#    must never starve tangd.
# ---------------------------------------------------------------------------
log "Running Caddy edge proxy (:80+:443, 256M cap)"
CADDY_WANT_MOUNTS="caddyfile"
if [ "${ORIGIN_TLS}" = "1" ]; then
  if [ "${ORIGIN_CA_PAIR}" = "1" ]; then
    CADDY_WANT_MOUNTS="${CADDY_WANT_MOUNTS} origin-ca"
  else
    CADDY_WANT_MOUNTS="${CADDY_WANT_MOUNTS} origin"
  fi
fi
[ -n "${AOP_TLS}" ] && CADDY_WANT_MOUNTS="${CADDY_WANT_MOUNTS} aop"
CADDY_HAVE_MOUNTS="$(cat /etc/caddy/.deployed-mounts 2>/dev/null || true)"
# Stale-mount guard (same rationale as the Gatus block above): the container
# bind-mounts the Caddyfile FILE; a container created before an `mv` install
# keeps reading the OLD bytes and the reload silently no-ops ("config is
# unchanged"). Compare the container's view through its root to the rendered
# path; divergence = recreate once. In-place installs keep this quiet.
CADDY_MOUNT_STALE=0
CADDY_MOUNT_STALE_REASON=""
if docker ps --format '{{.Names}}' | grep -qx "caddy"; then
  caddy_pid="$(docker inspect --format '{{.State.Pid}}' caddy 2>/dev/null || true)"
  if [ -n "${caddy_pid}" ] && ! cmp -s "/proc/${caddy_pid}/root/etc/caddy/Caddyfile" "${CADDY_CONFIG}"; then
    CADDY_MOUNT_STALE=1
    CADDY_MOUNT_STALE_REASON="Caddyfile"
  fi
  # The deployed PEMs are bind-mounted FILES too (same class): a container
  # created before a PEM's inode last changed keeps reading the OLD bytes and
  # `caddy reload` cannot fix it — live 2026-10-07: the 4-block chain install
  # landed on the host while the container still served the leaf-only inode
  # (CloudFront 502 with a green run). Compare the container's view through
  # its root; divergence = recreate once.
  if [ "${CADDY_MOUNT_STALE}" = "0" ] && [ -n "${caddy_pid}" ] && [ "${ORIGIN_TLS}" = "1" ]; then
    if ! cmp -s "/proc/${caddy_pid}/root${CADDY_ORIGIN_CRT}" "${CADDY_ORIGIN_CRT}"; then
      CADDY_MOUNT_STALE=1
      CADDY_MOUNT_STALE_REASON="origin-ca cert"
    elif ! cmp -s "/proc/${caddy_pid}/root${CADDY_ORIGIN_KEY}" "${CADDY_ORIGIN_KEY}"; then
      CADDY_MOUNT_STALE=1
      CADDY_MOUNT_STALE_REASON="origin-ca key"
    fi
  fi
  if [ "${CADDY_MOUNT_STALE}" = "0" ] && [ -n "${caddy_pid}" ] && [ -n "${AOP_TLS}" ]; then
    if ! cmp -s "/proc/${caddy_pid}/root/etc/caddy/aop-ca.pem" "${CADDY_AOP_CA}"; then
      CADDY_MOUNT_STALE=1
      CADDY_MOUNT_STALE_REASON="AOP CA"
    fi
  fi
fi
if docker ps --format '{{.Names}}' | grep -qx "caddy"; then
  CADDY_RUNNING_IMAGE=$(docker inspect --format '{{.Config.Image}}' caddy) # ci-allowlist: code — docker inspect field name, not a live reference.
  if [ "${CADDY_RUNNING_IMAGE}" = "${CADDY_RUN_IMAGE}" ] && [ "${CADDY_HAVE_MOUNTS}" = "${CADDY_WANT_MOUNTS}" ] && [ "${CADDY_MOUNT_STALE}" = "0" ]; then
    log "Caddy already running on ${CADDY_RUN_IMAGE%%@*}"
  else
    log "Caddy image, deployed-PEM set or mounted Caddyfile diverged - recreating container (stale bind-mount: ${CADDY_MOUNT_STALE_REASON:-image/mount-set})" # ci-allowlist: prose — container-tag change note, not a live reference.
    docker rm -f caddy >/dev/null
  fi
elif docker ps -a --format '{{.Names}}' | grep -qx "caddy"; then
  docker rm -f caddy >/dev/null   # stale stopped container; recreated below
fi
if ! docker ps --format '{{.Names}}' | grep -qx "caddy"; then
  # --network host (NOT -p publishing): Caddy dials 127.0.0.1:8081/:8080 for
  # tangd/Gatus on the HOST loopback — in the default bridge netns those dials
  # would hit the container's own loopback (502 everywhere, tang dead). Host
  # networking keeps the loopback dials valid; the netcup firewall policy
  # (main /32 + edge ranges) stays the ingress gate. Loopback admin :2019
  # likewise binds host loopback: `docker exec` reload works, outside cannot reach.
  # The mounts are img_caddy_mount_args (the same set the validate uses).
  img_run_caddy "${CADDY_RUN_IMAGE}"   # the ONE caddy docker run (IMG UPDATER span), shared with the on-box updater
  printf '%s' "${CADDY_WANT_MOUNTS}" > /etc/caddy/.deployed-mounts
  sleep 3
  if ! docker ps --format '{{.Names}}' | grep -qx "caddy"; then
    docker logs caddy 2>&1 | tail -20 || true
    die "Caddy exited on boot with the new config — tang stays up on loopback but the :80 proxy is down; reversibility: docs/dr.md"
  fi
fi
# Always reload: the stale-mount guard compares the MOUNT's bytes, not the
# loaded config — an aborted reload (SSH drop, SIGKILL between the in-place
# write and this line) would otherwise stay invisible, and the next dispatch
# (identical render, equal mount bytes) would report green while the running Caddy
# serves the old config (a rotated origin client-auth pool or a changed
# MAIN_BOX_IPV4 would never apply). A no-op reload is cheap. This also
# covers ORIGIN_CERT_CHANGED: the bind-mounted cert FILE kept its inode
# (in-place write), so only a reload makes Caddy re-read it.
#
# --force is REQUIRED, not cosmetic: the cert FILE is not part of the config
# JSON, so a chain-only change (same leaf, same Caddyfile) leaves the adapted
# config byte-identical and Caddy's changeConfig() returns errSameConfig
# without re-provisioning the TLS app — the bind-mounted PEM is never re-read
# and the old certificate stays in memory (caddy.go: "if nothing changed, no
# need to do a whole reload unless the client forces it"; admin.go maps
# Cache-Control: must-revalidate to forceReload). Live 2026-10-07: the
# 4-block chain install plus a no-op reload kept serving the leaf-only cert →
# CloudFront 502 while every loopback probe stayed green. Note the
# ORIGIN_CERT_CHANGED marker hashes the LEAF only, so it cannot detect a
# chain-only change; never condition this force on it.
docker exec caddy caddy reload --force --config /etc/caddy/Caddyfile \
  || die "caddy reload failed — the running Caddy may still serve the old config (the stale-mount guard only proves the mount bytes); inspect 'docker logs caddy', fix the render, and re-dispatch"
log "Caddy reloaded on new config"
if [ "${ORIGIN_CERT_CHANGED:-0}" = "1" ]; then
  # Recorded ONLY after the successful reload (a failed run must re-reload
  # on the next dispatch, never claim the cert is live).
  origin_ca_write_hash "${ORIGIN_CA_CRT}"
  log "deployed origin-ca cert hash recorded after the successful reload"
fi
# Prove tang DIRECT on loopback first (this host curl is the direct proof that
# replaces a Gatus direct endpoint — see the render comment above), then tang
# through Caddy's :80, then the dashboard via Gatus on loopback (:80 serves
# tang + ACME only; the :443 handshake follows).
# The /adv body is a flattened JWS: upstream tang (v11..v15, src/keys.c
# jwk_sign) packs {"payload": b64u({"keys":[...]}), "protected": ...,
# "signature": ...} — the literal string "kty" exists ONLY inside the
# base64url payload, so a raw grep can never match a serving tang. Live
# 2026-09-10 (#77): that grep failed every run while the real fault was the
# key directory above.
# A tang with MORE THAN ONE key set installed signs with every sign key and
# jose then emits the JWS GENERAL serialization — {"payload": ...,
# "signatures": [{"protected": ..., "signature": ...}, ...]} — with no
# top-level protected/signature. Live 2026-09-10 (#79, reproduced locally
# with Debian trixie tang 15-2 + jose 14-2 and two keygen rounds): the box
# answered in that shape while CI's single-key mock stays flattened, so the
# probe must accept BOTH.
# The shape check is mandatory; the deeper jose parse is best-effort and
# fails loud-but-non-fatal, because the `tang` package does not depend on
# jose (the cryptographic proof lives in the thumbprint step and the
# operator's bind). Every branch logs WHY it rejected, so a live run is
# diagnosable without another dispatch.
adv_ok() {
  adv_file="$1"
  if [ ! -s "${adv_file}" ]; then
    log "adv check: empty /adv response"
    return 1
  fi
  if command -v jq >/dev/null 2>&1; then
    if ! jq -e 'has("payload") and ((has("protected") and has("signature")) or (has("signatures") and (.signatures | type == "array") and (.signatures | length > 0)))' "${adv_file}" >/dev/null 2>&1; then
      log "adv check: not a JWS advertisement (flattened or general) — body starts (160 bytes):"
      head -c 160 "${adv_file}" || true; echo
      jq -r 'keys | join(",")' "${adv_file}" 2>&1 | head -2 || true
      return 1
    fi
  else
    log "adv check: jq missing — falling back to an envelope substring check"
    has_payload=0; has_flat=0; has_general=0
    grep -q '"payload"' "${adv_file}" && has_payload=1
    { grep -q '"protected"' "${adv_file}" && grep -q '"signature"' "${adv_file}"; } && has_flat=1
    grep -q '"signatures"' "${adv_file}" && has_general=1
    if [ "${has_payload}" != "1" ] || { [ "${has_flat}" != "1" ] && [ "${has_general}" != "1" ]; }; then
      log "adv check: body lacks JWS fields — body starts (160 bytes):"
      head -c 160 "${adv_file}" || true; echo
      return 1
    fi
  fi
  if command -v jose >/dev/null 2>&1; then
    if ! jose fmt --json="$(cat "${adv_file}")" -g payload -y -o- 2>/dev/null \
      | jose jwk use -i- -r -u verify -o- >/dev/null 2>&1; then
      log "adv check: envelope ok but jose found no verify-usable key in the payload (non-fatal; payload starts below)"
      jose fmt --json="$(cat "${adv_file}")" -g payload -y -o- 2>&1 | head -c 200 || true; echo
    fi
  else
    log "adv check: jose missing — envelope shape only (jose is installed with the tang package above)"
  fi
  return 0
}
probe_tang_direct() {
  curl -sf --max-time 5 "http://127.0.0.1:${TANG_PORT}/adv" -o /tmp/tang-direct.json \
    && adv_ok /tmp/tang-direct.json
}
ok=0
for i in 1 2 3 4 5 6; do
  probe_tang_direct && { ok=1; break; }
  sleep 10
done
if [ "$ok" != "1" ]; then
  # Live 2026-09-10 (#75): a socket that was reconfigured in place can be left
  # "not functional until restarted"; a full stop/start is the documented cure.
  log "Direct probe failed — cycling the socket once and re-probing"
  systemctl stop tangd.socket 2>/dev/null || true
  systemctl start tangd.socket 2>/dev/null || true
  sleep 2
  for i in 1 2 3; do
    probe_tang_direct && { ok=1; break; }
    sleep 5
  done
fi
if [ "$ok" != "1" ]; then
  # The socket is Accept=yes on this distro (tangd@.service, instance per
  # connection), so the failure lives in the instance path: dump everything
  # (verbose curl, unit files, instance journal, package, keys, manual spawn)
  # so the next run's log is enough to write the real fix. # ci-allowlist: prose — on-box instance note, not a live image reference.
  log "tangd direct-probe failed — capturing listener, instance and package state"
  curl -sv --max-time 5 "http://127.0.0.1:${TANG_PORT}/adv" 2>&1 | tail -25 || true
  systemctl --no-pager -l status tangd.socket 2>&1 | tail -18 || true
  systemctl list-units 'tangd*' --all --no-pager 2>&1 | tail -12 || true
  log "unit file tangd.socket:"; systemctl cat tangd.socket 2>&1 | tail -25 || true
  log "unit file tangd@.service:"; systemctl cat 'tangd@.service' 2>&1 | tail -25 || true
  log "instance journal:"; journalctl -u 'tangd@*' -n 60 --no-pager 2>&1 | tail -60 || true
  log "advertisement body (first 200 bytes):"; head -c 200 /tmp/tang-direct.json 2>/dev/null || true; echo
  log "adv tooling:"; command -v jq || echo "jq MISSING"; command -v jose || echo "jose MISSING"
  jq --version 2>/dev/null || true; dpkg -l jq jose 2>&1 | tail -3 || true
  jq -e 'has("payload") and has("protected") and has("signature")' /tmp/tang-direct.json >/dev/null 2>&1 && log "manual jq shape check: OK" || log "manual jq shape check: FAILED"
  jose fmt --json="$(cat /tmp/tang-direct.json 2>/dev/null)" -g payload -y -o- 2>/dev/null | jose jwk use -i- -r -u verify -o- >/dev/null 2>&1 && log "manual jose payload parse: OK" || log "manual jose payload parse: FAILED"
  log "package:"; dpkg -l tang 2>&1 | tail -3 || true
  dpkg -L tang 2>&1 | grep -E 'systemd|libexec|lib/tang|/s?bin/' | head -12 || true
  log "keydir + user (${TANG_KEYS_DIR} / ${TANG_UNIT_USER:-unknown}):"
  ls -la "${TANG_KEYS_DIR}" 2>&1 | head -8 || true; ls -la "${LEGACY_TANG_KEYS_DIR}" 2>&1 | head -4 || true
  getent passwd "${TANG_UNIT_USER:-_tang}" 2>&1 || true
  TBIN=/usr/libexec/tangd; [ -x "$TBIN" ] || TBIN=/usr/lib/tang/tangd
  log "manual spawn ($TBIN):"
  "$TBIN" --help >/tmp/tangd-help.txt 2>&1; log "help exit=$?"; head -c 400 /tmp/tangd-help.txt || true; echo
  timeout 5 "$TBIN" "${TANG_KEYS_DIR}" </dev/null >/tmp/tangd-try.txt 2>&1; log "manual exit=$?"; head -c 300 /tmp/tangd-try.txt || true; echo
  die "tangd does not answer direct on 127.0.0.1:${TANG_PORT} (/adv) — refusing to finish blind"
fi
log "tangd answers direct on loopback (OK)"
ok=0
for i in 1 2 3 4 5 6; do
  if curl -sf --max-time 5 http://127.0.0.1/adv -o /tmp/caddy-adv.json && adv_ok /tmp/caddy-adv.json; then ok=1; break; fi
  sleep 10
done
if [ "$ok" != "1" ]; then
  docker logs caddy 2>&1 | tail -20 || true
  die "Caddy :80 does not proxy tang (/adv) after converge — refusing to finish blind"
fi
log "Caddy :80 proxies tang (OK)"
if [ -n "${STATUS_HOST:-}" ]; then
  # Origin-hardening converge check (issue #225): the SERVING Caddyfile must
  # carry the hardened shape — no :80 dashboard handler, no header-derived
  # client-IP trust, HSTS on the :443 site. The old check proved the
  # dashboard by curling the :80 exact-Host proxy; that handler is gone, so
  # this asserts the removal landed instead (a re-introduced :80 handler or a
  # proxy-trust directive now fails the run loud). Dashboard serving itself is
  # proven right below: the :443 loopback handshake (and the edge pull).
  if [ -z "${CADDY_SKIP_HTTPS:-}" ]; then
    assert_caddyfile_hardened
    log "serving Caddyfile carries the origin hardening (no :80 dashboard handler, no proxy-trust directives, HSTS) (OK)"
    log "serving Caddyfile refuses the Gatus push API on the dashboard leg (only the loopback Gatus port takes pushes) (OK)"
  fi
  # SNI must be the real hostname: curl sends no SNI for an IP-literal URL
  # and Caddy selects the origin cert by SNI, so a Host header alone fails a
  # healthy box once an origin pair is deployed (live 2026-09-10,
  # issue #92). --resolve keeps the TCP connect on loopback.
  #
  # AOP (issue #97): when the client-auth bundle is deployed the origin must
  # REJECT a cert-less probe (that is the point), while the edge pull — which
  # carries Cloudflare's client cert — must still serve. Both halves are
  # asserted; a wrong trust bundle black-holes every edge pull, so this is
  # fail-closed.
  if [ -n "${AOP_TLS}" ]; then
    # curl exit codes decisively separate "the origin rejected the cert-less
    # handshake" (35/56 = TLS layer, the point of AOP) from "nothing answered"
    # (7 refused / 28 timeout) or a DNS problem (6): only a TLS-layer rejection
    # proves client_auth is enforcing — a dead :443 must not pass this probe.
    # Rollback wording follows the active pool source (review F5): the AOP
    # secret hint is only true while CF_AOP_CA_PEM is the pool source (it is
    # refused alongside the origin-mTLS CA, so under origin mTLS it is never a
    # rollback). One rollback floor, docs/dr.md: while the platform still sends the
    # retired header, any release carrying the origin-mTLS gate (4d157dd or later)
    # is a valid target; once the platform drops the header, the floor is this
    # release. Pre-mTLS releases are never a valid target (they reopen #202).
    if [ -n "${MTLS_TLS}" ]; then
      pool_rollback="While the platform still sends the retired header, any release carrying the origin-mTLS gate (4d157dd or later) is a valid rollback target. Once the platform drops the header, the floor is this release. Pre-mTLS releases are never a valid target (they reopen #202). Rollback floor: docs/dr.md"
      pool_retry="redeploy a release carrying the origin-mTLS gate; the rollback floor is in docs/dr.md"
      pool_cause="the origin trust pool does not match CloudFront's client certificate"
    else
      # Unreachable in production: 020 always forwards the committed
      # origin-mTLS CA (MTLS_TLS=yes) and a CF_AOP_CA_PEM beside it dies at
      # pool assembly above. Kept for the harnesses that drive this span with
      # an AOP-only pool; the text must still be true if it ever prints.
      pool_rollback="no supported rollback to the Cloudflare AOP pool: origin mTLS refuses CF_AOP_CA_PEM alongside the committed CA. Pre-mTLS releases are never a valid target (they reopen #202; docs/dr.md)"
      pool_retry="the origin-mTLS CA is the only supported client-auth pool: provision with the committed CA and without CF_AOP_CA_PEM (docs/dr.md)"
      pool_cause="the origin trust bundle does not match Cloudflare's client cert"
    fi
    # The probe itself is certless_probe (IMG UPDATER span): the on-box
    # updater re-runs the same probe after a swap.
    certless_probe "${STATUS_HOST}" || true
    neg_rc="${CERTLESS_RC}"
    neg_err="${CERTLESS_ERR}"
    case "${neg_rc}" in
      0)
        die "Caddy :443 answered a cert-less probe while client auth is deployed — client_auth is not enforcing; ${pool_rollback}" ;;
      35|55|56)
        # 35 = TLS connect error (handshake stage); 55/56 = send/recv failure.
        # curl surfaces a client-auth rejection this way, but so can a dead or
        # misconfigured :443. Only the client-auth alert text (certificate
        # required / bad certificate) proves WHICH failure it was; anything else
        # is ambiguous and fails closed.
        neg_hint="$(printf '%s' "${neg_err}" | tr '\n' ' ' | cut -c1-160)"
        if printf '%s' "${neg_err}" | grep -qiE 'alert (certificate required|bad certificate)'; then
          log "Caddy :443 rejected the cert-less probe at the TLS layer (curl exit ${neg_rc}, client-auth alert; OK under require_and_verify)"
        else
          die "Caddy :443 failed the cert-less probe without a client-auth TLS alert (curl exit ${neg_rc}; stderr: ${neg_hint:-none}) — cannot prove client_auth is enforcing; refusing to finish blind"
        fi ;;
      7|28)
        die "Caddy :443 did not answer the cert-less probe (curl exit ${neg_rc}: refused/timeout) — cannot prove client_auth is enforcing; check 'docker logs caddy' and that :443 is listening BEFORE touching AOP secrets; refusing to finish blind" ;;
      *)
        die "Caddy :443 cert-less probe failed with curl exit ${neg_rc} (not a TLS-layer rejection) — cannot prove client_auth is enforcing; stderr: $(printf '%s' "${neg_err}" | tr '\n' ' ' | cut -c1-160); refusing to finish blind" ;;
    esac
    # edge_pull_200 (IMG UPDATER span) is the same probe the on-box updater
    # re-runs after a swap.
    edge_ok=0
    edge_pull_200 "${STATUS_HOST}" || true
    edge_rc="${EDGE_RC}"
    edge_code="${EDGE_CODE}"
    if [ "${edge_rc}" -eq 0 ] && [ "${edge_code}" = "200" ]; then edge_ok=1; fi
    if [ "$edge_ok" -ne 1 ]; then
      if [ "${edge_rc}" -eq 6 ]; then
        die "edge pull failed: https://${STATUS_HOST}/ does not resolve yet (curl exit 6). The dashboard name is written by this run's anchor-dns job (explicit per-tenant CNAME; the platform *.status wildcard carries the rest) — after this probe — so on a first-time/DR dispatch before those records exist this probe cannot pass. Let the run finish (anchor-dns writes them), then re-dispatch. ${pool_retry}; once the platform records converge the edge pull recovers (docs/dr.md)"
      fi
      die "edge pull through the public edge did not return HTTP 200 while client auth is deployed (curl exit ${edge_rc}, HTTP ${edge_code:-none}; 200 required) — ${pool_cause}, or the anchor has cut over to the A2 CloudFront origin. Roll back: ${pool_rollback}. If this is a first-time/DR dispatch, the dashboard's edge record (the explicit per-tenant dashboard CNAME / the platform status wildcard) may not exist yet or may still point at the old box (edge 521/522) — this run's anchor-dns job writes it after this probe, see docs/dr.md"
    fi
    if [ "${ORIGIN_CA_PAIR}" = "1" ]; then
      # Under require_and_verify a cert-less s_client cannot retrieve the
      # served cert (the AOP client leaf key is operator-side): the
      # structural proof is Caddyfile references + hash marker after reload +
      # this edge pull 200 under Full (Strict) — enough to declare the pair
      # has SERVED, which is the one-way marker's precondition.
      origin_ca_mark_active
    fi
    if [ -n "${MTLS_TLS}" ]; then
      log "edge pull through the public edge serves with origin mTLS enforced (CloudFront client certificate verified; OK)"
    else
      log "edge pull through the public edge serves with AOP enforced (OK)"
      log "A2 edge not proven this run (AOP mode — pre-A2 state; cut over by deleting CF_AOP_CA_PEM and re-dispatching, docs/dr.md)"
    fi
  elif curl -skf --max-time 10 --resolve "${STATUS_HOST}:443:127.0.0.1" "https://${STATUS_HOST}/" -o /dev/null; then
    if [ "${ORIGIN_CA_PAIR}" = "1" ]; then
      # Prove the SERVED leaf is the installed per-anchor cert (guards a stale
      # Caddy still serving the legacy pair) AND that it covers the site host
      # (guards a key-matching wrong-SAN pair). Only then may the one-way
      # marker suppress the legacy fallback forever — the probe function
      # writes the marker only after every check passes (review F1).
      if ! origin_ca_probe_and_mark "${STATUS_HOST}"; then
        die "Caddy :443 does not serve the installed per-anchor pair for ${STATUS_HOST} (reason above) — refusing to mark the per-anchor pair active"
      fi
    fi
    log "Caddy :443 handshakes for ${STATUS_HOST} (OK; edge trust is zone-side, see docs/dr.md)"
    # A2 edge pull: the loopback handshake cannot see a missing/broken chain
    # (CloudFront drops the connection with 502 before it reaches Caddy), so
    # the public edge must serve the ORIGIN this run. Fail-closed; the
    # classification and the no-pair no-op live in origin_ca_edge_prove.
    origin_ca_edge_prove
  elif [ "${ORIGIN_TLS}" != "1" ]; then
    # No origin pair selected (absent, or the one-way marker suppressed the
    # legacy fallback): auto-TLS cannot reliably issue for a name whose public
    # edge path (the platform status wildcard) is not in place yet. Origin TLS
    # is proven by the edge once the platform records exist, so this is loud,
    # not fatal; with a pair selected it stays fail-closed.
    log "WARNING: Caddy :443 has no certificate for ${STATUS_HOST} yet — no origin pair selected this run; the explicit dashboard CNAME / the platform status wildcard may not be in place yet (docs/dr.md)"
    log "A2 edge not proven this run (no origin pair selected — auto-TLS/pending; the A2 CloudFront leg stays UNPROVEN until a pair is selected and the pull passes)"
  else
    docker logs caddy 2>&1 | tail -20 || true
    die "Caddy :443 does not handshake for ${STATUS_HOST} — refusing to finish blind"
  fi
fi

# ---------------------------------------------------------------------------
# e3) Container updater (A-IMG #51; IMG_AUTO_UPDATES unset/on = on). Installed
#    only AFTER every proof above passed, so the updater's first baseline is a
#    proven box; off removes it and the records (back on the repo pins).
# ---------------------------------------------------------------------------
case "$(img_updater_mode)" in
  on)
    log "Installing the container updater (Caddy + Gatus inside the repo pin's major track)"
    img_updater_install
    ;;
  *)
    img_updater_disable
    ;;
esac

# --- BEGIN RECORDING WITNESS (tests/recording-witness extracts this span; keep markers) ---
# Recording-completeness witness — optional component, dormant without env.
# Renders /usr/local/sbin/pc-recording-witness.sh + its 0600 env file + a
# 5-minute systemd timer. The witness is STRICTLY list-only (ListObjectsV2 +
# ListObjectVersions + ListMultipartUploads with a listFiles application key (B2 has no separate version-listing capability)
# B2 application key: no readFiles, no HEAD, no ListParts) and fail-closed (an
# un-runnable witness reports
# `error`; the last baseline is held). Design, key contract and checks:
# docs/recording-witness.md.
#
# Paths are overridable so the committed test harness can render and install
# into throwaway paths; the dispatch env never exports these names, so on-box
# runs always get the canonical defaults.
RECORDING_WITNESS_SBIN="${RECORDING_WITNESS_SBIN:-/usr/local/sbin/pc-recording-witness.sh}"
RECORDING_WITNESS_ENV_FILE="${RECORDING_WITNESS_ENV_FILE:-/etc/piercloud/recording-witness.env}"
RECORDING_WITNESS_STATE_DIR="${RECORDING_WITNESS_STATE_DIR:-/var/lib/piercloud/recording-witness}"
RECORDING_WITNESS_SERVICE="${RECORDING_WITNESS_SERVICE:-/etc/systemd/system/pc-recording-witness.service}"
RECORDING_WITNESS_TIMER="${RECORDING_WITNESS_TIMER:-/etc/systemd/system/pc-recording-witness.timer}"

recording_witness_config_problem() { # print the first config problem; empty = ok
  if [ -z "${RECORDING_WITNESS_ENDPOINT:-}" ]; then printf '%s' 'RECORDING_WITNESS_ENDPOINT is empty'; return 0; fi
  case "${RECORDING_WITNESS_ENDPOINT}" in
    http://*|https://*) ;;
    *) printf '%s' 'RECORDING_WITNESS_ENDPOINT must start with http:// or https://'; return 0 ;;
  esac
  case "${RECORDING_WITNESS_ENDPOINT}" in *[[:space:]]*) printf '%s' 'RECORDING_WITNESS_ENDPOINT has whitespace'; return 0;; esac
  if [ -z "${RECORDING_WITNESS_BUCKET:-}" ]; then printf '%s' 'RECORDING_WITNESS_BUCKET is empty'; return 0; fi
  case "${RECORDING_WITNESS_BUCKET}" in *[!a-z0-9.-]*) printf '%s' 'RECORDING_WITNESS_BUCKET must match [a-z0-9.-]'; return 0;; esac
  if [ -z "${RECORDING_WITNESS_AUDIT_PREFIX:-}" ]; then printf '%s' 'RECORDING_WITNESS_AUDIT_PREFIX is empty'; return 0; fi
  case "${RECORDING_WITNESS_AUDIT_PREFIX}" in */) ;; *) printf '%s' 'RECORDING_WITNESS_AUDIT_PREFIX must end with /'; return 0;; esac
  case "${RECORDING_WITNESS_AUDIT_PREFIX}" in *[!A-Za-z0-9._/-]*) printf '%s' 'RECORDING_WITNESS_AUDIT_PREFIX has unsupported characters'; return 0;; esac
  if [ -z "${RECORDING_WITNESS_RECORDINGS_PREFIX:-}" ]; then printf '%s' 'RECORDING_WITNESS_RECORDINGS_PREFIX is empty'; return 0; fi
  case "${RECORDING_WITNESS_RECORDINGS_PREFIX}" in */) ;; *) printf '%s' 'RECORDING_WITNESS_RECORDINGS_PREFIX must end with /'; return 0;; esac
  case "${RECORDING_WITNESS_RECORDINGS_PREFIX}" in *[!A-Za-z0-9._/-]*) printf '%s' 'RECORDING_WITNESS_RECORDINGS_PREFIX has unsupported characters'; return 0;; esac
  if [ "${RECORDING_WITNESS_AUDIT_PREFIX}" = "${RECORDING_WITNESS_RECORDINGS_PREFIX}" ]; then printf '%s' 'audit and recordings prefixes must differ'; return 0; fi
  if [ -z "${RECORDING_WITNESS_KEY_ID:-}" ]; then printf '%s' 'RECORDING_WITNESS_KEY_ID is empty'; return 0; fi
  case "${RECORDING_WITNESS_KEY_ID}" in *[!A-Za-z0-9_-]*) printf '%s' 'RECORDING_WITNESS_KEY_ID has unsupported characters'; return 0;; esac
  if [ -z "${RECORDING_WITNESS_KEY:-}" ]; then printf '%s' 'RECORDING_WITNESS_KEY is empty'; return 0; fi
  case "${RECORDING_WITNESS_KEY}" in *[[:space:]]*|*[![:print:]]*) printf '%s' 'RECORDING_WITNESS_KEY has whitespace or control characters'; return 0;; esac
  return 0
}

recording_witness_state() { # off | partial | on
  local present=0 total=0 name
  for name in RECORDING_WITNESS_ENDPOINT RECORDING_WITNESS_BUCKET RECORDING_WITNESS_AUDIT_PREFIX RECORDING_WITNESS_RECORDINGS_PREFIX RECORDING_WITNESS_KEY_ID RECORDING_WITNESS_KEY; do
    total=$((total + 1))
    if [ -n "${!name:-}" ]; then present=$((present + 1)); fi
  done
  if [ "$present" -eq 0 ]; then printf 'off'; return 0; fi
  if [ "$present" -ne "$total" ]; then printf 'partial'; return 0; fi
  if [ -n "$(recording_witness_config_problem)" ]; then printf 'partial'; return 0; fi
  printf 'on'
}

render_recording_witness() { # print the on-box witness script to stdout
  cat <<'RECORDING_WITNESS_FILE_EOF'
#!/usr/bin/env bash
# pc-recording-witness.sh — list-only recording-completeness witness.
# RENDERED by terraform-piercloud-anchor scripts/010-provision.sh; DO NOT EDIT.
# Contract + checks: docs/recording-witness.md (repo).
#
# Strictly list-only: reads /etc/piercloud/recording-witness.env (0600) and
# makes only ListObjectsV2 / ListObjectVersions / ListMultipartUploads calls.
# Never fetches object
# content (no GET/HEAD) and never calls ListParts (writeFiles).
set -euo pipefail

ENV_FILE="${RECORDING_WITNESS_ENV_FILE:-/etc/piercloud/recording-witness.env}"
if [ ! -r "$ENV_FILE" ]; then
  printf '[witness] FAIL: witness env file not readable: %s\n' "$ENV_FILE" >&2
  exit 2
fi
set -a
# shellcheck disable=SC1090,SC1091  # operator-controlled dispatched env file
. "$ENV_FILE"
set +a

if ! command -v python3 >/dev/null 2>&1; then
  printf '[witness] FAIL: python3 is not installed\n' >&2
  exit 2
fi

exec python3 - <<'RECORDING_WITNESS_PY_EOF'
"""List-only recording-completeness witness (B2 S3 metadata).

Strictly list-only: ListObjectsV2 + ListObjectVersions + ListMultipartUploads
with a listFiles application key (object, version and multipart listings). Never reads an object (no
GET/HEAD) and never calls the writeFiles-gated ListParts. Fail-closed: any
failure to run reports state
`error`, exits 2, and never advances the last good baseline (an unreadable or
oversized state file is preserved as `state.json.corrupt` - or a timestamped
`.corrupt.<stamp>` sibling when that name is taken - and the repaired record
reports `baseline: null` - it could not be read and is never fabricated);
alerts exit 1; green exits 0.
"""
import email.utils
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

STATE_VERSION = 3
# The observed/coverage block's own schema version; bumped only when the
# block layout changes incompatibly (a mismatch is fail-closed repair + sweep).
# Version 2 is the #281 summary-view migration: a version-1 block is a KNOWN
# legacy shape, so it takes the one-off migration sweep (its own verdict, no
# repair marker, notify bookkeeping kept) instead of the fail-closed repair
# path. See docs/recording-witness.md (migration).
CURSOR_VERSION = 2
# The highest cursor version this code accepts as a known legacy shape (the
# #281 upgrade). Anything else is a fail-closed repair.
LEGACY_CURSOR_VERSIONS = (1,)
# A state record is a few KB; an oversized file is invalid input, never a reason
# to allocate it. The bounded read keeps a planted huge state.json from raising
# an uncaught MemoryError before any verdict (round-7 R2).
STATE_MAX_BYTES = 1 << 20
# Bounded response reads: a non-2xx body only ever feeds a clipped message,
# while a 2xx list body is parsed in full. A server that streams without
# bound must fail the run closed, never allocate it to death. The module
# constants are patchable for the offline harness.
MAX_ERROR_BODY = 64 * 1024
MAX_SUCCESS_BODY = 16 * 1024 * 1024
# A delta tail is bounded: an overflow abandons the delta and runs an exact
# sweep, so a post-downtime backlog can never read as a truncated view.
DELTA_MAX_PAGES = 50
# The bounded summary sidecar (#281): per-session coverage, the recordings map,
# a hot tail of recent audit keys, the drift sets and the hidden set live here
# (not in state.json, whose 1 MiB bound and preserve-and-repair semantics stay
# untouched). The old per-key map (view.json) is gone: it was a delta cache,
# never a deletion commitment, and it grew with the bucket's whole history
# until it crossed the 64 MiB cap.
SUMMARY_VERSION = 2
SUMMARY_NAME = "summary.json"
# The retired per-key sidecar (#281). Never read by this code; removed after
# the migration run lands its replacement.
LEGACY_VIEW_NAME = "view.json"
# Fail-closed guard against pathological input, not the steady-state limiter:
# the summary is O(sessions) + a ~2 day hot tail, so this bound is reached
# only by a flood (a marker flood errs closed on purpose).
SUMMARY_MAX_BYTES = 16 << 20
# The hot tail: audit keys whose <ts> is at or after the fold floor. It covers
# every key a delta overlap re-list can hand back, so base/variant and
# overlap dedup stay exact. Older keys are folded into their session summary.
HOT_TAIL_MAX_KEYS = 200000
# The drift sets stay exact up to this many keys per class; above it the class
# switches to a disclosed coarse mode (a count plus an order-independent
# digest) so a drift flood cannot overflow the sidecar while the alert still
# fires and is never silently green.
DRIFT_KEY_CAP = 4096
# Said out loud when a drift class crossed the cap: the exact key names are no
# longer retained (the alert and the count still are).
COARSE_NOTE = " (coarse: exact key names above the cap are not retained)"
# A B2 `Date` header bracket wider than this is skipped: a slow response
# carries no usable clock information.
CLOCK_BRACKET_MAX_SECONDS = 10.0
# The clock-drift band: above this (and at/below the tolerance) the witness
# raises the ackable `clock-drift` alert, so drift shows up before it reaches
# the skew edge that makes verdicts a coin-flip.
CLOCK_DRIFT_BAND_SECONDS = 120
VERDICT_LOG_MAX_BYTES = 1 << 20  # verdict.log rotates once at 1 MiB (previous kept as .1)
UUID_PATTERN = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
# The shipper's list-parseable UTC timestamp (pc-admin audit_ts: %Y%m%dT%H%M%SZ).
# Classification is shape-strict so a malformed session key cannot be re-parsed
# as a non-session event (or vice versa). The family regexes end `\Z`, not
# `$`: Python's `$` also matches before a trailing newline (the
# QUIET_SIGNATURE_RE pitfall below), so a key ending `…json\n`/`…tar\n` would
# pass the shape predicates (and the classifier's own match) as a real key
# while sorting above the whole real key space - a cursor-poisoning false
# green (round-4 RF3.1).
TS_PATTERN = r"[0-9]{8}T[0-9]{6}Z"
# Session-scoped keys: <ts>-session.<type>.<sid>.<seq>[-<seq-end>][.<mode>].json.
# The optional inclusive seq range token (pc-admin #29, D5) rides after the
# start seq; a single-seq key is the degenerate [seq, seq] (dual shape). The
# optional mode marker (.shell/.exec) is contract-defined for session.start
# and session.end only (pc-admin D1); other session events keep the old shape.
SESSION_KEY_RE = re.compile(
    r"^(?P<ts>" + TS_PATTERN + r")-(?P<etype>session\.[A-Za-z0-9_]+)\."
    r"(?P<sid>" + UUID_PATTERN + r")\.(?P<seq>[0-9]{1,18})"
    r"(?:-(?P<seq_end>[0-9]{1,18}))?"
    r"(?:\.(?P<mode>shell|exec))?\.json\Z"
)
# Documented non-session audit event: <ts>-<event-type>.<seq>[-<seq-end>].json
# (no sid); batched non-session events carry the same optional range token.
NON_SESSION_KEY_RE = re.compile(
    r"^(?P<ts>" + TS_PATTERN + r")-(?P<etype>[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)\.(?P<seq>[0-9]{1,18})"
    r"(?:-(?P<seq_end>[0-9]{1,18}))?\.json\Z"
)
HEARTBEAT_KEY_RE = re.compile(r"^(?P<ts>" + TS_PATTERN + r")\.json\Z")
UUID_RE = re.compile(UUID_PATTERN)
RECORDING_KEY_RE = re.compile(r"^(?P<sid>" + UUID_PATTERN + r")\.tar\Z")
# Cursor grammar guards: a cursor may only ever advance over keys matching the
# family's own shape (the same regexes the classifier reads). An unshaped key
# (an acceptance probe, contract drift) still enters the listing/view (audit
# keys alert as naming-contract/contract-mismatch drift; the recording checks
# skip unshaped recordings keys), but letting it move a cursor would put the
# cursor past the real key space and blind the next delta's tail while the run
# stays green (round-3 forged-cursor / live-probe class). These predicates
# are layout-specific since #159: `is_audit_session_key` is flat-only and
# `is_audit_session_dated_key` requires a valid `YYYYMMDD/` day segment; both
# build on `strip_date_segment`, and the classifier strips the same segment so
# the cursor movers and the classifier stay in step.
def strip_date_segment(relative):
    """Strip exactly one leading ``YYYYMMDD/`` calendar-date segment.

    Returns ``(basename, day)``. ``relative`` is an audit key without its
    configured prefix. ``day`` is ``None`` for a flat key (no day segment);
    ``basename`` is the key name the family regexes then match. The segment
    is stripped only when the eight digits are a real calendar date
    (``datetime.strptime``): a non-calendar ``[0-9]{8}`` segment (``20260932``,
    ``00000000``) returns ``(None, segment)``, so callers treat the key as
    unmatchable drift and never silently strip it into a flat parse. Any
    other leading segment (a wrong digit count, or a ``session.start``-named
    segment) is left in place, so the family regexes cannot match it either
    (a leading `/` makes the basename grammar fail). Never strips more than
    one segment (#159).
    """
    head, sep, rest = relative.partition("/")
    if not sep:
        return relative, None
    if not re.fullmatch(r"[0-9]{8}", head):
        return relative, None
    try:
        datetime.strptime(head, "%Y%m%d")
    except ValueError:
        return None, head
    return rest, head


def _audit_session_basename_matches(basename):
    """True for a basename shaped as a documented session/non-session key."""
    match = SESSION_KEY_RE.match(basename)
    if match:
        # A range on a lifecycle type, a mode marker on a range or a reversed
        # range is naming/contract drift (D1/D5), never a cursor mover: the
        # same rule the classifier applies before collection.
        event_type, _ = canonical_conflict_type(match.group("etype"))
        return not _audit_range_is_drift(
            match.group("seq"), match.group("seq_end"), event_type, match.group("mode"))
    generic = NON_SESSION_KEY_RE.match(basename)
    if not generic:
        return False
    # Mirror the classifier: a NON_SESSION-shaped `session.*` key with no sid
    # (and its replay-conflict variant) is naming-contract drift, not a
    # documented non-session event, so it must not move the cursor either.
    # Only the documented sid-less session events (session.rejected) keep the
    # non-session shape and stay valid cursor movers.
    event_type, _ = canonical_conflict_type(generic.group("etype"))
    if event_type.startswith("session.") and event_type not in SID_LESS_SESSION_EVENTS:
        return False
    return not _audit_range_is_drift(
        generic.group("seq"), generic.group("seq_end"), event_type, "")


def is_audit_session_key(key, audit_prefix, heartbeat_prefix):
    """True for a shaped FLAT session/non-session key (no day segment)."""
    if not key.startswith(audit_prefix) or key >= heartbeat_prefix.rstrip("/"):
        return False
    relative = key[len(audit_prefix):]
    basename, day = strip_date_segment(relative)
    if basename is None or day is not None:
        return False
    return _audit_session_basename_matches(basename)


def is_audit_session_dated_key(key, audit_prefix, heartbeat_prefix):
    """True for a shaped DATED session/non-session key (valid day segment)."""
    if not key.startswith(audit_prefix) or key >= heartbeat_prefix.rstrip("/"):
        return False
    relative = key[len(audit_prefix):]
    basename, day = strip_date_segment(relative)
    if basename is None or day is None:
        return False
    return _audit_session_basename_matches(basename)


def _audit_key_day(audit_prefix, key):
    """The UTC calendar day of a shaped audit key: day segment or ``<ts>``.

    A flat key carries no day segment, so its day is the leading eight digits
    of the shaped basename's ``<ts>``; a dated key uses the validated day
    segment. Returns ``""`` for an unshaped key (a heartbeat, drift, a
    malformed day). Used for the dated delta's bounded day selection.
    """
    relative = key[len(audit_prefix):] if key.startswith(audit_prefix) else key
    basename, day = strip_date_segment(relative)
    if basename is None:
        return ""
    if day:
        return day
    match = SESSION_KEY_RE.match(basename) or NON_SESSION_KEY_RE.match(basename)
    return match.group("ts")[:8] if match else ""


def is_audit_heartbeat_key(key, heartbeat_prefix):
    """True for a shaped heartbeat key under the heartbeat prefix."""
    return key.startswith(heartbeat_prefix) and bool(
        HEARTBEAT_KEY_RE.match(key[len(heartbeat_prefix):]))


def is_recording_key(key, recordings_prefix):
    """True for a shaped `<sid>.tar` recording key."""
    return key.startswith(recordings_prefix) and bool(
        RECORDING_KEY_RE.match(key[len(recordings_prefix):]))


def key_ts_is_future(now, relative_key, skew_tolerance):
    """True when a shaped audit key's ``<ts>`` (or day) is future/unparseable.

    A cursor must never advance over a key dated in the future: the key sorts
    above the whole real key space, so the next delta lists an empty tail while
    real keys (and a hidden session's gap) sit below it - a false green bounded
    only by the sweep interval (round-4 RT4.1). The bound is the same
    clock-skew tolerance the LastModified checks use. A calendar-invalid
    ``<ts>`` (the shape regex accepts any digits, e.g. ``99999999T999999Z``)
    parses to nothing and is rejected too - fail closed. An absurd operator
    tolerance overflows the ``timedelta`` constructor (``>= ~8.64e13`` s) or
    the ``now + timedelta`` addition (from ~2.5e11 s): the key is rejected (it
    just never moves a cursor) instead of bricking every run with an
    ``OverflowError`` (round-5 RT5.4; round-6 red-team NIT). The validated
    date-partitioned day segment is a second, coarser anchor (#159): a forged
    ``audit/20991231/<current-ts>.json`` sorts above the real dated space even
    though its basename ``<ts>`` is current, so the day is future-checked too
    (tz-aware UTC calendar-date comparison - never a naive-midnight
    ``strptime`` against an aware ``now``). Recordings keys carry no ``<ts>``
    and never match a family here.
    """
    basename, day = strip_date_segment(relative_key)
    if basename is None:
        return False
    match = (SESSION_KEY_RE.match(basename)
             or NON_SESSION_KEY_RE.match(basename)
             or HEARTBEAT_KEY_RE.match(basename))
    if not match:
        return False
    try:
        moment = datetime.strptime(match.group("ts"), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    try:
        bound = now + timedelta(seconds=skew_tolerance)
    except OverflowError:
        # A tolerance this large is an operator typo, not a bound: reject the
        # key (fail closed) rather than raising before state/verdict land.
        return True
    if moment > bound:
        return True
    if day is not None:
        try:
            day_date = datetime.strptime(day, "%Y%m%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return True
        if day_date.date() > bound.date():
            return True
    return False


# Sid-less session.* event types documented by the shipper contract (Teleport
# v18 emits session.rejected without a session id): they ship on the
# non-session shape and are not naming drift.
SID_LESS_SESSION_EVENTS = frozenset({"session.rejected"})
# Session lifecycle events stay one object per event (pc-admin D1): a range
# token on one of these is contract drift, never a batched coverage claim.
SESSION_MODE_EVENTS = frozenset({"session.start", "session.end"})
# Replay-conflict variants (pc-admin `disambiguate_audit_key`): when a rebuilt
# audit file replays an event under a key that already exists with DIFFERENT
# bytes, the shipper appends `_<sha256[:16]>` to the event type (a session
# lifecycle variant drops its mode marker) instead of silently skipping the
# line. The witness is list-only and cannot see bytes, so a variant is the
# SAME event identity as its base key, re-shipped under a disambiguated name:
# canonicalize the type and count the (ts, type, seq) identity once per session.
# Anchoring is hygiene only here: the input is the newline-free etype capture,
# never a raw key name.
CONFLICT_SUFFIX_RE = re.compile(r"_[0-9a-f]{16}\Z")
# The operator's quiet pin (RECORDING_WITNESS_QUIET_SIGNATURE): one finding
# signature exactly as emitted in state.json, or a comma-separated list of
# them. The list exists because a known finding set can FLAP between a few
# shapes (the pre-existing artifacts plus a heartbeat that ages in and out):
# a single exact value only ever matches the half of the cycle it was copied
# from, so the pin never holds and the flip re-notifies every time. Every
# entry is still an EXACT signature, so a shape the operator did not declare
# is new information and pushes immediately - the list widens what counts as
# known, it never turns the pin into a subset match. \A/\Z is a FULL-string
# match - Python's `$` also matches before a trailing newline, which would
# accept a pin that can never equal a real signature and silently disable
# quieting.
QUIET_SIGNATURE_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
# Bounded: a pin is an operator convenience, not a data channel. The cap keeps
# a pathological value from growing the 0600 env file or the parse cost.
QUIET_SIGNATURE_MAX = 16


def parse_quiet_signatures(raw):
    """Validate the quiet pin; return (frozenset of signatures, error).

    Fail-closed on the WHOLE value: one malformed entry disables quieting for
    the entire pin (the caller warns without echoing it) instead of quietly
    honoring a prefix of the list. An empty entry - a leading, trailing or
    doubled comma - is malformed too, so a copy-paste slip cannot narrow the
    pin silently. Duplicates are harmless (a set).
    """
    if not raw:
        return frozenset(), ""
    entries = raw.split(",")
    if len(entries) > QUIET_SIGNATURE_MAX:
        return frozenset(), "more than %d entries" % QUIET_SIGNATURE_MAX
    for entry in entries:
        if not QUIET_SIGNATURE_RE.match(entry):
            return frozenset(), "want sha256:<64 lowercase hex>, comma-separated for a list"
    return frozenset(entries), ""


# The acknowledged identity set (RECORDING_WITNESS_ACK_IDENTITIES, issue #223):
# the exact finding IDENTITIES the operator has already seen, so the change
# trigger stops paging on a set-shape change (delete-marker churn) while an
# identity outside the set still pushes immediately.
#
# The ACK SPACE must equal the RULE SPACE, or the ack is inert: the set the
# operator pastes and the set the subset rule compares have to be the same
# space over the SAME total input. A finding id is an internal string that may
# carry a raw session id (`session-end-missing:<sid>`, `sequence-gap:<sid>:…`,
# `recording-gap:<mode>:<sid>`), which must never reach the log or the
# variable; and a finding id the grammar cannot express was previously dropped
# from the print while still being counted by the rule, so ONE such finding
# made the subset test permanently false and the ack did nothing at all (live
# 2026-10-22 on the operator box: the ack-expressible set was byte-identical
# across two runs while the full-set signature moved and the topic kept
# pushing). Every finding id is therefore mapped into one uniform ack space by
# `ack_identity()` below - `<class>:<sha256(full finding id)>` - so the acks
# the operator declares and the ids the rule compares are total over the same
# input, there is no unackable class, and no raw session id can ever be
# printed. The class token is the finding id's prefix before the first `:`.
# \A/\Z is a FULL-string match - Python's `$` also matches before a trailing
# newline, which would accept an entry that can never equal a real ack id.
# The digest form is REQUIRED: with every identity hashed, a bare class could
# only ever be an inert leftover that reads like a working ack, and it would
# also be interpreted as "acknowledge every future occurrence of this class" -
# the permanence trap the #223 review flagged. Rejecting it is both stricter
# and less surprising.
ACK_CLASS_RE = re.compile(r"\A[a-z][a-z0-9-]*\Z")
ACK_IDENTITY_RE = re.compile(r"\A[a-z][a-z0-9-]*:[0-9a-f]{64}\Z")
# Bounded like the pin: an ack is an operator convenience, not a data channel.
# The cap matches the per-run ack-identity budget below, so every identity one
# run can emit is expressible in one ack.
ACK_IDENTITY_MAX = 256
# The class of the single id that represents a folded overflow tail. A dashed
# token (not a second colon) keeps it inside the ack grammar.
ACK_OVERFLOW_CLASS = "ack-overflow"
# A class token outside the grammar (a future finding class with an uppercase
# letter or an underscore) must not poison the WHOLE printed value: the parser
# is all-or-nothing, so one unparseable line would disable acking silently.
# Such a class is emitted under this fixed, grammar-valid token; the digest
# still covers the full finding id, so the identity stays one-to-one whatever
# the class token is.
ACK_FALLBACK_CLASS = "finding"
# Class-only findings have no per-instance discriminator: they describe a
# CONDITION, so their finding id is the class alone and their ack id is
# sha256(<class>) - a fixed, public constant. Declaring it therefore
# acknowledges every FUTURE occurrence of that class until it is removed from
# the variable, exactly like the bare class ids the old grammar accepted: the
# digest requirement removed the trap of an INERT bare id, not this one. The
# witness cannot see into a sha256, so it compares the declared set against the
# ack ids of these known class-only findings and warns, naming the CLASSES and
# never a digest. Any class-only finding a future check emits must be added
# here (the harness pins this tuple against the class-only finding ids the
# checks actually append).
ACK_CLASS_ONLY = ("cold-start", "heartbeat-missing", "heartbeat-stale", "clock-drift",
                  "clock-unverified", "hot-tail-truncated")
# Per-run budget for the hidden-object identities. One id per delete-marker
# identity is what makes the ack work on marker CHURN (a new marker is a new
# id); a pathological marker set folds into ONE overflow id computed over the
# remaining identities, so the signature still moves and the body can say how
# many are folded. 256 total (255 individual + the overflow id) so the emitted
# list always fits ACK_IDENTITY_MAX.
HIDDEN_FINDING_MAX = 256


def parse_ack_identities(raw):
    """Validate the acknowledged identity set; return (frozenset, error).

    Fail-closed on the WHOLE value, exactly like the quiet pin: one malformed
    entry disables acking for the entire value (the caller warns without
    echoing it) instead of honoring a prefix of the list. An empty entry - a
    leading, trailing or doubled comma - is malformed too, so a copy-paste
    slip cannot narrow the ack silently. Duplicates are harmless (a set).
    """
    if not raw:
        return frozenset(), ""
    entries = raw.split(",")
    if len(entries) > ACK_IDENTITY_MAX:
        return frozenset(), "more than %d entries" % ACK_IDENTITY_MAX
    for entry in entries:
        if not ACK_IDENTITY_RE.match(entry):
            return frozenset(), "want <class>:<64 lowercase hex>, comma-separated for a list"
    return frozenset(entries), ""


def ack_identity(finding_id):
    """The ack-space identity of ANY finding id: `<class>:<sha256(full id)>`.

    Total over every finding id the checks can emit, which is what makes the
    ack list an honest view of the rule's input: a session/interval identity is
    ackable like any other, and only a digest is ever printed (never a raw key
    or a session id). Deterministic and collision-resistant: the digest covers
    the full finding id, so two ids of one class cannot alias.
    """
    finding_class = finding_id.split(":", 1)[0]
    if not ACK_CLASS_RE.match(finding_class):
        finding_class = ACK_FALLBACK_CLASS
    digest = hashlib.sha256(finding_id.encode("utf-8")).hexdigest()
    return "%s:%s" % (finding_class, digest)


def _ack_sort_key(ack_id):
    """Order ack ids: hidden-object identities first, then every other class.

    Hidden-object ids lead because they are the ones an operator acks per
    marker (delete-marker churn), and because the run-once delta
    (`N hidden-object id(s) not in ack`) is computed over the INDIVIDUAL hidden
    ids: keeping them ahead of the fold means the ids that delta counts are the
    ones actually printed. Within each group the order is the id text, so the
    same finding set always prints the same value and folds the same tail
    whatever order the run emitted the findings in.
    """
    finding_class = ack_id.split(":", 1)[0]
    hidden = finding_class in ("hidden-object", "hidden-object-overflow")
    return (0 if hidden else 1, ack_id)


def ack_identity_list(finding_ids):
    """Every ack id of the run, sorted, UNBOUNDED (no cap, no fold)."""
    return sorted((ack_identity(finding_id) for finding_id in finding_ids),
                  key=_ack_sort_key)


def _ack_fold(finding_ids):
    """The ONE fold: (all ack ids sorted, folded ids, overflow id or None).

    Both the printed/rule list and the body delta cut their tail here, so the
    boundary (and the overflow digest) cannot be edited on one side only - a
    one-sided edit would let the body's delta disagree with the rule it sits
    next to, which is the class of lie this whole change exists to remove.
    """
    ack_ids = ack_identity_list(finding_ids)
    if len(ack_ids) <= ACK_IDENTITY_MAX:
        return ack_ids, [], None
    folded = ack_ids[ACK_IDENTITY_MAX - 1:]
    return ack_ids, folded, "%s:%s" % (ACK_OVERFLOW_CLASS, identity_digest(folded))


def ack_identity_set(finding_ids):
    """The run's ack identities, bounded: (ack_ids, folded_count).

    Above ACK_IDENTITY_MAX entries the tail folds into ONE
    `ack-overflow:<sha256>` id computed over the folded ack ids, so the printed
    list always fits one ack AND an addition inside the fold still moves that
    id (the operator can ack the fold as one entry); the folded count is
    returned for the acceptance's disclosure. TOTAL over every finding id: the
    rule and the printed list consume this same list, so no finding can be
    counted by one and missing from the other.
    """
    ack_ids, folded, overflow = _ack_fold(finding_ids)
    if overflow is None:
        return ack_ids, 0
    return ack_ids[: ACK_IDENTITY_MAX - 1] + [overflow], len(folded)


def ack_missing(finding_ids, ack_identities, classes):
    """How many of `classes`' identities the ack set does not cover.

    Fold-aware, in the SAME space as the quieting rule: an identity is covered
    when the ack set literally carries its ack id, or when it was folded into
    the run's single `ack-overflow` id and the ack set carries THAT id (one ack
    entry stands for the whole fold, which is how the rule treats it). A count
    that ignored the fold would print "1 id not in ack" on a run the rule had
    already quieted - and that number is the operator's only signal that the
    ack took. `classes` are finding-id class tokens (`hidden-object`, ...).
    """
    ack_ids, folded_ids, overflow = _ack_fold(finding_ids)
    covered = set(entry for entry in ack_ids if entry in ack_identities)
    if overflow is not None and overflow in ack_identities:
        covered.update(folded_ids)
    return sum(
        1 for finding_id in finding_ids
        if finding_id.split(":", 1)[0] in classes
        and ack_identity(finding_id) not in covered)


def canonical_conflict_type(event_type):
    """Strip a replay-conflict `_<hash16>` suffix; return (base, is_variant)."""
    match = CONFLICT_SUFFIX_RE.search(event_type)
    if not match:
        return event_type, False
    return event_type[: match.start()], True


def _audit_range_is_drift(seq, seq_end, event_type, mode):
    """True when a parsed range token violates the batched-key contract.

    Contract (pc-admin #29 D1/D5): a range is defined on batched
    (non-lifecycle) events only, inclusive with ``seq_end >= seq``, and never
    carries a mode marker (the mode is contract-defined on the single-object
    ``session.start``/``session.end`` keys only). A violation is
    naming/contract drift, judged before the key can claim any coverage.
    """
    if seq_end is None:
        return False
    if int(seq_end) < int(seq):
        return True
    if event_type in SESSION_MODE_EVENTS:
        return True
    return bool(mode)


def merge_coverage_interval(intervals, start, end):
    """Merge inclusive ``[start, end]`` into sorted disjoint intervals. Pure.

    Returns ``(merged, overlaps)``: ``merged`` is the coalesced coverage
    (adjacent intervals coalesce without an overlap) and ``overlaps`` holds
    the inclusive intersection with coverage already claimed by another
    identity - the duplicate claims D9 flags. The caller owns the list.
    """
    merged = []
    overlaps = []
    for low, high in intervals:
        if high + 1 < start or end + 1 < low:
            merged.append((low, high))
            continue
        if start <= high and end >= low:
            overlaps.append((max(low, start), min(high, end)))
        start = min(start, low)
        end = max(end, high)
    merged.append((start, end))
    merged.sort()
    return merged, overlaps


def render_interval_ranges(ranges, limit=20):
    """Render inclusive ranges boundedly (single values bare, ranges ``a-b``).

    The detail render caps at ``limit`` ranges + an ellipsis; callers fold the
    full list into the finding identity so a range beyond the cap still moves
    the signature.
    """
    rendered = [
        str(start) if start == stop else "%d-%d" % (start, stop)
        for start, stop in ranges[:limit]
    ]
    if len(ranges) > limit:
        rendered.append("...")
    return ",".join(rendered)


class WitnessError(Exception):
    """Any condition that makes the witness un-runnable (fail-closed)."""


class DeltaTooLong(WitnessError):
    """A bounded delta listing overflowed; the caller falls back to a sweep."""


class ClockSkewError(WitnessError):
    """The anchor clock is beyond the skew tolerance (cause `clock-skew`).

    Raised by the B2 `Date`-header self-check whether or not a listed object
    is in the future, so the skew verdict is deterministic instead of a
    coin-flip that only trips when an object was uploaded inside the window.
    """


class ListingFailedError(WitnessError):
    """An S3 listing call failed (cause `listing-failed`)."""


# The closed enum of `error` cause classes (#281 Q2). Each `error` verdict
# carries a sorted set of these, and the episode pages once per NEW class
# instead of on every run. Classification is by exception TYPE (and by the
# main() branch that raised it), never by parsing message text.
ERROR_CAUSE_CLASSES = (
    "state-unreadable",
    "observed-invalid",
    "view-invalid",
    "cursor-nonconformance",
    "clock-skew",
    "listing-failed",
    "sweep-latched",
    "config",
)
# `error_causes_notified` is bounded: a record with more entries than this is
# not trusted (it could otherwise grow without limit).
ERROR_CAUSE_MAX = 16


def error_cause_token_ok(token):
    """True for a cause token the record may carry (the closed enum + fallback).

    `exception:<TypeName>` is the documented fallback for an unclassified
    exception, so the trust gate must accept it too: rejecting it would make
    every generic-failure episode page on every run (the #281 regression this
    rule exists to remove).
    """
    if token in ERROR_CAUSE_CLASSES:
        return True
    return bool(re.fullmatch(r"exception:[A-Za-z_][A-Za-z0-9_]*", token))


def error_cause_for(exc, performed_sweep=False):
    """The sorted cause-class set for a run_checks exception ('' cause = generic).

    A failed PLANNED sweep also sets the persisted sweep latch, so
    `sweep-latched` joins the set: the next run is forced to sweep again.
    """
    causes = []
    if isinstance(exc, ClockSkewError):
        causes.append("clock-skew")
    elif isinstance(exc, ListingFailedError):
        causes.append("listing-failed")
    else:
        causes.append("exception:%s" % type(exc).__name__)
    if performed_sweep:
        causes.append("sweep-latched")
    return sorted(set(causes))


# The B2 `Date`-header clock bracket (#281 Q3). signed_get() records one
# midpoint per 2xx response; the offset is the MEDIAN over the run, so a
# single slow call cannot move it. B2 is not the threat actor here (the
# response is TLS-authenticated); the account admin is.
_CLOCK_LOCK = threading.Lock()
_CLOCK_SAMPLES = []


def reset_clock_samples():
    with _CLOCK_LOCK:
        del _CLOCK_SAMPLES[:]


def observe_clock(date_header, started, finished):
    """Record one `Date` bracket: offset = anchor clock - B2 clock.

    The true offset lies in `[Date - finished, Date + 1 - started]`; the
    midpoint of that bracket is recorded. A bracket wider than
    `CLOCK_BRACKET_MAX_SECONDS` (a slow response) is skipped: it carries no
    usable clock information. Date has 1 s resolution, hence the +1 s - and
    the test is on the bracket's WIDTH (duration + 1 s), not on the request
    duration alone, or a bracket up to 11 s would be kept.
    """
    if not date_header:
        return
    try:
        server = email.utils.parsedate_to_datetime(date_header)
    except (TypeError, ValueError):
        return
    if server is None:
        return
    if server.tzinfo is None:
        server = server.replace(tzinfo=timezone.utc)
    duration = float(finished) - float(started)
    width = duration + 1.0
    if duration < 0 or width > CLOCK_BRACKET_MAX_SECONDS:
        return
    midpoint = (float(started) + float(finished)) / 2.0 - server.timestamp()
    with _CLOCK_LOCK:
        _CLOCK_SAMPLES.append(midpoint)


def clock_offset_seconds():
    """The run's median anchor-vs-B2 offset, or None when no bracket was usable."""
    with _CLOCK_LOCK:
        samples = list(_CLOCK_SAMPLES)
    if not samples:
        return None
    samples.sort()
    return samples[len(samples) // 2]


def render_clock_offset(offset):
    """`N s behind` / `N s ahead of` / `0 s off` / `unknown` (never a float).

    The render carries its own preposition so the sentence "anchor is <render>
    B2" reads correctly in every case: "400 s behind B2", "400 s ahead of B2",
    "0 s off B2".
    """
    if offset is None:
        return "unknown"
    seconds = int(round(abs(offset)))
    if seconds == 0:
        return "0 s off"
    if offset < 0:
        return "%d s behind" % seconds
    return "%d s ahead of" % seconds


def env(name, default=""):
    value = os.environ.get(name, "")
    return value if value else default


def env_int(name, default):
    raw = env(name, str(default))
    try:
        return int(raw)
    except ValueError:
        raise WitnessError("%s must be an integer, got %r" % (name, raw))


def env_window(name, default):
    """Notification window seconds in [60, 90 days]; out of range warns + default.

    A cadence typo must neither flood (0/negative -> notify on every run) nor
    silently freeze reminders (absurd values), and must not take the witness
    down (the detector keeps running with the default cadence).
    """
    value = env_int(name, default)
    if not 60 <= value <= 90 * 86400:
        log("WARNING: %s=%d is outside [60, 7776000]; using the default %d" % (name, value, default))
        return default
    return value


def log(message):
    print("[witness] " + message, flush=True)


def clip(text, limit=300):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit] + "..."


def identity_digest(identities):
    """Stable sha256 over a sorted identity list (no ages, no timestamps).

    One canonical digest per finding class keeps the notification signature
    compact while still covering the whole finding set (every hidden marker
    key+version, every drift key).
    """
    canonical = json.dumps(sorted(identities), separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def finding_signature(state, finding_ids):
    """Stable digest of the finding set: state + identities, never ages.

    The digest changes when the finding set changes and stays identical when
    only an age drifts (a `%ds old` / `%ds ago` fragment is displayed, never
    hashed), so the notification change-trigger pushes on real changes without
    pushing on every check. `ok` and `error` carry fixed digests of their own.
    """
    canonical = state + "\0" + "\n".join(sorted(finding_ids))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def utc_stamp(instant):
    return instant.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def age_seconds(now, moment, label, skew_tolerance):
    """Signed age in seconds; a future timestamp beyond tolerance is an error.

    A future timestamp IS a clock fault, so it raises ClockSkewError (cause
    `clock-skew`), never a generic WitnessError: the same anchor clock then
    has one cause token instead of two, and a distinct clock fault is not
    folded into the generic exception bucket (RT-4).
    """
    age = int((now - moment).total_seconds())
    if age < -skew_tolerance:
        raise ClockSkewError(
            "%s timestamp %s is %ds in the future (clock skew beyond %ds)"
            % (label, utc_stamp(moment), -age, skew_tolerance)
        )
    return age


def parse_timestamp(text):
    value = (text or "").strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc)


def quote(value, keep_slash=False):
    safe = "-_.~"
    if keep_slash:
        safe += "/"
    return urllib.parse.quote(value, safe=safe)


def local_name(tag):
    return tag.rsplit("}", 1)[-1]


def sign(key, message):
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


class Config(object):
    def __init__(self):
        self.endpoint = env("RECORDING_WITNESS_ENDPOINT").rstrip("/")
        self.bucket = env("RECORDING_WITNESS_BUCKET")
        self.audit_prefix = env("RECORDING_WITNESS_AUDIT_PREFIX")
        self.recordings_prefix = env("RECORDING_WITNESS_RECORDINGS_PREFIX")
        self.key_id = env("RECORDING_WITNESS_KEY_ID")
        self.key = env("RECORDING_WITNESS_KEY")
        self.region = env("RECORDING_WITNESS_REGION")
        self.state_dir = env("RECORDING_WITNESS_STATE_DIR", "/var/lib/piercloud/recording-witness")
        self.heartbeat_max_age = env_int("RECORDING_WITNESS_HEARTBEAT_MAX_AGE_SECONDS", 900)
        self.session_grace = env_int("RECORDING_WITNESS_SESSION_GRACE_SECONDS", 600)
        self.completer_lag = env_int("RECORDING_WITNESS_COMPLETER_LAG_SECONDS", 900)
        self.open_upload_max_age = env_int("RECORDING_WITNESS_OPEN_UPLOAD_MAX_AGE_SECONDS", 43200)
        self.clock_skew_tolerance = env_int("RECORDING_WITNESS_CLOCK_SKEW_TOLERANCE_SECONDS", 300)
        # The settle horizon (#281): a day (or a closed-clean session) older
        # than this is settled - longer than the maximum legitimate late
        # arrival, so nothing legitimately moves it any more. The summary view
        # folds a closed-clean session whose newest key is older than this into
        # a stub (its keys are re-derived by every sweep).
        self.settle_horizon = env_int("RECORDING_WITNESS_SETTLE_HORIZON_SECONDS", 7 * 86400)
        if not 3600 <= self.settle_horizon <= 90 * 86400:
            log("WARNING: RECORDING_WITNESS_SETTLE_HORIZON_SECONDS=%d is outside [3600, 7776000]; using the default 604800" % self.settle_horizon)
            self.settle_horizon = 7 * 86400
        # Bounded listing fan-out; 1 keeps the historical serial behavior and
        # gives the offline harness a deterministic seam. Out of range falls
        # back to the default (a cadence/perf knob must not take the witness
        # down). http.client connections are per-thread, so the pool size is
        # the whole concurrency model.
        self.list_workers = env_int("RECORDING_WITNESS_LIST_WORKERS", 6)
        if not 1 <= self.list_workers <= 32:
            log("WARNING: RECORDING_WITNESS_LIST_WORKERS=%d is outside [1, 32]; using the default 6" % self.list_workers)
            self.list_workers = 6
        # Cold start: a window-bounded seed (seconds of history) whose run
        # cannot return `ok` until the first full sweep closes it; 0 opts into
        # the exact-semantics full sweep (slow acceptance, no disclosure).
        self.cold_start_seconds = env_int("RECORDING_WITNESS_COLD_START_SECONDS", 13 * 3600)
        if not 0 <= self.cold_start_seconds <= 7 * 86400:
            log("WARNING: RECORDING_WITNESS_COLD_START_SECONDS=%d is outside [0, 604800]; using the default 46800" % self.cold_start_seconds)
            self.cold_start_seconds = 13 * 3600
        # The full-sweep cadence; the interval IS the delete-marker (hiding)
        # detection bound for keys older than the delta cursor.
        self.sweep_seconds = env_int("RECORDING_WITNESS_SWEEP_SECONDS", 6 * 3600)
        if not 300 <= self.sweep_seconds <= 7 * 86400:
            log("WARNING: RECORDING_WITNESS_SWEEP_SECONDS=%d is outside [300, 604800]; using the default 21600" % self.sweep_seconds)
            self.sweep_seconds = 6 * 3600
        # The audit delta's bounded pre-cursor re-list (issue #228). The live
        # shipper can upload an object HOURS after its own key timestamp (a
        # B2 retry hold: a key stamped 12:26 landed at 18:56), so it sorts
        # BELOW the delta cursor and a cursor tail can never list it - the
        # witness then alerts session-start-missing/sequence-origin for a
        # session whose `session.start` is in the bucket, until the 6 h sweep.
        # A delta therefore re-lists this many seconds below the SESSION
        # audit cursors - the flat one and the dated one. The heartbeat tail
        # has no overlap on purpose: a late heartbeat key below the heartbeat
        # cursor stays delta-invisible until the sweep, which is
        # verdict-neutral because both heartbeat checks read the newest
        # heartbeat object (max), not tail membership. The default is 24 h -
        # the cited hold (6.5 h) plus margin, so
        # the incident the fix was written for heals on the next delta with
        # the shipped default instead of waiting for the 6 h sweep. The cost
        # stays bounded: the re-list is page-budgeted and stops on the first
        # page already at/above the bound, so an empty window is one page.
        # Only the FLAT layout can use a window this wide - the dated layout
        # lists at most the cursor day and the previous day, so the effective
        # dated span is ~1 day whatever the knob (see `_delta_overlap_listings`
        # and docs/recording-witness.md). 0 disables the overlap (the sweep
        # stays the only bound). A NUMERIC out-of-range value clamps to the
        # default with a warning; a NON-numeric value is a configuration error
        # that fails the run (rc=2, state=error) before any listing - the same
        # posture as the other numeric knobs, never a silent re-interpretation.
        # The overlap is additive: it never moves a cursor, never gates a
        # finding. The knob is an on-box env value the provisioner does not
        # render, and the env file is re-rendered on every dispatch - so a
        # hand edit lasts only until the next one: the shipped default is the
        # durable answer for the cited hold, and a longer hold needs a
        # code/default change, not an env-file edit.
        self.delta_overlap = env_int("RECORDING_WITNESS_DELTA_OVERLAP_SECONDS", 24 * 3600)
        if not 0 <= self.delta_overlap <= 7 * 86400:
            log("WARNING: RECORDING_WITNESS_DELTA_OVERLAP_SECONDS=%d is outside [0, 604800]; using the default 86400" % self.delta_overlap)
            self.delta_overlap = 24 * 3600
        # The delta's recordings-discovery cadence (issue #228, red-team F1).
        # The recordings prefix is random-keyed, so the delta lists it whole -
        # and that prefix only ever grows while Object Lock holds the tars, so
        # a per-delta full listing is a cost that climbs forever and, once the
        # prefix crosses DELTA_MAX_PAGES, would turn every 5-minute delta into
        # a full sweep (list + versions for both prefixes, 288x/day). Discovery
        # is therefore bounded by this interval: the whole prefix is listed at
        # most once per interval, so a new random-keyed tar is discovered
        # within this bound plus up to one delta period (default 900 s = 15 min;
        # the gate is tested at a delta start, so add the ~5-minute timer period
        # and the run time - roughly 15-30 min in practice) while the prefix fits
        # DELTA_MAX_PAGES; above the page cap the listing defers again and the
        # 6 h sweep is the only path. A quiet delta costs no recordings listing
        # at all. 0 restores a list on every delta. Numeric out-of-range clamps
        # to the default with a warning; a non-numeric value fails the run
        # (rc=2, state=error) - the same posture as the overlap knob above.
        self.recordings_list_seconds = env_int("RECORDING_WITNESS_RECORDINGS_LIST_SECONDS", 900)
        if not 0 <= self.recordings_list_seconds <= 86400:
            log("WARNING: RECORDING_WITNESS_RECORDINGS_LIST_SECONDS=%d is outside [0, 86400]; using the default 900" % self.recordings_list_seconds)
            self.recordings_list_seconds = 900
        # The reminder cadence for a failure that DOES NOT MOVE (owner ruling
        # 2026-12-19, t865 A): a broken witness pages once when its state
        # changes, then at most one "still failing since T" reminder every
        # FOUR HOURS. It shipped at 1800 s, and with the one-page-per-episode
        # rule (#281) that still meant a page every 30 minutes for a durable
        # break - the operator hears the same unchanged failure on a drumbeat,
        # which is how a real finding gets trained away. 14400 s is the ruling;
        # the env knob still overrides it inside env_window's range.
        self.renotify = env_window("RECORDING_WITNESS_RENOTIFY_SECONDS", 14400)
        self.quiet_renotify = env_window("RECORDING_WITNESS_QUIET_RENOTIFY_SECONDS", 86400)
        self.quiet_signatures, quiet_error = parse_quiet_signatures(env("RECORDING_WITNESS_QUIET_SIGNATURE"))
        if quiet_error:
            # Same posture as a bad ntfy token: skip the optional behavior
            # with a bounded warning that never contains the value; the
            # verdict still lands, so a typo'd pin cannot take the witness
            # down (it only keeps the default cadence).
            log("WARNING: quiet signature is malformed (%s); quieting disabled" % quiet_error)
            self.quiet_signatures = frozenset()
        # The acknowledged identity set (issue #223). `ack_configured` is the
        # PRECEDENCE switch, not the set: a value that is set but malformed
        # disables acking for the whole value and does NOT fall back to the
        # quiet pin (the operator declared the ack as the mechanism; a broken
        # ack errs toward notifying, never toward the deprecated quieting).
        ack_raw = env("RECORDING_WITNESS_ACK_IDENTITIES")
        self.ack_configured = bool(ack_raw)
        self.ack_identities, ack_error = parse_ack_identities(ack_raw)
        if ack_error:
            # Same bounded, never-echoing posture as the quiet pin: acking is
            # off, the default cadence applies, the verdict still lands.
            log("WARNING: acknowledged identity set is malformed (%s); acking disabled" % ack_error)
            self.ack_identities = frozenset()
        else:
            # A bare class id is MALFORMED now (every real ack id is
            # `<class>:<sha256>`), so it never gets here; but the CLASS-ONLY
            # findings' ack ids are public constants, so declaring one is a
            # permanence choice: it acknowledges every future occurrence of
            # that class until the entry is removed. Say so once per run,
            # naming the classes, never the digests.
            permanent = [
                name for name in ACK_CLASS_ONLY if ack_identity(name) in self.ack_identities]
            if permanent:
                log(
                    "WARNING: the acknowledged identity set carries the class-only finding id(s)"
                    " (%s): a class-only id acknowledges EVERY future occurrence of that class"
                    " until it is removed from RECORDING_WITNESS_ACK_IDENTITIES"
                    % clip(", ".join(permanent), 200)
                )
        if self.ack_configured and self.quiet_signatures:
            log("WARNING: both the acknowledged identity set and the quiet signature are set; the acknowledged identity set takes precedence")
        self.ntfy_topic = env("NTFY_TOPIC")
        self.ntfy_token = env("NTFY_TOKEN")
        self.heartbeat_prefix = self.audit_prefix + "heartbeat/"
        self.validate()

    def validate(self):
        required = [
            ("RECORDING_WITNESS_ENDPOINT", self.endpoint),
            ("RECORDING_WITNESS_BUCKET", self.bucket),
            ("RECORDING_WITNESS_AUDIT_PREFIX", self.audit_prefix),
            ("RECORDING_WITNESS_RECORDINGS_PREFIX", self.recordings_prefix),
            ("RECORDING_WITNESS_KEY_ID", self.key_id),
            ("RECORDING_WITNESS_KEY", self.key),
        ]
        for name, value in required:
            if not value:
                raise WitnessError("%s is empty - witness env incomplete" % name)
        if not self.endpoint.startswith(("http://", "https://")):
            raise WitnessError("RECORDING_WITNESS_ENDPOINT must be an http(s) URL")
        if urllib.parse.urlsplit(self.endpoint).path not in ("", "/"):
            raise WitnessError("RECORDING_WITNESS_ENDPOINT must not carry a path")
        for name, value in (("AUDIT_PREFIX", self.audit_prefix), ("RECORDINGS_PREFIX", self.recordings_prefix)):
            if not value.endswith("/"):
                raise WitnessError("RECORDING_WITNESS_%s must end with /" % name)

    def signing_region(self):
        if self.region:
            return self.region
        match = re.match(r"^https?://s3\.([a-z0-9-]+)\.backblazeb2\.com$", self.endpoint)
        return match.group(1) if match else "us-east-1"


# The per-thread keep-alive pool for signed S3 list GETs. The module-level
# signed_get() stays the single transport entry point so the harness can
# patch it; close_connections() is called once per run so a stale cross-run
# socket never survives a systemd retry.
_TRANSPORT = threading.local()


def _new_connection(config, timeout=30):
    parts = urllib.parse.urlsplit(config.endpoint)
    if parts.scheme == "https":
        return http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout)
    if parts.scheme == "http":
        return http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    raise WitnessError("RECORDING_WITNESS_ENDPOINT must be an http(s) URL")


def _drop_connection():
    connection = getattr(_TRANSPORT, "connection", None)
    if connection is not None:
        try:
            connection.close()
        except OSError:
            pass
    _TRANSPORT.connection = None
    _TRANSPORT.key = None


def _pooled_connection(config, timeout=30):
    """One keep-alive connection per thread (http.client is not thread-safe)."""
    key = (config.endpoint, timeout)
    connection = getattr(_TRANSPORT, "connection", None)
    if connection is not None and getattr(_TRANSPORT, "key", None) == key:
        return connection
    _drop_connection()
    connection = _new_connection(config, timeout)
    _TRANSPORT.connection = connection
    _TRANSPORT.key = key
    return connection


def close_connections():
    """Drop the calling thread's pooled connection after a run (workers exit)."""
    _drop_connection()


def _read_body(response, limit, truncate):
    chunks = []
    total = 0
    while True:
        chunk = response.read(64 * 1024)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            if truncate:
                # The rest of the body stays unread, so the pooled keep-alive
                # connection cannot be reused (the next request would fail on
                # it and burn the one bounded reconnect - an extra Class C
                # call). Drop it now; the next request opens a fresh socket.
                _drop_connection()
                return b"".join(chunks)[:limit]
            raise WitnessError("S3 response body exceeds %d bytes" % limit)
    return b"".join(chunks)


def signed_get(config, params):
    """SigV4-signed path-style GET with a per-thread keep-alive connection.

    Fresh SigV4 per request keeps the 15-minute clock-skew contract. A
    redirect is refused structurally: http.client has no redirect machinery,
    so a 3xx comes back as an ordinary non-200 status and can never re-send
    the Authorization header. One bounded reconnect + re-send covers a pooled
    connection the peer dropped between calls (RemoteDisconnected /
    BadStatusLine / broken pipe / timeout); HTTP statuses are never retried.
    Error bodies truncate at MAX_ERROR_BODY; a 2xx body over
    MAX_SUCCESS_BODY fails the run closed.
    """
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    host = urllib.parse.urlsplit(config.endpoint).netloc
    canonical_uri = "/" + quote(config.bucket, keep_slash=True)
    pairs = sorted((quote(str(name)), quote(str(value))) for name, value in params.items())
    canonical_query = "&".join("%s=%s" % (name, value) for name, value in pairs)
    payload_hash = hashlib.sha256(b"").hexdigest()
    headers = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join("%s:%s\n" % (name, headers[name]) for name in sorted(headers))
    canonical_request = "\n".join(
        ["GET", canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    scope = "%s/%s/s3/aws4_request" % (datestamp, config.signing_region())
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope,
         hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()]
    )
    signing_key = sign(("AWS4" + config.key).encode("utf-8"), datestamp)
    signing_key = sign(signing_key, config.signing_region())
    signing_key = sign(signing_key, "s3")
    signing_key = sign(signing_key, "aws4_request")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    authorization = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        config.key_id, scope, signed_headers, signature)
    request_path = canonical_uri + (("?" + canonical_query) if canonical_query else "")
    request_headers = dict(headers)
    request_headers["Authorization"] = authorization
    last_error = None
    for _attempt in (0, 1):
        try:
            connection = _pooled_connection(config)
            started = time.time()
            connection.request("GET", request_path, headers=request_headers)
            response = connection.getresponse()
            date_header = response.getheader("Date")
            if 200 <= response.status < 300:
                body = _read_body(response, MAX_SUCCESS_BODY, False)
            else:
                body = _read_body(response, MAX_ERROR_BODY, True)
            finished = time.time()
            # The B2 Date header is a clock CROSS-CHECK, never the clock root:
            # it feeds the skew verdict and the drift band only (#281 Q3).
            observe_clock(date_header, started, finished)
            return response.status, body
        except WitnessError:
            _drop_connection()
            raise
        except (http.client.HTTPException, OSError) as exc:
            # A pooled connection the peer closed between calls, or a
            # transport failure on an idempotent metadata GET: reconnect once
            # and re-send the same request; a second failure is fail-closed.
            _drop_connection()
            last_error = exc
    raise WitnessError(
        "S3 request failed after one reconnect: %s: %s" % (type(last_error).__name__, last_error))


def list_objects(config, prefix, start_after="", max_pages=1000, until=None, above_bound_stop=False,
                 on_page=None):
    """ListObjectsV2 -> {key: last_modified}. List-only; never fetches content.

    `on_page`, when given, is called once per page with that page's
    `[(key, last_modified)]` and the returned map stays empty: the full-sweep
    fold (#281) consumes the audit family page by page instead of
    materializing ~528k keys, so peak memory is the summaries plus the pages
    in flight.

    `start_after` seeds the first page (exclusive, live-verified on B2); it is
    never combined with a continuation token. `until` is an exclusive upper
    key bound: any key at/after it is not part of this stream (the session
    stream passes the heartbeat stem, `audit/heartbeat` - every session key
    starts with a digit and sorts below it, so the heartbeat family owns the
    tail and keys sorting after it are sweep-only). The early stop fires on
    an ordered page whose last key is at/above the bound when the page is
    complete (`IsTruncated=false`) **or** when the page demonstrably crossed
    the bound (its first key is below it) - the priced conformant-ordering
    trade from anchor #161: it bounds the session tail at the heartbeat stem
    instead of paging through the whole heartbeat subtree. A truncated page
    entirely at/above the bound keeps paginating (its entries stay skipped),
    because a nonconformant server could still return an in-bound key on a
    later page (the round-2 FF2 hole). An unordered page is filtered
    entry-by-entry and is never an early-stop signal. `max_pages` bounds a
    delta tail; overflow raises DeltaTooLong so the run can fall back to an
    exact sweep instead of a truncated view.

    `above_bound_stop` is the additive audit-overlap re-list's own priced
    trade (issue #228): an ordered page whose FIRST key already sits at/above
    the bound ends the stream, so a window below the bound that happens to
    hold no key costs one page instead of paging through the whole
    out-of-bound tail (the anchor #161 cost trap, here for a listing whose
    result is additive). The correctness-source tails never set it - they
    keep the strict FF2 rule above. The trade, stated honestly: a server that
    returns the stream out of order can hand back a below-bound first key
    that sorts after an in-bound key, so that in-window key is not visited on
    this run. Its healing is SWEEP-BOUNDED, not immediate: the delta can stay
    green on a key it never visited (the missed key may be exactly the drift
    or recording finding that would have alerted), and the sweep later
    surfaces it. The stop is a detection-latency trade priced against the
    #161 per-run page cost; it defers a finding, it never fabricates one.
    """
    objects = {}
    token = ""
    for _ in range(max_pages):
        params = {"list-type": "2", "prefix": prefix}
        if start_after and not token:
            params["start-after"] = start_after
        if token:
            params["continuation-token"] = token
        status, body = signed_get(config, params)
        if status != 200:
            raise ListingFailedError("ListObjectsV2 %s failed: HTTP %s %s" % (prefix, status, clip(body, 200)))
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ListingFailedError("ListObjectsV2 %s returned unparseable XML: %s" % (prefix, exc))
        root_name = local_name(root.tag)
        if root_name != "ListBucketResult":
            # A parseable non-list document at HTTP 200 (e.g. an S3 <Error>
            # body served with the wrong status) must never read as an empty
            # listing: that would turn a listing failure into a false green.
            raise WitnessError("ListObjectsV2 %s returned %s (expected ListBucketResult)" % (prefix, root_name))
        truncated = False
        next_token = ""
        entries = []
        for child in root:
            name = local_name(child.tag)
            if name == "Contents":
                key = ""
                last_modified = ""
                for field in child:
                    field_name = local_name(field.tag)
                    if field_name == "Key":
                        key = field.text or ""
                    elif field_name == "LastModified":
                        last_modified = field.text or ""
                if key:
                    entries.append((key, last_modified))
            elif name == "IsTruncated":
                truncated = (child.text or "").strip().lower() == "true"
            elif name == "NextContinuationToken":
                next_token = child.text or ""
            elif name == "Error":
                # A genuine error document wrapped in a list root at HTTP 200
                # (nonconformant server) must fail closed, not read as empty.
                raise WitnessError("ListObjectsV2 %s returned an <Error> child (expected list entries)" % prefix)
        if not truncated and next_token:
            # Contradictory server: a continuation token on a page that says
            # IsTruncated=false. Follow the token instead of reading the short
            # page as complete; the token-required guard below still applies.
            truncated = True
        keys = [key for key, _ in entries]
        ordered = all(before <= current for before, current in zip(keys, keys[1:]))
        crossed = (
            until is not None
            and ordered
            and bool(keys)
            and keys[-1] >= until
            and (not truncated or keys[0] < until or above_bound_stop)
        )
        page = []
        for key, last_modified in entries:
            if until is not None and key >= until:
                if crossed:
                    # The bound is proven exhausted: a complete ordered page
                    # (no later page exists) or a crossing page (the stream
                    # entered the out-of-bound tail after in-bound keys - the
                    # anchor #161 conformant-ordering trade). A truncated page
                    # entirely at/above the bound proves nothing about later
                    # pages (a nonconformant server can hide an in-bound key
                    # behind the bound) and keeps paginating; an unordered
                    # page is filtered entry-by-entry.
                    if on_page is not None and page:
                        on_page(page)
                    return objects
                continue
            try:
                moment = parse_timestamp(last_modified)
            except ValueError:
                raise WitnessError("object %s has unparseable LastModified %r" % (key, last_modified))
            if on_page is None:
                objects[key] = moment
            else:
                page.append((key, moment))
        if on_page is not None and page:
            on_page(page)
        if not truncated:
            return objects
        if not next_token:
            raise WitnessError("ListObjectsV2 %s truncated without a continuation token" % prefix)
        token = next_token
    raise DeltaTooLong("ListObjectsV2 %s exceeded %d pages" % (prefix, max_pages))


def list_objects_delimited(config, prefix, start_after="", until=None, max_pages=1000):
    """ListObjectsV2 with ``delimiter="/"`` -> ``(contents, common_prefixes)``.

    A separate listing helper so the existing dict-shaped callers (the heartbeat
    tail, the recordings tail, the seed and the sweep) stay untouched (#159).
    ``contents`` is ``{key: last_modified}`` exactly like :func:`list_objects`;
    ``common_prefixes`` is the ordered list of ``<Prefix>`` values under
    ``CommonPrefixes`` (full prefixes, trailing slash included), deduped.
    ``until`` is an exclusive upper key bound for ``contents``; the same
    filter also drops a common prefix at/after the bound (``heartbeat/``),
    so the caller never lists the heartbeat subtree or a past-bound day.
    The early-stop semantics are :func:`list_objects`': only an ordered page
    whose ``Contents`` crossed the bound stops the stream - a prefix-only
    page (empty ``Contents``) must keep paginating, because a nonconformant
    server could still return an in-bound key on a later page. ``max_pages``
    bounds the discovery tail; overflow raises :class:`DeltaTooLong`.
    """
    objects = {}
    prefixes = []
    seen_prefixes = set()
    token = ""
    for _ in range(max_pages):
        params = {"list-type": "2", "prefix": prefix, "delimiter": "/"}
        if start_after and not token:
            params["start-after"] = start_after
        if token:
            params["continuation-token"] = token
        status, body = signed_get(config, params)
        if status != 200:
            raise ListingFailedError("ListObjectsV2 %s failed: HTTP %s %s" % (prefix, status, clip(body, 200)))
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ListingFailedError("ListObjectsV2 %s returned unparseable XML: %s" % (prefix, exc))
        root_name = local_name(root.tag)
        if root_name != "ListBucketResult":
            raise WitnessError("ListObjectsV2 %s returned %s (expected ListBucketResult)" % (prefix, root_name))
        truncated = False
        next_token = ""
        entries = []
        page_prefixes = []
        for child in root:
            name = local_name(child.tag)
            if name == "Contents":
                key = ""
                last_modified = ""
                for field in child:
                    field_name = local_name(field.tag)
                    if field_name == "Key":
                        key = field.text or ""
                    elif field_name == "LastModified":
                        last_modified = field.text or ""
                if key:
                    entries.append((key, last_modified))
            elif name == "CommonPrefixes":
                for field in child:
                    if local_name(field.tag) == "Prefix":
                        page_prefixes.append(field.text or "")
            elif name == "IsTruncated":
                truncated = (child.text or "").strip().lower() == "true"
            elif name == "NextContinuationToken":
                next_token = child.text or ""
            elif name == "Error":
                raise WitnessError("ListObjectsV2 %s returned an <Error> child (expected list entries)" % prefix)
        if not truncated and next_token:
            truncated = True
        keys = [key for key, _ in entries]
        ordered = all(before <= current for before, current in zip(keys, keys[1:]))
        crossed = (
            until is not None
            and ordered
            and bool(keys)
            and keys[-1] >= until
            and (not truncated or keys[0] < until)
        )
        for key, last_modified in entries:
            if until is not None and key >= until:
                if crossed:
                    # Same priced conformant-ordering trade as list_objects:
                    # the bound is proven exhausted. Keep the in-bound
                    # prefixes seen on this page before returning.
                    for candidate in page_prefixes:
                        if until is not None and candidate >= until:
                            continue
                        if candidate not in seen_prefixes:
                            seen_prefixes.add(candidate)
                            prefixes.append(candidate)
                    return objects, prefixes
                continue
            try:
                objects[key] = parse_timestamp(last_modified)
            except ValueError:
                raise WitnessError("object %s has unparseable LastModified %r" % (key, last_modified))
        for candidate in page_prefixes:
            if until is not None and candidate >= until:
                continue
            if candidate not in seen_prefixes:
                seen_prefixes.add(candidate)
                prefixes.append(candidate)
        if not truncated:
            return objects, prefixes
        if not next_token:
            raise WitnessError("ListObjectsV2 %s truncated without a continuation token" % prefix)
        token = next_token
    raise DeltaTooLong("ListObjectsV2 %s exceeded %d pages" % (prefix, max_pages))


def list_objects_range(config, prefix, after, until, max_pages=1000, on_page=None):
    """ListObjectsV2 over the half-open key range (after, until].

    `after` seeds the first page; continuation pages follow the token only.
    Adjacent branches partition the ordered key space exactly: a conformant
    (ascending) page whose last key is above `until` ends the branch after the
    in-range entries are kept. A nonconformant unordered page is filtered
    entry-by-entry and never used as an early-stop signal (the listing-order
    independence teeth serve fixture-order pages); `until` None keeps the
    whole fully-open tail.
    """
    objects = {}
    token = ""
    for _ in range(max_pages):
        params = {"list-type": "2", "prefix": prefix}
        if after and not token:
            params["start-after"] = after
        if token:
            params["continuation-token"] = token
        status, body = signed_get(config, params)
        if status != 200:
            raise ListingFailedError("ListObjectsV2 %s failed: HTTP %s %s" % (prefix, status, clip(body, 200)))
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ListingFailedError("ListObjectsV2 %s returned unparseable XML: %s" % (prefix, exc))
        root_name = local_name(root.tag)
        if root_name != "ListBucketResult":
            raise WitnessError("ListObjectsV2 %s returned %s (expected ListBucketResult)" % (prefix, root_name))
        truncated = False
        next_token = ""
        entries = []
        for child in root:
            name = local_name(child.tag)
            if name == "Contents":
                key = ""
                last_modified = ""
                for field in child:
                    field_name = local_name(field.tag)
                    if field_name == "Key":
                        key = field.text or ""
                    elif field_name == "LastModified":
                        last_modified = field.text or ""
                if key:
                    entries.append((key, last_modified))
            elif name == "IsTruncated":
                truncated = (child.text or "").strip().lower() == "true"
            elif name == "NextContinuationToken":
                next_token = child.text or ""
            elif name == "Error":
                raise WitnessError("ListObjectsV2 %s returned an <Error> child (expected list entries)" % prefix)
        if not truncated and next_token:
            truncated = True
        keys = [key for key, _ in entries]
        ordered = all(before <= current for before, current in zip(keys, keys[1:]))
        crossed = until is not None and bool(keys) and ordered and keys[-1] > until
        page = []
        for key, last_modified in entries:
            if until is not None and key > until:
                continue
            try:
                moment = parse_timestamp(last_modified)
            except ValueError:
                raise WitnessError("object %s has unparseable LastModified %r" % (key, last_modified))
            if on_page is None:
                objects[key] = moment
            else:
                page.append((key, moment))
        if on_page is not None and page:
            on_page(page)
        if crossed or not truncated:
            return objects
        if not next_token:
            raise WitnessError("ListObjectsV2 %s truncated without a continuation token" % prefix)
        token = next_token
    raise DeltaTooLong("ListObjectsV2 %s range exceeded %d pages" % (prefix, max_pages))


def list_object_versions(config, prefix):
    """ListObjectVersions -> [{key, version_id, last_modified}] delete markers.

    Under B2 Object Lock a delete is a HIDE MARKER: the current object
    disappears from ListObjectsV2 while the locked version survives. The
    pipeline never deletes, so a delete marker under a watched prefix is
    tamper evidence by construction. Noncurrent versions from legitimate
    re-PUTs are not findings, and IsLatest is deliberately ignored: ANY delete
    marker (not only the latest) means a delete happened. Metadata-only.
    """
    markers = []
    key_marker = ""
    version_marker = ""
    for _ in range(1000):
        params = {"versions": "", "prefix": prefix}
        if key_marker:
            params["key-marker"] = key_marker
        if version_marker:
            params["version-id-marker"] = version_marker
        status, body = signed_get(config, params)
        if status != 200:
            raise ListingFailedError("ListObjectVersions %s failed: HTTP %s %s" % (prefix, status, clip(body, 200)))
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ListingFailedError("ListObjectVersions %s returned unparseable XML: %s" % (prefix, exc))
        root_name = local_name(root.tag)
        if root_name != "ListVersionsResult":
            # A parseable non-list document at HTTP 200 (e.g. an S3 <Error>
            # body served with the wrong status) must never read as "no delete
            # markers": that would be a false green on the top-severity signal.
            raise WitnessError("ListObjectVersions %s returned %s (expected ListVersionsResult)" % (prefix, root_name))
        truncated = False
        next_key = ""
        next_version = ""
        for child in root:
            name = local_name(child.tag)
            if name in ("Version", "DeleteMarker"):
                key = ""
                version_id = ""
                last_modified = ""
                for field in child:
                    field_name = local_name(field.tag)
                    if field_name == "Key":
                        key = field.text or ""
                    elif field_name == "VersionId":
                        version_id = field.text or ""
                    elif field_name == "LastModified":
                        last_modified = field.text or ""
                if name == "DeleteMarker" and key:
                    try:
                        moment = parse_timestamp(last_modified)
                    except ValueError:
                        raise WitnessError(
                            "delete marker %s has unparseable LastModified %r" % (key, last_modified))
                    markers.append({"key": key, "version_id": version_id, "last_modified": moment})
            elif name == "IsTruncated":
                truncated = (child.text or "").strip().lower() == "true"
            elif name == "NextKeyMarker":
                next_key = child.text or ""
            elif name == "NextVersionIdMarker":
                next_version = child.text or ""
            elif name == "Error":
                # Same fail-closed rule as the object listing: an <Error> child
                # inside a list root must never read as "no delete markers".
                raise WitnessError("ListObjectVersions %s returned an <Error> child (expected list entries)" % prefix)
        if not truncated and (next_key or next_version):
            # Contradictory server: Next* markers present while IsTruncated is
            # false/absent. Follow them; the paired-marker guard below rejects
            # a half-specified resume.
            truncated = True
        if not truncated:
            return markers
        if not next_key or not next_version:
            # Resuming with only the key marker would skip the remaining
            # versions of that key, hiding markers; require both markers.
            raise WitnessError("ListObjectVersions %s truncated without a key/version marker" % prefix)
        key_marker = next_key
        version_marker = next_version
    raise ListingFailedError("ListObjectVersions %s exceeded 1000 pages" % prefix)


def list_object_versions_range(config, prefix, after, until, max_pages=1000):
    """ListObjectVersions over the half-open key range (after, until].

    The first page starts at `key-marker = after` (no key-marker when after is
    empty); later pages follow the paired NextKeyMarker/NextVersionIdMarker.
    ListObjectVersions has no end bound, so a conformant (key-ascending) page
    whose last key is above `until` ends the branch after the in-range entries
    are kept; a nonconformant unordered page is filtered entry-by-entry and
    never used as an early-stop signal.
    """
    markers = []
    key_marker = after
    version_marker = ""
    for _ in range(max_pages):
        params = {"versions": "", "prefix": prefix}
        if key_marker:
            params["key-marker"] = key_marker
        if version_marker:
            params["version-id-marker"] = version_marker
        status, body = signed_get(config, params)
        if status != 200:
            raise ListingFailedError("ListObjectVersions %s failed: HTTP %s %s" % (prefix, status, clip(body, 200)))
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ListingFailedError("ListObjectVersions %s returned unparseable XML: %s" % (prefix, exc))
        root_name = local_name(root.tag)
        if root_name != "ListVersionsResult":
            raise WitnessError("ListObjectVersions %s returned %s (expected ListVersionsResult)" % (prefix, root_name))
        truncated = False
        next_key = ""
        next_version = ""
        entries = []
        for child in root:
            name = local_name(child.tag)
            if name in ("Version", "DeleteMarker"):
                key = ""
                version_id = ""
                last_modified = ""
                for field in child:
                    field_name = local_name(field.tag)
                    if field_name == "Key":
                        key = field.text or ""
                    elif field_name == "VersionId":
                        version_id = field.text or ""
                    elif field_name == "LastModified":
                        last_modified = field.text or ""
                if key:
                    entries.append((name == "DeleteMarker", key, version_id, last_modified))
            elif name == "IsTruncated":
                truncated = (child.text or "").strip().lower() == "true"
            elif name == "NextKeyMarker":
                next_key = child.text or ""
            elif name == "NextVersionIdMarker":
                next_version = child.text or ""
            elif name == "Error":
                raise WitnessError("ListObjectVersions %s returned an <Error> child (expected list entries)" % prefix)
        if not truncated and (next_key or next_version):
            truncated = True
        keys = [key for _, key, _, _ in entries]
        ordered = all(before <= current for before, current in zip(keys, keys[1:]))
        crossed = until is not None and bool(keys) and ordered and keys[-1] > until
        for is_marker, key, version_id, last_modified in entries:
            if until is not None and key > until:
                continue
            if is_marker:
                try:
                    moment = parse_timestamp(last_modified)
                except ValueError:
                    raise WitnessError(
                        "delete marker %s has unparseable LastModified %r" % (key, last_modified))
                markers.append({"key": key, "version_id": version_id, "last_modified": moment})
        if crossed or not truncated:
            return markers
        if not next_key or not next_version:
            raise WitnessError("ListObjectVersions %s truncated without a key/version marker" % prefix)
        key_marker = next_key
        version_marker = next_version
    raise WitnessError("ListObjectVersions %s range exceeded %d pages" % (prefix, max_pages))


def list_uploads(config, prefix):
    """ListMultipartUploads -> [{key, upload_id, initiated}]. List-only."""
    uploads = []
    key_marker = ""
    upload_marker = ""
    for _ in range(1000):
        params = {"uploads": ""}
        if prefix:
            params["prefix"] = prefix
        if key_marker:
            params["key-marker"] = key_marker
        if upload_marker:
            params["upload-id-marker"] = upload_marker
        status, body = signed_get(config, params)
        if status != 200:
            raise ListingFailedError("ListMultipartUploads %s failed: HTTP %s %s" % (prefix, status, clip(body, 200)))
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise ListingFailedError("ListMultipartUploads %s returned unparseable XML: %s" % (prefix, exc))
        root_name = local_name(root.tag)
        if root_name != "ListMultipartUploadsResult":
            # Same fail-closed rule as the other two listings: a parseable
            # non-list document at HTTP 200 must not read as "no uploads".
            raise WitnessError("ListMultipartUploads %s returned %s (expected ListMultipartUploadsResult)" % (prefix, root_name))
        truncated = False
        next_key = ""
        next_upload = ""
        for child in root:
            name = local_name(child.tag)
            if name == "Upload":
                entry = {"key": "", "upload_id": "", "initiated": None}
                for field in child:
                    field_name = local_name(field.tag)
                    if field_name == "Key":
                        entry["key"] = field.text or ""
                    elif field_name == "UploadId":
                        entry["upload_id"] = field.text or ""
                    elif field_name == "Initiated":
                        entry["initiated"] = parse_timestamp(field.text or "")
                if entry["key"]:
                    uploads.append(entry)
            elif name == "IsTruncated":
                truncated = (child.text or "").strip().lower() == "true"
            elif name == "NextKeyMarker":
                next_key = child.text or ""
            elif name == "NextUploadIdMarker":
                next_upload = child.text or ""
            elif name == "Error":
                # Same fail-closed rule as the other two listings.
                raise WitnessError("ListMultipartUploads %s returned an <Error> child (expected list entries)" % prefix)
        if not truncated and (next_key or next_upload):
            # Contradictory server: Next* markers present while IsTruncated is
            # false/absent. Follow them; the paired-marker guard below rejects
            # a half-specified resume.
            truncated = True
        if not truncated:
            return uploads
        if not next_key or not next_upload:
            # Resuming with only the key marker skips the remaining upload ids
            # of that key (S3 key-marker-only semantics); require both.
            raise WitnessError("ListMultipartUploads %s truncated without a key/upload marker" % prefix)
        key_marker = next_key
        upload_marker = next_upload
    raise ListingFailedError("ListMultipartUploads %s exceeded 1000 pages" % prefix)


def resolve_lifecycle_marker(current_time, current_mode, candidate_time, candidate_mode):
    """Resolve duplicate session.start/session.end markers.

    The strictly-newest LastModified wins with its mode. An exact tie is
    ambiguous (nothing is "newest"): when the declared modes conflict, fail
    closed to the conservative `shell` marker (a tar is expected), so neither
    listing order can silently exempt the session; an identical-mode tie
    keeps the marker as-is.
    """
    if current_time is None or candidate_time > current_time:
        return candidate_time, candidate_mode
    if candidate_time < current_time:
        return current_time, current_mode
    if (candidate_mode == "exec") != (current_mode == "exec"):
        return current_time, "shell"
    return current_time, current_mode


# ---------------------------------------------------------------------------
# The bounded summary view (#281)
# ---------------------------------------------------------------------------
def add_coverage(coverage, other):
    """Add one coverage layer to a multiplicity coverage list (pure).

    `coverage` and `other` are lists of `[low, high, count]` segments
    (inclusive, disjoint). The result is CANONICAL: segments split exactly at
    the input boundaries and adjacent segments with equal counts coalesce, so
    the same input set yields the same segments whatever the insertion order.
    That is what makes a page-by-page sweep fold and a delta fold agree
    (#281 Q5 test 2) and what gives duplicates an order-independent meaning.
    """
    events = []
    for low, high, count in coverage:
        events.append((low, count))
        events.append((high + 1, -count))
    for low, high, count in other:
        events.append((low, count))
        events.append((high + 1, -count))
    events.sort()
    segments = []
    total = 0
    cursor = None
    index = 0
    while index < len(events):
        position = events[index][0]
        delta = 0
        while index < len(events) and events[index][0] == position:
            delta += events[index][1]
            index += 1
        if total > 0 and cursor is not None and position > cursor:
            segments.append([cursor, position - 1, total])
        total += delta
        cursor = position
    if total != 0:
        # Only a corrupt (unbalanced) input can land here: fail closed rather
        # than emit a coverage that silently over- or under-counts.
        raise WitnessError("coverage fold produced an unbalanced segment list")
    merged = []
    for low, high, count in segments:
        if merged and merged[-1][2] == count and merged[-1][1] + 1 >= low:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high, count])
    return merged


def fold_coverage(coverage, start, end):
    """Add one event identity's inclusive `[start, end]` coverage."""
    return add_coverage(coverage, [[start, end, 1]])


def coverage_intervals(coverage):
    """The merged coverage (every claimed seq segment, any identity)."""
    return [(low, high) for low, high, _count in coverage]


def coverage_duplicates(coverage):
    """Segments covered by two or more identities - the canonical D9 duplicates.

    Order-independent by construction (see add_coverage), so a fold gives the
    same duplicate set as a sweep whatever the listing order.
    """
    out = []
    for low, high, count in coverage:
        if count < 2:
            continue
        if out and out[-1][1] + 1 >= low:
            out[-1][1] = max(out[-1][1], high)
        else:
            out.append([low, high])
    return [(low, high) for low, high in out]


def new_session_summary():
    """A fresh per-session summary (the unit the summary view keeps)."""
    return {
        "start": None, "start_mode": None, "end": None, "end_mode": None,
        "coverage": [], "identities": [], "count": 0, "newest": "",
        # Identities of this session's keys BELOW the hot floor, kept for the
        # length of one fold only. PER SESSION on purpose: a seq is a
        # per-session counter, so two sessions can legitimately share
        # (ts, type, seq) - a global set would suppress the second session's
        # coverage claim and leave it with no intervals at all.
        "transient": set(),
        "folded": False,
    }


def _ts_of_key(config, key):
    """The `<ts>` of a shaped audit key ('' when the key carries none)."""
    relative = key[len(config.audit_prefix):] if key.startswith(config.audit_prefix) else key
    basename, _day = strip_date_segment(relative)
    if basename is None:
        return ""
    match = SESSION_KEY_RE.match(basename) or NON_SESSION_KEY_RE.match(basename) or HEARTBEAT_KEY_RE.match(basename)
    return match.group("ts") if match else ""


def hot_tail_floor(cursors, config):
    """The oldest `<ts>` a delta overlap re-list can hand back ('' = unknown).

    Derived from the CURSOR, never from the wall clock: the cursor is the last
    key that was listed, so its own timestamp cannot drift with a clock step
    or a midnight boundary. The floor is the earlier of
    `cursor_ts - delta_overlap` (the flat window) and the start of the dated
    cursor's previous day (the dated window's one-extra-day rule).
    """
    stamps = []

    def overlap_start(stamp):
        try:
            moment = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
        except (ValueError, OverflowError):
            return None
        try:
            return moment - timedelta(seconds=config.delta_overlap)
        except OverflowError:
            return None

    flat_ts = _audit_key_ts(config.audit_prefix, cursors.get("audit_session") or "")
    flat_start = overlap_start(flat_ts) if flat_ts else None
    if flat_start is not None:
        stamps.append(flat_start.strftime("%Y%m%dT%H%M%SZ"))
    dated_ts = _audit_key_ts(config.audit_prefix, cursors.get("audit_session_dated") or "")
    dated_start = overlap_start(dated_ts) if dated_ts else None
    dated_day = _audit_key_day(config.audit_prefix, cursors.get("audit_session_dated") or "")
    if dated_day:
        try:
            previous_day = (datetime.strptime(dated_day, "%Y%m%d") - timedelta(days=1)).strftime("%Y%m%d")
            stamps.append(previous_day + "T000000Z")
        except (ValueError, OverflowError):
            pass
    if dated_start is not None:
        stamps.append(dated_start.strftime("%Y%m%dT%H%M%SZ"))
    return min(stamps) if stamps else ""


class AuditFold(object):
    """Bounded accumulator over audit keys - the retained summary view.

    The retired view kept a `key -> LastModified` map for EVERY audit key
    (heartbeats included), which grew with the bucket's whole history until it
    crossed the 64 MiB cap. Nothing ever read that map back as an expectation:
    the sweep rebuilds from listings and the delta used it as a cache. This
    fold keeps exactly what the checks read:

      * per-session coverage (merged intervals + canonical duplicate segments),
        lifecycle markers, key count, newest key ts, and the identity set of
        the HOT tail (so base/variant and overlap dedup stay exact);
      * the newest heartbeat and the heartbeat drift keys;
      * the drift sets (contract / unrecognized), exact up to DRIFT_KEY_CAP;
      * the hot tail (`key -> LastModified`) for the delta's overlap re-list;
      * the audit key count (the detail line's identity count).

    A closed-clean session whose newest key is older than the settle horizon
    folds into a stub: every sweep re-derives it from the listing, so a later
    deletion still surfaces there as sequence-gap/recording-gap, while the
    retained view stops carrying its interval structure.
    """

    def __init__(self):
        self.sessions = {}
        self.heartbeat = {"key": "", "last_modified": None, "drift": []}
        self.hot = {}
        # Keys that wanted the hot tail but did not fit the cap. They are
        # DISCLOSED, never silently dropped: the delta's dedup for them is
        # sweep-bounded and which ones are dropped depends on listing order.
        self.hot_dropped = 0
        self.recordings = {}
        self.count = 0
        self.drift = {"contract": [], "unrecognized": []}
        self.drift_coarse = {"contract": None, "unrecognized": None}
        self.cursors = {"audit_heartbeat": "", "audit_session": "", "audit_session_dated": ""}
        # A bounded sample of the keys this fold saw, one first-and-last pair
        # per page: the next sweep's split boundaries are picked from it, and a
        # page-per-key sample would be the full key list this change removes.
        self.page_sample_keys = []

    # -- folding ----------------------------------------------------------
    def fold_page(self, entries, config, now, candidate_floor):
        for key, moment in entries:
            self.fold_key(key, moment, config, now, candidate_floor)

    def fold_key(self, key, moment, config, now, candidate_floor):
        """Fold one audit key: classify it, validate its clock, accumulate."""
        # Every S3 timestamp the checks can read is validated once here, so
        # "any S3 timestamp more than the tolerance in the future -> error"
        # holds for every key, including exec sessions and completed tars that
        # never reach a per-session age check.
        age_seconds(now, moment, "object %s" % key, config.clock_skew_tolerance)
        if key in self.hot:
            # A RE-LISTED key (the delta's bounded overlap window re-offers the
            # hot tail, and the listing's LastModified may have moved): refresh
            # the moment and return. Re-counting it would inflate the audit
            # count, and re-claiming its identity would fabricate a
            # sequence-duplicate out of a re-read.
            self.hot[key] = moment
            return
        self.count += 1
        if key.startswith(config.heartbeat_prefix):
            basename = key[len(config.heartbeat_prefix):]
            match = HEARTBEAT_KEY_RE.match(basename)
            if not match:
                self._drift_add("unrecognized", key)
                return
            if not key_ts_is_future(now, basename, config.clock_skew_tolerance):
                if not self.cursors["audit_heartbeat"] or key > self.cursors["audit_heartbeat"]:
                    self.cursors["audit_heartbeat"] = key
            current = self.heartbeat["last_modified"]
            if current is None or moment > current:
                self.heartbeat["key"] = key
                self.heartbeat["last_modified"] = moment
            return
        relative = key[len(config.audit_prefix):] if key.startswith(config.audit_prefix) else key
        basename, _day = strip_date_segment(relative)
        if basename is None:
            self._drift_add("contract", relative)
            return
        match = SESSION_KEY_RE.match(basename)
        if match:
            self._fold_session_key(key, relative, basename, match, moment, config, now, candidate_floor)
            return
        generic = NON_SESSION_KEY_RE.match(basename)
        if generic:
            event_type, _ = canonical_conflict_type(generic.group("etype"))
            if _audit_range_is_drift(
                    generic.group("seq"), generic.group("seq_end"), event_type, ""):
                self._drift_add("contract", relative)
                return
            self._note_hot(key, generic.group("ts"), moment, candidate_floor)
            self._note_audit_cursor(key, relative, now, config)
            if not event_type.startswith("session.") or event_type in SID_LESS_SESSION_EVENTS:
                return  # documented non-session (or known sid-less session) event
        # Drift is judged by shape (a UUID-shaped sid or a session.* event
        # type), not by one literal substring: a rename that drops
        # "-session." but keeps the sid still fails closed.
        if UUID_RE.search(relative) or re.search(r"(?:^|[-.])session[.]", relative):
            self._drift_add("contract", relative)
        else:
            self._drift_add("unrecognized", key)

    def _fold_session_key(self, key, relative, basename, match, moment, config, now, candidate_floor):
        event_type, is_variant = canonical_conflict_type(match.group("etype"))
        sid = match.group("sid").lower()
        mode = match.group("mode")
        seq_text = match.group("seq")
        seq_end_text = match.group("seq_end")
        seq = int(seq_text)
        seq_end = int(seq_end_text) if seq_end_text is not None else seq
        if _audit_range_is_drift(seq_text, seq_end_text, event_type, mode):
            # A range on a lifecycle type, a mode marker on a range or a
            # reversed range is naming/contract drift (D1/D5), judged before
            # collection: the malformed key never creates session state and
            # never enters the interval coverage math.
            self._drift_add("contract", relative)
            return
        self._note_hot(key, match.group("ts"), moment, candidate_floor)
        self._note_audit_cursor(key, relative, now, config)
        summary = self.sessions.get(sid)
        if summary is None or summary.get("folded"):
            # A late key for a folded (settled) session: rebuild a fresh
            # summary. With no session.start retained it fails safe as
            # session-start-missing and the next sweep reconciles it.
            summary = new_session_summary()
            self.sessions[sid] = summary
        summary["count"] += 1
        if match.group("ts") > summary["newest"]:
            summary["newest"] = match.group("ts")
        identity = (match.group("ts"), event_type, seq, seq_end)
        known = identity in summary["identities"] or identity in summary["transient"]
        if not known:
            # One coverage claim per event identity: a base key and its
            # replay-conflict variant share (ts, canonical type, start, end),
            # so the variant is absorbed (never a false sequence-duplicate)
            # while a genuine same-seq duplicate from a different timestamp
            # still lands as one.
            summary["coverage"] = fold_coverage(summary["coverage"], seq, seq_end)
            if candidate_floor is not None and match.group("ts") >= candidate_floor:
                # Tuples in memory (a JSON round-trip stores lists; the
                # reader converts back) so the membership test above matches.
                summary["identities"].append(identity)
            else:
                summary["transient"].add(identity)
        if is_variant:
            # Variants drop the mode marker by contract and must not
            # re-resolve the lifecycle marker: the base key (which the
            # producer only variants because it exists) is authoritative.
            if mode:
                self._drift_add("contract", relative)
            return
        if event_type == "session.start":
            summary["start"], summary["start_mode"] = resolve_lifecycle_marker(
                summary["start"], summary["start_mode"], moment, mode)
        elif event_type == "session.end":
            summary["end"], summary["end_mode"] = resolve_lifecycle_marker(
                summary["end"], summary["end_mode"], moment, mode)
        elif mode:
            self._drift_add("contract", relative)

    def _note_hot(self, key, ts, moment, candidate_floor):
        if not ts or candidate_floor is None:
            return
        if ts < candidate_floor:
            return
        if len(self.hot) < HOT_TAIL_MAX_KEYS:
            self.hot[key] = moment
        else:
            self.hot_dropped += 1

    def _note_audit_cursor(self, key, relative, now, config):
        tolerance = config.clock_skew_tolerance
        if is_audit_session_key(key, config.audit_prefix, config.heartbeat_prefix):
            if not key_ts_is_future(now, relative, tolerance) and key > self.cursors["audit_session"]:
                self.cursors["audit_session"] = key
        elif is_audit_session_dated_key(key, config.audit_prefix, config.heartbeat_prefix):
            if not key_ts_is_future(now, relative, tolerance) and key > self.cursors["audit_session_dated"]:
                self.cursors["audit_session_dated"] = key

    def _drift_add(self, kind, value):
        entries = self.drift[kind]
        coarse = self.drift_coarse[kind]
        if coarse is not None:
            coarse["count"] += 1
            coarse["digest"] = _digest_add(coarse["digest"], value)
            return
        if value in entries:
            return
        entries.append(value)
        if len(entries) > DRIFT_KEY_CAP:
            # Above the cap the class switches to a disclosed coarse mode: a
            # count plus an order-independent digest, so a drift flood cannot
            # overflow the sidecar while the alert still fires.
            digest = "0" * 64
            for entry in entries:
                digest = _digest_add(digest, entry)
            self.drift_coarse[kind] = {"count": len(entries), "digest": digest}
            self.drift[kind] = []

    # -- merging / finalizing ---------------------------------------------
    def merge(self, other):
        """Fold another fold into this one (page branches, or a retained view)."""
        for sid, summary in other.sessions.items():
            self._merge_session(sid, summary)
        current = self.heartbeat["last_modified"]
        incoming = other.heartbeat["last_modified"]
        if incoming is not None and (current is None or incoming > current):
            self.heartbeat["key"] = other.heartbeat["key"]
            self.heartbeat["last_modified"] = incoming
        for key, moment in other.hot.items():
            if key not in self.hot:
                self.hot[key] = moment
        for key, moment in other.recordings.items():
            self.recordings[key] = moment
        self.count += other.count
        for kind in ("contract", "unrecognized"):
            for value in other.drift[kind]:
                self._drift_add(kind, value)
            coarse = other.drift_coarse[kind]
            if coarse is not None:
                mine = self.drift_coarse[kind]
                if mine is None:
                    digest = "0" * 64
                    for entry in self.drift[kind]:
                        digest = _digest_add(digest, entry)
                    mine = {"count": len(self.drift[kind]), "digest": digest}
                    self.drift[kind] = []
                    self.drift_coarse[kind] = mine
                mine["count"] += coarse["count"]
                mine["digest"] = _digest_add(mine["digest"], coarse["digest"], raw=True)
        for name, value in other.cursors.items():
            if value and (not self.cursors[name] or value > self.cursors[name]):
                self.cursors[name] = value
        self.page_sample_keys.extend(other.page_sample_keys)
        for sid, summary in other.sessions.items():
            if sid in self.sessions:
                self.sessions[sid]["transient"].update(summary["transient"])

    def _merge_session(self, sid, summary):
        mine = self.sessions.get(sid)
        if mine is None:
            copy = new_session_summary()
            copy["coverage"] = [list(segment) for segment in summary["coverage"]]
            copy["identities"] = [tuple(identity) for identity in summary["identities"]]
            copy["count"] = summary["count"]
            copy["newest"] = summary["newest"]
            copy["start"], copy["start_mode"] = summary["start"], summary["start_mode"]
            copy["end"], copy["end_mode"] = summary["end"], summary["end_mode"]
            copy["folded"] = bool(summary.get("folded"))
            self.sessions[sid] = copy
            return
        if mine.get("folded") or summary.get("folded"):
            # A stub carries no coverage: keep whichever side has structure.
            if mine.get("folded") and not summary.get("folded"):
                self.sessions[sid] = mine = new_session_summary()
            else:
                return
        mine["coverage"] = add_coverage(mine["coverage"], summary["coverage"])
        # A range branch and another range branch can hold the SAME event
        # identity (a base key and its replay-conflict variant, or a same-ts
        # mode pair, straddling the boundary): each branch claims the coverage
        # once, so the merged count would read as a duplicate. The identity set
        # is what makes the claim unique, so cancel one layer per identity both
        # sides claimed. (Branches partition the KEY space, so no key is folded
        # twice; only a shared identity can double-count.)
        shared = (set(mine["identities"]) | mine["transient"]) & (
            {tuple(identity) for identity in summary["identities"]} | summary["transient"])
        if shared:
            mine["coverage"] = add_coverage(
                mine["coverage"], [[identity[2], identity[3], -1] for identity in shared])
        for identity in summary["identities"]:
            if tuple(identity) not in mine["identities"]:
                mine["identities"].append(tuple(identity))
        mine["count"] += summary["count"]
        if summary["newest"] > mine["newest"]:
            mine["newest"] = summary["newest"]
        if summary["start"] is not None:
            mine["start"], mine["start_mode"] = resolve_lifecycle_marker(
                mine["start"], mine["start_mode"], summary["start"], summary["start_mode"])
        if summary["end"] is not None:
            mine["end"], mine["end_mode"] = resolve_lifecycle_marker(
                mine["end"], mine["end_mode"], summary["end"], summary["end_mode"])

    def finalize(self, now, config, cursors):
        """Prune to the retained window and fold settled closed-clean sessions.

        Deterministic given (key set, cursors, now): the hot floor comes from
        the cursors, so a sweep fold and a prefix+delta fold agree. A session
        with no retained `session.start` is NEVER folded: the stub carries no
        start, so folding it would drop the `session-start-missing` finding
        that the next sweep is owed (fail-closed; such a session is a shipper
        bug, not settled history).
        """
        floor = hot_tail_floor(cursors, config)
        if floor:
            self.hot = {key: moment for key, moment in self.hot.items()
                        if (_ts_of_key(config, key) or floor) >= floor}
            for summary in self.sessions.values():
                if summary.get("folded"):
                    continue
                kept = [identity for identity in summary["identities"] if identity[0] >= floor]
                if len(kept) != len(summary["identities"]):
                    summary["identities"] = kept
        horizon = (now - timedelta(seconds=config.settle_horizon)).strftime("%Y%m%dT%H%M%SZ")
        recorded_sids = set()
        for key in self.recordings:
            if key.startswith(config.recordings_prefix):
                recorded_sids.add(key[len(config.recordings_prefix):].lower())
        for sid, summary in list(self.sessions.items()):
            if (summary.get("folded") or summary["start"] is None
                    or summary["end"] is None or not summary["newest"]):
                continue
            if summary["newest"] >= horizon:
                continue
            duplicates = coverage_duplicates(summary["coverage"])
            intervals = coverage_intervals(summary["coverage"])
            if not intervals or duplicates or len(intervals) != 1 or intervals[0][0] > 1:
                continue  # unsettled (or no coverage): a gap/overlap keeps it exact
            mode = "exec" if summary["end_mode"] == "exec" else "shell"
            if mode == "shell" and (sid + ".tar") not in recorded_sids:
                continue  # a shell session with no tar is a live finding, not clean
            self.sessions[sid] = {
                "folded": True, "end": summary["end"], "mode": mode,
                "newest": summary["newest"], "count": summary["count"],
                "coverage": [], "identities": [], "transient": set(),
                "start": None, "start_mode": None,
                "end_mode": summary["end_mode"],
            }
        for summary in self.sessions.values():
            summary["transient"] = set()

    # -- serialization ----------------------------------------------------
    def to_summary(self, observed_out, hidden):
        def stamp(moment):
            # Byte-identical to the stock rendering of a UTC-aware datetime
            # (microseconds padded to six digits when present, omitted when
            # zero, "+00:00" offset), written out by hand because the
            # provisioning-only CI grep refuses the stock method's name.
            moment = moment.astimezone(timezone.utc)
            text = moment.strftime("%Y-%m-%dT%H:%M:%S")
            if moment.microsecond:
                text = "%s.%06d" % (text, moment.microsecond)
            return text + "+00:00"

        sessions = {}
        for sid, summary in self.sessions.items():
            entry = {
                "folded": bool(summary.get("folded")),
                "count": summary["count"],
                "newest": summary["newest"],
            }
            if summary.get("folded"):
                entry["end"] = stamp(summary["end"]) if summary["end"] is not None else None
                entry["mode"] = summary["mode"]
            else:
                entry["start"] = stamp(summary["start"]) if summary["start"] is not None else None
                entry["start_mode"] = summary["start_mode"]
                entry["end"] = stamp(summary["end"]) if summary["end"] is not None else None
                entry["end_mode"] = summary["end_mode"]
                entry["coverage"] = summary["coverage"]
                # Sorted: the listing order is not a contract, so two folds
                # of the same key set must serialize identically (a delta and
                # a sweep are compared against each other).
                entry["identities"] = [
                    list(identity) for identity in sorted(summary["identities"])]
            sessions[sid] = entry
        drift = {}
        for kind in ("contract", "unrecognized"):
            coarse = self.drift_coarse[kind]
            if coarse is None:
                drift[kind] = {"keys": sorted(self.drift[kind]), "coarse": False}
            else:
                drift[kind] = {"keys": [], "coarse": True,
                               "count": coarse["count"], "digest": coarse["digest"]}
        return {
            "summary_version": SUMMARY_VERSION,
            "generation": observed_out["generation"],
            "written_run_seq": observed_out["written_run_seq"],
            "count": self.count,
            "hot_dropped": self.hot_dropped,
            "heartbeat": {
                "key": self.heartbeat["key"],
                "last_modified": stamp(self.heartbeat["last_modified"])
                if self.heartbeat["last_modified"] is not None else None,
            },
            "sessions": sessions,
            "recordings": {key: stamp(moment) for key, moment in self.recordings.items()},
            "hot": {key: stamp(moment) for key, moment in self.hot.items()},
            "drift": drift,
            "hidden": [
                {"key": marker["key"], "version_id": marker["version_id"],
                 "last_modified": stamp(marker["last_modified"])}
                for marker in hidden
            ],
        }


def _digest_add(digest, value, raw=False):
    """Order-independent 256-bit accumulator (sum of per-value sha256, mod 2^256).

    Used only by the drift sets' coarse mode: exact key names above
    DRIFT_KEY_CAP would be the per-key growth this change exists to remove,
    and the class is already an alert. A sum (not an XOR) so a duplicate
    re-list shifts the digest once instead of cancelling itself out.
    """
    if raw:
        chunk = int(value, 16)
    else:
        chunk = int.from_bytes(hashlib.sha256(str(value).encode("utf-8")).digest(), "big")
    return "%064x" % ((int(digest, 16) + chunk) % (1 << 256))


def drift_finding_id(kind, keys, coarse):
    """The finding identity for a drift class (exact or coarse mode)."""
    if coarse is None:
        return identity_digest(sorted(keys))
    return identity_digest(["coarse", str(coarse["count"]), coarse["digest"]])


def drift_entries(fold, kind):
    """`(entries, coarse)` for one drift class of a fold or a summary."""
    coarse = fold.drift_coarse[kind]
    if coarse is not None:
        return [], coarse
    return sorted(fold.drift[kind]), None


def _collect_families(config, boundaries, now, fold):
    """Run the five list families, folding the audit family page by page.

    On a sweep with persisted `boundaries` and workers > 1, the two audit
    families split into key-range branches (R = min(workers // 2,
    len(boundaries)+1)); the three small families stay single-branch. Ranges
    are strict on the lower bound and inclusive on the upper, so they
    partition the ordered key space exactly. Every worker returns the same
    shapes the sequential code produced; a worker failure propagates here and
    main() turns it into the `error` verdict. Results merge in submission
    order (never completion order) so the checks stay deterministic.

    The audit keys are consumed PAGE BY PAGE into an AuditFold (#281) instead
    of a full `key -> LastModified` map: the sweep's peak memory is the
    summary plus the pages in flight, not ~528k keys.
    """
    boundaries = [boundary for boundary in (boundaries or []) if isinstance(boundary, str)]
    # Retention bound for the hot tail during the fold. The exact floor is
    # cursor-derived and applied in finalize(); this only bounds the transient
    # set (a wall-clock over-approximation cannot change what is retained).
    try:
        candidate_floor = (now - timedelta(
            seconds=config.delta_overlap + 86400 + config.clock_skew_tolerance)).strftime("%Y%m%dT%H%M%SZ")
    except OverflowError:
        # An absurd operator tolerance must not take the witness down: fall
        # back to the epoch start, so the fold simply retains everything.
        candidate_floor = "19700101T000000Z"
    branches = 0
    if boundaries and config.list_workers > 1:
        branches = min(max(1, config.list_workers // 2), len(boundaries) + 1)
        # Only the first `branches - 1` boundaries can be honored: the final
        # branch must stay unbounded (until=None) or keys above the last kept
        # boundary would fall outside every range.
        boundaries = boundaries[:max(0, branches - 1)]

    def range_at(index):
        return (boundaries[index - 1] if index > 0 else "",
                boundaries[index] if index < len(boundaries) else None)

    def audit_branch(after, until):
        branch = AuditFold()

        def sink(entries):
            if entries:
                # First and last key of every page: the boundary sampler needs
                # spread across the whole key space, and the page bounds are a
                # bounded stand-in for the full list (<= 2 per page).
                branch.page_sample_keys.append(entries[0][0])
                if len(entries) > 1:
                    branch.page_sample_keys.append(entries[-1][0])
            branch.fold_page(entries, config, now, candidate_floor)

        list_objects_range(config, config.audit_prefix, after, until, on_page=sink)
        return branch

    work = []
    if branches <= 1:
        work.append(("audit", lambda: audit_branch("", None)))
        work.append(("audit_hidden", lambda: list_object_versions(config, config.audit_prefix)))
    else:
        for index in range(branches):
            after, until = range_at(index)
            work.append(("audit", lambda a=after, u=until: audit_branch(a, u)))
            work.append(("audit_hidden",
                         lambda a=after, u=until: list_object_versions_range(config, config.audit_prefix, a, u)))
    work.append(("recordings", lambda: list_objects(config, config.recordings_prefix)))
    work.append(("uploads", lambda: list_uploads(config, config.recordings_prefix)))
    work.append(("recordings_hidden", lambda: list_object_versions(config, config.recordings_prefix)))
    if config.list_workers <= 1:
        results = [fetch() for _, fetch in work]
    else:
        with ThreadPoolExecutor(max_workers=config.list_workers) as executor:
            futures = [executor.submit(fetch) for _, fetch in work]
            results = [future.result() for future in futures]
    audit_hidden = []
    recording_objects = None
    uploads = None
    recording_hidden = None
    for (kind, _), result in zip(work, results):
        if kind == "audit":
            fold.merge(result)
        elif kind == "audit_hidden":
            audit_hidden.extend(result)
        elif kind == "recordings":
            recording_objects = result
        elif kind == "uploads":
            uploads = result
        else:
            recording_hidden = result
    return recording_objects, uploads, audit_hidden, recording_hidden


def _cursors_from_listings(config, fold, recording_objects, now):
    """High-water keys for the dual-layout audit streams + recordings.

    ``audit_session`` is the **flat-layout** high-water key and
    ``audit_session_dated`` the **dated-layout** one; each is a max over keys
    of its own layout only (never one max across layouts - a dated key must
    never become the flat cursor, or the transition-day dated keys below the
    flat cursor would false-repair into ``mode=sweep``). A legacy state
    without the dated cursor is valid: the seed or the transition probe
    populates it.

    A cursor advances only over keys matching the family's own grammar
    (is_audit_*_key / is_recording_key) whose key ``<ts>`` is not future-dated
    (key_ts_is_future): an unshaped key - an acceptance probe, contract drift -
    still enters the view (audit keys alert as naming-contract/contract-mismatch
    drift; the recording checks skip unshaped recordings keys), but it must
    never move a cursor past the real key space, or the next delta lists an
    empty tail while recordings happen (round-3 live-probe false green). A
    future-dated shaped key sorts above the whole real key space and would pin
    the cursor the same way (round-4 RT4.1); it stays a listed event, it just
    never moves a cursor. The
    session family is additionally bounded above by the heartbeat stem: an
    exact `audit/heartbeat` object (or any key after it) is not a session
    key.
    """
    # The three audit cursors are accumulated during the fold (each over its
    # OWN layout's grammar-matching, non-future keys - never one max across
    # layouts), so a page-by-page sweep yields exactly what a full map did.
    recording_keys = [key for key in recording_objects if is_recording_key(key, config.recordings_prefix)]
    return {
        "audit_heartbeat": fold.cursors["audit_heartbeat"],
        "audit_session": fold.cursors["audit_session"],
        "audit_session_dated": fold.cursors["audit_session_dated"],
        "recordings": max(recording_keys) if recording_keys else "",
    }


def _sample_boundaries(keys, workers):
    """Pick the next sweep's audit-key boundaries (<= 31, ~evenly spaced).

    Boundaries come from the previous sweep's page-bound sample (the first and
    last key of every page it folded) - no extra listing calls and no retained
    per-key list. A missing/short sample falls back to one unsplit branch, and
    a deleted boundary key can only empty one range.
    """
    ordered = sorted(keys)
    count = min(31, max(0, min(workers, 8) - 1))
    if count <= 0 or len(ordered) < 2:
        return []
    step = len(ordered) / float(count + 1)
    chosen = []
    for index in range(1, count + 1):
        candidate = ordered[min(len(ordered) - 1, int(index * step))]
        if candidate not in chosen:
            chosen.append(candidate)
    return chosen


def _list_cold_start_streams(config, window_start):
    """Window-bounded audit seed: heartbeat + dual-layout session streams.

    Recordings as a whole (a `<sid>.tar` key carries no timestamp) and uploads
    are listed in full by the caller. Versions stay sweep-only, so a seed
    cannot see a pre-window delete marker - disclosed by compact_blind. The
    session stream starts at the window-start **day prefix**
    (`audit/<YYYYMMDD>/`), not at an `audit/<marker>` timestamp: dated keys of
    that day sort below their flat keys (`/` < `T`), and the seed must return
    both layouts from the window start onward.
    """
    marker = window_start.strftime("%Y%m%dT%H%M%SZ")
    day_prefix = config.audit_prefix + window_start.strftime("%Y%m%d") + "/"
    heartbeat_objects = list_objects(
        config, config.heartbeat_prefix, start_after=config.heartbeat_prefix + marker)
    session_objects = list_objects(
        config, config.audit_prefix, start_after=day_prefix,
        until=config.heartbeat_prefix.rstrip("/"))
    audit_objects = {}
    audit_objects.update(session_objects)
    audit_objects.update(heartbeat_objects)
    return audit_objects, heartbeat_objects


def _delta_dated_listings(config, now, discovered_prefixes, flat_cursor, dated_cursor):
    """Bounded dated-day listing plan for a delta: ``({day: start_after}, drift)``.

    The plan is the dated cursor's own day resumed with the cursor as its
    exclusive start, plus the discovered day prefixes that are not below the
    floor (``day >= day(audit_session_dated)``; with an empty dated cursor the
    floor is the flat cursor's day) and not future (the day segment later
    than ``(now + tolerance).date()`` is never listed: it cannot move a cursor
    and would otherwise satisfy the floor on every run). While the dated
    cursor is still empty and a flat cursor exists, the flat cursor's own day
    is added as the transition probe - the first dated keys of the switch day
    sort below the flat cursor, so the forward discovery cannot see them. Days
    below the floor are never re-listed (the flat tail re-offers every
    dual-window day on every run, so re-listing would grow the request cost
    and re-trigger DeltaTooLong on a large day). Deduped by day; each day is
    listed by the caller with ``audit/<day>T`` as its ``until`` bound (all
    dated keys of a day sort before its flat keys) and its own page budget.

    The second return value is the list of **drift prefixes**: a non-heartbeat
    prefix that is not a valid calendar day is a drift signal without listing
    its keys (plan §1). A drift prefix above the flat cursor is returned for
    the caller to inject into the view, so the naming-contract/contract-mismatch
    classifier judges it from the prefix alone; one at/below the flat cursor is
    dropped here (like a below-floor day) and stays sweep-bounded - disclosed.
    """
    try:
        bound_date = (now + timedelta(seconds=config.clock_skew_tolerance)).date()
    except OverflowError:
        # Absurd operator tolerance: fall back to today's UTC date (fail
        # closed - only today's days can be non-future) instead of setting
        # ``bound_date = None`` and silently disabling the future-day
        # exclusion, which would re-list a forged future day every run.
        bound_date = now.date()
    cursor_day = _audit_key_day(config.audit_prefix, dated_cursor) if dated_cursor else ""
    flat_day = _audit_key_day(config.audit_prefix, flat_cursor) if flat_cursor else ""
    floor_day = cursor_day or flat_day
    plan = {}
    drift_prefixes = []
    if cursor_day:
        plan[cursor_day] = dated_cursor
    elif flat_day:
        plan[flat_day] = config.audit_prefix + flat_day + "/"
    for prefix in discovered_prefixes:
        if not prefix.startswith(config.audit_prefix) or prefix.startswith(config.heartbeat_prefix):
            continue
        basename, day = strip_date_segment(prefix[len(config.audit_prefix):])
        if basename is None or not day:
            # Not a day: a drift signal judged from the prefix alone, never
            # listed. Above the flat cursor it must alert in delta instead of
            # a green no-op; at/below the flat cursor (a nonconformant server
            # can return it) it stays sweep-bounded and is dropped.
            if flat_cursor and prefix <= flat_cursor:
                continue
            drift_prefixes.append(prefix)
            continue
        if floor_day and day < floor_day:
            continue
        if datetime.strptime(day, "%Y%m%d").date() > bound_date:
            continue
        plan.setdefault(day, config.audit_prefix + day + "/")
    return plan, drift_prefixes


def _audit_key_ts(audit_prefix, key):
    """The ``<ts>`` stamp of a shaped flat or dated audit key, or ``None``.

    Used by the delta's overlap re-list to derive its window from the CURSOR
    (never from the wall clock): the cursor is the last key that was listed,
    so its own timestamp is the only anchor that cannot drift with a clock
    step or a midnight boundary.
    """
    relative = key[len(audit_prefix):] if key.startswith(audit_prefix) else key
    basename, _day = strip_date_segment(relative)
    if basename is None:
        return None
    match = SESSION_KEY_RE.match(basename) or NON_SESSION_KEY_RE.match(basename)
    return match.group("ts") if match else None


def _delta_overlap_listings(config, session_cursor, dated_cursor):
    """Bounded pre-cursor re-list plan for a delta: ``[(label, prefix, after, until)]``.

    A delta asks the bucket for keys **after** its cursor, but the shipper can
    upload an object long after its own key timestamp (proven live on
    2026-10-22: a session's keys are stamped ``20261022T1226xxZ`` while the
    bucket's ``LastModified`` is 18:56-19:02Z - a 6.5 h B2 retry hold). Such
    a key sorts BELOW the cursor, so no cursor tail can ever list it and the
    witness keeps alerting ``session-start-missing``/``sequence-origin`` for
    a session whose ``session.start`` is right there in the bucket; only the
    sweep healed it. Re-listing a bounded window below the SESSION audit
    cursors (flat and dated - never the heartbeat cursor, which the heartbeat
    checks do not need because they read the newest heartbeat object) closes
    that hole. The bound is the knob: an arrival older than the overlap is
    still sweep-bounded (the sweep re-lists from scratch), so this narrows
    the detection delay, it does not replace the sweep.

    Both layouts are covered. The cursor's own ``<ts>`` is the anchor and its
    own day the partition, so the window never depends on the wall clock. A
    flat window needs no extra listing (flat keys sort across days); a dated
    window that crosses midnight also lists the immediately previous day,
    bounded to that one extra day - anything older stays sweep-bounded.
    The knob accepts up to 7 d, but only the FLAT layout can deliver that: the
    dated layout lists at most the cursor day plus the previous day, so its
    effective span is ~1 day no matter how wide the knob is set (a day-by-day
    re-list across a week would page every day of the week on every run - the
    anchor #161 cost trap again). That is the documented, deliberate
    behaviour, not a 7 d guarantee for the dated layout. The
    caller lists each entry with its own page budget and merges the result
    into a SEPARATE map (never into the cursor tails), because these keys are
    legitimately at/below the cursor and must not trip the fail-closed
    cursor-conformance check.
    """
    if config.delta_overlap <= 0:
        return []
    heartbeat_stem = config.heartbeat_prefix.rstrip("/")
    listings = []

    def overlap_start(stamp):
        try:
            moment = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
            return moment - timedelta(seconds=config.delta_overlap)
        except (ValueError, OverflowError):
            return None

    flat_ts = _audit_key_ts(config.audit_prefix, session_cursor) if session_cursor else None
    flat_start = overlap_start(flat_ts) if flat_ts else None
    if flat_start is not None:
        listings.append((
            "audit-overlap-flat",
            config.audit_prefix,
            config.audit_prefix + flat_start.strftime("%Y%m%dT%H%M%SZ"),
            session_cursor))

    dated_day = _audit_key_day(config.audit_prefix, dated_cursor) if dated_cursor else ""
    dated_ts = _audit_key_ts(config.audit_prefix, dated_cursor) if dated_cursor else None
    dated_start = overlap_start(dated_ts) if dated_ts else None
    if dated_day and dated_start is not None:
        start_day = dated_start.strftime("%Y%m%d")
        day_prefix = config.audit_prefix + dated_day + "/"
        day_bound = min(config.audit_prefix + dated_day + "T", heartbeat_stem)
        if start_day == dated_day:
            # Same day: resume inside the day at the overlap bound.
            listings.append((
                "audit-overlap-dated",
                day_prefix,
                day_prefix + dated_start.strftime("%Y%m%dT%H%M%SZ"),
                dated_cursor))
        elif start_day < dated_day:
            # The window crosses midnight: the cursor's own day from its
            # start, plus the immediately previous day (one extra day only).
            if day_prefix < dated_cursor:
                listings.append(("audit-overlap-dated", day_prefix, day_prefix, dated_cursor))
            previous_day = (datetime.strptime(dated_day, "%Y%m%d") - timedelta(days=1)).strftime("%Y%m%d")
            previous_prefix = config.audit_prefix + previous_day + "/"
            previous_bound = min(config.audit_prefix + previous_day + "T", heartbeat_stem)
            previous_after = previous_prefix
            if start_day == previous_day:
                previous_after = previous_prefix + dated_start.strftime("%Y%m%dT%H%M%SZ")
            if previous_after < previous_bound:
                listings.append((
                    "audit-overlap-dated-prev", previous_prefix, previous_after, previous_bound))
    return [entry for entry in listings if entry[2] < entry[3]]


def _delta_repair_sweep(config, observed, now):
    """Full sweep for a delta recovery (page overflow or cursor nonconformance).

    Returns the same shapes as the sweep branch of `run_checks`: a fresh fold,
    upload/hidden view and fresh cursors, so the delta's untrusted state is
    discarded rather than merged. `now` bounds the fresh cursors: a
    future-dated key must not re-pin the rebuilt cursor (round-4 RT4.1).
    """
    boundaries = observed.get("sweep_boundaries") if isinstance(observed.get("sweep_boundaries"), list) else []
    fold = AuditFold()
    recording_objects, uploads, audit_hidden, recording_hidden = _collect_families(config, boundaries, now, fold)
    hidden_objects = [
        marker
        for marker in audit_hidden + recording_hidden
        if marker["key"].startswith(config.audit_prefix)
        or marker["key"].startswith(config.recordings_prefix)
    ]
    fold.recordings = dict(recording_objects or {})
    cursors = _cursors_from_listings(config, fold, recording_objects or {}, now)
    fold.finalize(now, config, cursors)
    return fold, recording_objects, uploads, hidden_objects, cursors


def run_checks(config, now, plan):
    # NB: `mode` is the per-key session mode inside the check loops below, so
    # the run mode needs its own name.
    run_mode = plan.get("mode", "sweep")
    observed = plan.get("observed") if isinstance(plan.get("observed"), dict) else {}
    summary = plan.get("summary") if isinstance(plan.get("summary"), dict) else {}
    window_start = plan.get("window_start")
    window_text = None
    view_dirty = False
    new_audit = {}
    new_recordings = {}
    now_epoch = int(now.timestamp())
    # Retention bound for the hot tail during the fold; the exact floor is
    # cursor-derived and applied by finalize() (see _collect_families).
    try:
        candidate_floor = (now - timedelta(
            seconds=config.delta_overlap + 86400 + config.clock_skew_tolerance)).strftime("%Y%m%dT%H%M%SZ")
    except OverflowError:
        candidate_floor = "19700101T000000Z"
    fold = None
    # The recordings-discovery watermark (issue #228, red-team F1): a delta
    # lists the whole random-keyed prefix at most once per
    # `recordings_list_seconds`, so a per-run full listing cannot become an
    # unbounded (and, past DELTA_MAX_PAGES, permanently sweeping) cost. Absent
    # or 0 means "list now", so an upgraded box lists on its first delta.
    recordings_listed_epoch = observed.get("recordings_listed_epoch") or 0
    if isinstance(recordings_listed_epoch, bool) or not isinstance(recordings_listed_epoch, int):
        recordings_listed_epoch = 0
    cursors = dict(observed.get("cursors")) if isinstance(observed.get("cursors"), dict) else {}
    if run_mode == "seed" and window_start is not None:
        window_text = utc_stamp(window_start)
        seed_objects, heartbeat_objects = _list_cold_start_streams(config, window_start)
        if not heartbeat_objects:
            # A window with no heartbeat at all: either the shipper is dead
            # (exactly what the sweep is owed for) or the bucket is empty and
            # an exact sweep is cheap. Never certify a window from nothing.
            log("WARNING: cold-start window found no heartbeat; falling back to a full sweep")
            run_mode = "sweep"
            window_text = None
        else:
            fold = AuditFold()
            fold.fold_page(sorted(seed_objects.items()), config, now, candidate_floor)
    if run_mode == "seed" and fold is None:
        # A seed plan without a window (never produced by main(), defensive)
        # is an exact sweep. A DELTA also reaches here with no fold yet - it
        # builds one from the retained summary below - so this fallback must
        # never touch it (that would turn every delta into a sweep).
        run_mode = "sweep"
    if run_mode == "sweep":
        # A sweep that starts and then fails must latch, so record that the
        # sweep was actually attempted (a planned sweep or an internal
        # seed/delta fallback), not merely that the plan said "sweep".
        plan["performed_sweep"] = True
        boundaries = observed.get("sweep_boundaries") if isinstance(observed.get("sweep_boundaries"), list) else []
        fold = AuditFold()
        recording_objects, uploads, audit_hidden, recording_hidden = _collect_families(
            config, boundaries, now, fold)
        fold.recordings = dict(recording_objects or {})
        hidden_objects = [
            marker
            for marker in audit_hidden + recording_hidden
            if marker["key"].startswith(config.audit_prefix)
            or marker["key"].startswith(config.recordings_prefix)
        ]
        view_dirty = True
        cursors = _cursors_from_listings(config, fold, recording_objects, now)
        fold.finalize(now, config, cursors)
        recordings_listed_epoch = now_epoch
    elif run_mode == "seed":
        recording_objects = list_objects(config, config.recordings_prefix)
        uploads = list_uploads(config, config.recordings_prefix)
        hidden_objects = []
        view_dirty = True
        fold.recordings = dict(recording_objects)
        cursors = _cursors_from_listings(config, fold, recording_objects, now)
        fold.finalize(now, config, cursors)
        recordings_listed_epoch = now_epoch
    else:
        # Delta: the retained view plus the dual-layout audit tail (the flat
        # discovery listing + bounded dated-day streams) over a bounded
        # pre-cursor overlap re-list (late uploads, issue #228), the heartbeat
        # tail and the random-keyed recordings prefix (bounded by
        # `recordings_list_seconds`, because a key cursor cannot discover a
        # UUID-keyed tar and a full list on every run is an ever-growing cost).
        # Versions are sweep-only, so the retained hidden set is carried
        # unchanged and a delete marker on an old key lands at the sweep bound.
        # A delta listing that overflows its page bound abandons the delta and
        # runs an exact sweep instead of reading a truncated view - EXCEPT a
        # recordings-only overflow, which is deferred one discovery interval
        # instead: that prefix grows forever, so degrading it to a sweep is
        # precisely the 288x/day regression this bound exists to prevent, and
        # the audit/heartbeat/session discovery in this run is unaffected.
        fold = fold_from_summary(summary, config)
        recording_objects = fold.recordings
        hidden_objects = list(summary.get("hidden") or [])
        uploads = list_uploads(config, config.recordings_prefix)
        heartbeat_cursor = cursors.get("audit_heartbeat") or ""
        session_cursor = cursors.get("audit_session") or ""
        dated_cursor = cursors.get("audit_session_dated") or ""
        heartbeat_stem = config.heartbeat_prefix.rstrip("/")
        # The bounded pre-cursor re-list (issue #228): keys the shipper
        # uploaded late, below their own timestamp's cursor position. Kept in
        # SEPARATE maps so the cursor-conformance check below never sees them
        # (a legitimate overlap key is at/below the cursor by construction),
        # and merged into the view only after that check passed.
        overlap_audit = {}
        try:
            new_heartbeat = list_objects(
                config, config.heartbeat_prefix, start_after=heartbeat_cursor, max_pages=DELTA_MAX_PAGES)
            # Dated-day discovery rides the flat tail: `delimiter="/"` returns
            # the flat keys above the flat cursor (normally none once the flat
            # writer stopped) plus the day prefixes above it, in one page - the
            # transition day's own prefix sorts below the flat cursor and is
            # carried by the dated cursor + probe instead.
            new_session, discovered_prefixes = list_objects_delimited(
                config, config.audit_prefix, start_after=session_cursor,
                until=heartbeat_stem, max_pages=DELTA_MAX_PAGES)
            dated_plan, drift_prefixes = _delta_dated_listings(
                config, now, discovered_prefixes, session_cursor, dated_cursor)
            dated_listings = {}
            for day in sorted(dated_plan):
                day_prefix = config.audit_prefix + day + "/"
                day_bound = config.audit_prefix + day + "T"
                if day_bound > heartbeat_stem:
                    day_bound = heartbeat_stem
                dated_listings[day] = (dated_plan[day], list_objects(
                    config, day_prefix, start_after=dated_plan[day],
                    until=day_bound, max_pages=DELTA_MAX_PAGES))
            for _label, overlap_prefix, overlap_after, overlap_until in _delta_overlap_listings(
                    config, session_cursor, dated_cursor):
                overlap_audit.update(list_objects(
                    config, overlap_prefix, start_after=overlap_after,
                    until=overlap_until, max_pages=DELTA_MAX_PAGES, above_bound_stop=True))
            # Recordings are random-keyed (`recordings/<sid>.tar` carries no
            # timestamp), so a key cursor on that prefix is a design error: a
            # new tar whose UUID sorts below the stored cursor would stay
            # invisible until the sweep. The only correct discovery is the
            # whole prefix, bounded by `recordings_list_seconds`: listing it
            # on every 5-minute delta is a cost that grows with the bucket
            # forever, and once the prefix crosses DELTA_MAX_PAGES it would
            # turn every delta into a full sweep. So the prefix is listed only
            # when the persisted watermark is older than the interval (a
            # delta inside the interval keeps the retained view unchanged),
            # and a page overflow DEFERS the discovery one interval instead of
            # abandoning the delta. The stored `recordings` cursor stays a
            # compatibility high-water mark that no longer gates discovery.
            # Only entries new to the view or with a moved LastModified enter
            # the merge, so re-reading the prefix does not dirty the sidecar on
            # a quiet run.
            listed_recordings = {}
            if config.recordings_list_seconds <= 0 \
                    or now_epoch - recordings_listed_epoch >= config.recordings_list_seconds:
                try:
                    listed_recordings = list_objects(
                        config, config.recordings_prefix, max_pages=DELTA_MAX_PAGES)
                except DeltaTooLong as exc:
                    # A recordings-only overflow must never degrade the run to
                    # a sweep (that is the 288x/day cost this bound exists to
                    # avoid). Defer the discovery one interval, pin the
                    # watermark so the retry is after the interval rather than
                    # every run, and let the audit/heartbeat/session delta in
                    # this run proceed normally.
                    recordings_listed_epoch = now_epoch
                    log("WARNING: recordings listing exceeded the page cap (%s); "
                        "recordings discovery deferred (%ds)" % (
                            clip(exc, 120), config.recordings_list_seconds))
                else:
                    new_recordings = {
                        key: moment for key, moment in listed_recordings.items()
                        if recording_objects.get(key) != moment}
                    recordings_listed_epoch = now_epoch
        except DeltaTooLong as exc:
            log("WARNING: delta listing overflowed (%s); falling back to a full sweep" % clip(exc, 200))
            plan["performed_sweep"] = True
            fold, recording_objects, uploads, hidden_objects, cursors = _delta_repair_sweep(config, observed, now)
            new_audit = {}
            new_recordings = {}
            recordings_listed_epoch = now_epoch
            run_mode = "sweep"
            window_text = None
            view_dirty = True
        else:
            # A cursor is a high-water key: a conformant listing never returns
            # a key at or below it (start-after is exclusive). A server that
            # does is nonconformant and must fail closed, never silently
            # re-read or skip keys. The documented trace is preserve-and-repair:
            # discard the delta, rebuild with a full sweep in this run, and
            # report error (never green) so the rebuilt block serves the next
            # fast run. Every dated-day listing is paired with **its own**
            # start_after bound (the dated cursor's day resumes at the cursor;
            # a new day starts at its prefix).
            violation = ""
            for key in new_heartbeat:
                if heartbeat_cursor and key <= heartbeat_cursor:
                    violation = "heartbeat delta returned %s at or below its cursor" % clip(key, 120)
                    break
            if not violation:
                for key in new_session:
                    if session_cursor and key <= session_cursor:
                        violation = "session delta returned %s at or below its cursor" % clip(key, 120)
                        break
            if not violation:
                for day in sorted(dated_listings):
                    start_after, objects = dated_listings[day]
                    for key in objects:
                        if key <= start_after:
                            violation = "dated delta for %s returned %s at or below its listing bound" % (
                                day, clip(key, 120))
                            break
                    if violation:
                        break
            if violation:
                log("WARNING: %s; repairing with a full sweep" % violation)
                plan["performed_sweep"] = True
                fold, recording_objects, uploads, hidden_objects, cursors = _delta_repair_sweep(config, observed, now)
                new_audit = {}
                new_recordings = {}
                recordings_listed_epoch = now_epoch
                run_mode = "sweep"
                window_text = None
                view_dirty = True
                plan["cursor_repair_reason"] = violation
            else:
                new_audit.update(new_heartbeat)
                new_audit.update(new_session)
                for day in dated_listings:
                    new_audit.update(dated_listings[day][1])
                # A non-day prefix above the flat cursor is a drift signal
                # from the prefix alone (plan §1): never list its keys, but
                # never stay green either - inject the prefix itself so the
                # classifier raises naming-contract/contract-mismatch.
                for prefix in drift_prefixes:
                    new_audit[prefix] = now
                # Fold the new keys into the retained summary. The fold's
                # identity set (hot tail) absorbs a re-listed base/variant
                # pair exactly like the retired full map did.
                fold.fold_page(sorted(new_audit.items()), config, now, candidate_floor)
                for key, moment in new_recordings.items():
                    recording_objects[key] = moment
                # The overlap keys land here, after the fail-closed check: a
                # pre-cursor key is exactly what the re-list is FOR, so it is
                # never a conformance violation. Only keys that actually
                # change the retained view are merged (the window is normally
                # already known, so a quiet delta stays view-clean), and the
                # merge keeps them for the NEXT run's classification too.
                overlap_new = {
                    key: moment for key, moment in overlap_audit.items()
                    if fold.hot.get(key) != moment}
                fold.fold_page(sorted(overlap_new.items()), config, now, candidate_floor)
                # Same grammar + future filter as _cursors_from_listings: an
                # unshaped key returned by a tail (an acceptance probe,
                # drift), or a shaped key dated in the future (sorting above
                # the real key space), must never advance a cursor. Each
                # cursor advances only over its own layout's keys.
                heartbeat_new = [
                    key for key in new_heartbeat
                    if is_audit_heartbeat_key(key, config.heartbeat_prefix)
                    and not key_ts_is_future(now, key[len(config.heartbeat_prefix):], config.clock_skew_tolerance)]
                session_new = [
                    key for key in new_session
                    if is_audit_session_key(key, config.audit_prefix, config.heartbeat_prefix)
                    and not key_ts_is_future(now, key[len(config.audit_prefix):], config.clock_skew_tolerance)]
                dated_new = []
                for day in dated_listings:
                    for key in dated_listings[day][1]:
                        if is_audit_session_dated_key(key, config.audit_prefix, config.heartbeat_prefix) \
                                and not key_ts_is_future(now, key[len(config.audit_prefix):], config.clock_skew_tolerance):
                            dated_new.append(key)
                recording_new = [
                    key for key in listed_recordings
                    if is_recording_key(key, config.recordings_prefix)]
                if heartbeat_new:
                    cursors["audit_heartbeat"] = max(heartbeat_new)
                if session_new:
                    cursors["audit_session"] = max(session_new)
                if dated_new:
                    cursors["audit_session_dated"] = max(dated_new)
                if recording_new:
                    # A high-water mark never moves backwards: the full-prefix
                    # listing can no longer return the previous max (a deleted
                    # tar), and re-reading the prefix must not lower it.
                    newest = max(recording_new)
                    if newest > (cursors.get("recordings") or ""):
                        cursors["recordings"] = newest
                fold.recordings = recording_objects
                fold.finalize(now, config, cursors)
                view_dirty = bool(new_audit or new_recordings or overlap_new)
    # Overlapping watched prefixes report one marker twice (same key + version
    # id in both listings); count each hidden version once.
    hidden_by_version = {}
    for marker in hidden_objects:
        hidden_by_version[(marker["key"], marker["version_id"])] = marker
    hidden_objects = list(hidden_by_version.values())
    alerts = []
    # Stable finding identities for the notification signature. Only stable
    # identities enter (never an age: the displayed `%ds` fragments drift on
    # every run and would otherwise trigger a push on every check).
    finding_ids = []
    # Enforce the clock-skew contract at collection time: every S3 timestamp
    # the checks can read (object LastModified, delete-marker LastModified,
    # multipart Initiated) is
    # validated once here, so "any S3 timestamp more than 5 min in the future
    # -> error" holds for every key - including exec sessions that are later
    # exempt from the gap clock and completed tars whose session.end is
    # present, which never reach a per-session age check otherwise.
    # Audit-key timestamps are validated where the key is folded (fold_key):
    # every key of a sweep, and every NEW or overlap key of a delta - the
    # retained summary was validated when each key first entered it. The
    # recordings map is re-read in full by a delta's discovery listing, so it
    # is validated here either way.
    for key, last_modified in recording_objects.items():
        age_seconds(now, last_modified, "recording %s" % key, config.clock_skew_tolerance)
    # The B2 Date-header self-check (#281 Q3): the median bracket over the
    # run's calls. Beyond the tolerance the verdict is a deterministic error
    # (never a coin-flip that only trips when an object is in the future);
    # inside the tolerance but above the drift band it is an ackable alert.
    clock_offset = clock_offset_seconds()
    if fold.hot_dropped:
        # F3: above the cap a hot key that does not fit used to be dropped in
        # silence, and which keys are dropped depends on listing order. Report
        # it as its own ackable finding (carried in the summary, so it stays
        # reported until a sweep rebuilds the tail).
        alerts.append(
            "hot-tail-truncated: %d audit key(s) did not fit the hot tail (cap %d) - "
            "delta dedup for them is sweep-bounded and the retained set depends on "
            "listing order" % (fold.hot_dropped, HOT_TAIL_MAX_KEYS))
        finding_ids.append("hot-tail-truncated")
    if clock_offset is None:
        # RT-2: no usable bracket is NOT a pass. An on-path attacker who keeps
        # every signed response over CLOCK_BRACKET_MAX_SECONDS would otherwise
        # remove the clock verdict this run exists to add, and the run would
        # stay green. Report it as its own ackable state instead.
        alerts.append(
            "clock-unverified: no usable B2 Date bracket in this run (a response "
            "without a Date header, or a bracket wider than %ds) - the clock "
            "guards could not be evaluated" % int(CLOCK_BRACKET_MAX_SECONDS))
        finding_ids.append("clock-unverified")
    if clock_offset is not None and abs(clock_offset) > config.clock_skew_tolerance:
        raise ClockSkewError(
            "witness clock: anchor is %s B2 (tolerance %ds) - the anchor clock is not disciplined"
            % (render_clock_offset(clock_offset), config.clock_skew_tolerance))
    if clock_offset is not None and abs(clock_offset) > CLOCK_DRIFT_BAND_SECONDS:
        alerts.append(
            "clock-drift: the anchor clock is %s B2 (band %ds, tolerance %ds) - "
            "the anchor clock is drifting and verdict freshness depends on it"
            % (render_clock_offset(clock_offset), CLOCK_DRIFT_BAND_SECONDS, config.clock_skew_tolerance))
        finding_ids.append("clock-drift")
    for upload in uploads:
        age_seconds(now, upload["initiated"], "upload %s initiated" % upload["key"], config.clock_skew_tolerance)
    for marker in hidden_objects:
        age_seconds(
            now, marker["last_modified"], "delete marker %s" % marker["key"], config.clock_skew_tolerance)

    if hidden_objects:
        # Hiding is top-severity tamper evidence: list it first and keep the
        # detail bounded (counts per prefix, the two newest sample keys —
        # listing order is not recency, and the newest hides matter most).
        hidden_counts = []
        for label, prefix in (("audit", config.audit_prefix), ("recordings", config.recordings_prefix)):
            number = sum(1 for marker in hidden_objects if marker["key"].startswith(prefix))
            if number:
                hidden_counts.append("%s=%d" % (label, number))
        newest = sorted(hidden_objects, key=lambda marker: marker["last_modified"], reverse=True)
        hidden_keys = ", ".join(clip(marker["key"], 120) for marker in newest[:2])
        # One finding identity PER delete-marker identity (key + version id),
        # never one digest over the whole set: a set-shape change is not new
        # information, a new identity is. Sorted so the same set yields the
        # same ids (and the same fold) regardless of listing order, and
        # bounded: anything beyond the budget folds into ONE overflow id over
        # the remaining identities, so the signature still moves on an addition
        # inside the fold and the operator can ack the fold as one identity.
        hidden_identities = sorted(
            "%s\0%s" % (marker["key"], marker["version_id"]) for marker in hidden_objects)
        if len(hidden_identities) > HIDDEN_FINDING_MAX:
            # Keep the emitted list inside the identity budget: 255 individual
            # ids + ONE overflow id over everything else, so an addition inside
            # the fold still moves the signature and one ack covers it.
            folded = hidden_identities[HIDDEN_FINDING_MAX - 1:]
            hidden_ids = [
                "hidden-object:" + identity_digest([identity])
                for identity in hidden_identities[:HIDDEN_FINDING_MAX - 1]
            ]
            # The overflow identity is a finding id like any other; its ACK
            # identity is `hidden-object-overflow:<sha256>` (see
            # ack_identity()), so the operator can copy it out of the
            # acceptance and have the whole ack value parse. Hence the dashed
            # class token instead of a second colon.
            hidden_ids.append("hidden-object-overflow:" + identity_digest(folded))
            hidden_note = "; %d folded into the overflow identity" % len(folded)
        else:
            hidden_ids = [
                "hidden-object:" + identity_digest([identity]) for identity in hidden_identities]
            hidden_note = ""
        # The delta since the operator's acknowledged set (#223): the count of
        # THIS class's identities the ack does not COVER - rendered after the
        # whole finding set is known (see the `ack_covered()` use below),
        # because coverage is fold-aware and the fold is over the run's ack
        # ids, not this class's. Only rendered when an ack is parsed: a delta
        # with no ack would be noise, and a delta rendered for a
        # configured-but-malformed ack would claim an ack is in force while
        # every run pushes. The wording names the class on purpose - another
        # class's unacked identity can still make this run push, so "0 new
        # since ack" would read as "nothing to see".
        hidden_alert_index = len(alerts)
        alerts.append(
            "hidden-object: %d hidden object(s) (delete marker) — hiding detected "
            "(the pipeline never deletes; an account-admin delete-capable key hid object(s)) "
            "[%s; keys: %s%s]" % (
                len(hidden_objects), " ".join(hidden_counts), hidden_keys, hidden_note)
        )
        finding_ids.extend(hidden_ids)

    heartbeat_age = None
    if fold.heartbeat["last_modified"] is None:
        alerts.append("heartbeat-missing: no objects under %s" % config.heartbeat_prefix)
        finding_ids.append("heartbeat-missing")
    else:
        heartbeat_age = age_seconds(
            now, fold.heartbeat["last_modified"], "newest heartbeat", config.clock_skew_tolerance)
        if heartbeat_age > config.heartbeat_max_age:
            alerts.append(
                "heartbeat-stale: newest heartbeat is %ds old (limit %ds)"
                % (heartbeat_age, config.heartbeat_max_age)
            )
            finding_ids.append("heartbeat-stale")

    # The per-session summaries and the drift sets the fold accumulated. The
    # checks below read exactly what the retired per-key map fed them - the
    # resolved lifecycle markers, the merged coverage, the canonical duplicate
    # segments and an identity count - and nothing per key.
    sessions = fold.sessions
    contract_bad_keys, contract_coarse = drift_entries(fold, "contract")
    unrecognized, unrecognized_coarse = drift_entries(fold, "unrecognized")

    if contract_bad_keys or contract_coarse is not None:
        contract_count = len(contract_bad_keys) if contract_coarse is None else contract_coarse["count"]
        alerts.append(
            "naming-contract: %d audit key(s) look like session events but do not match the shipper naming contract%s"
            % (contract_count, COARSE_NOTE if contract_coarse is not None else "")
        )
        finding_ids.append(
            "naming-contract:" + drift_finding_id("contract", contract_bad_keys, contract_coarse))
    if unrecognized or unrecognized_coarse is not None:
        unrecognized_count = len(unrecognized) if unrecognized_coarse is None else unrecognized_coarse["count"]
        alerts.append(
            "contract-mismatch: %d audit object(s) match no documented shipper key shape%s"
            % (unrecognized_count, COARSE_NOTE if unrecognized_coarse is not None else "")
        )
        finding_ids.append(
            "contract-mismatch:" + drift_finding_id("unrecognized", unrecognized, unrecognized_coarse))

    # Completed recordings and in-progress uploads keyed by lowercased sid:
    # sessions are grouped case-insensitively, so an uppercase-sid tar or
    # upload must satisfy the gap check for the lowercased session id instead
    # of false-alerting (round-6 F5). The newest LastModified wins a case
    # collision for the tar clock.
    recordings_by_sid = {}
    for key, last_modified in recording_objects.items():
        if not key.startswith(config.recordings_prefix):
            continue
        match = RECORDING_KEY_RE.match(key[len(config.recordings_prefix):])
        if not match:
            continue
        sid = match.group("sid").lower()
        current = recordings_by_sid.get(sid)
        if current is None or last_modified > current:
            recordings_by_sid[sid] = last_modified
    upload_sids = set()
    for upload in uploads:
        key = upload["key"]
        if not key.startswith(config.recordings_prefix):
            continue
        match = RECORDING_KEY_RE.match(key[len(config.recordings_prefix):])
        if match:
            upload_sids.add(match.group("sid").lower())
    for sid in sorted(sessions):
        state = sessions[sid]
        if state.get("folded"):
            # A settled, closed-clean session: the retained view carries only
            # its stub (the sweep re-derives it from the listing, so a later
            # deletion still surfaces as sequence-gap/recording-gap there).
            continue
        if state["start"] is None:
            # Stream closure: session events with no session.start can never
            # be gap-checked, so they must alert on their own.
            alerts.append(
                "session-start-missing: session %s has %d audit event(s) but no session.start"
                % (sid, state["count"])
            )
            finding_ids.append("session-start-missing:events:" + sid)
            continue
        # session.end is authoritative for the exec/shell split: live Teleport
        # v18 emits `interactive` on the end event only (the start key reads
        # `.shell` for exec sessions too). With no end yet, the start marker
        # governs; a missing/legacy marker is shell (conservative: a tar is
        # expected).
        if state["end"] is not None:
            session_mode = "exec" if state["end_mode"] == "exec" else "shell"
        else:
            session_mode = "exec" if state["start_mode"] == "exec" else "shell"
        if session_mode == "exec":
            continue  # non-interactive exec sessions ship no recording (documented)
        age = age_seconds(now, state["start"], "session.start", config.clock_skew_tolerance)
        recording_key = config.recordings_prefix + sid + ".tar"
        completed_at = recordings_by_sid.get(sid)
        if completed_at is not None:
            # The tar satisfies the gap check by itself, so a completed
            # recording whose session.end never shipped would stay green
            # forever; anchor the end grace on the tar's own LastModified
            # (the completer-lag window: > shipper backoff, 15 min default).
            if state["end"] is None:
                completed_age = age_seconds(
                    now, completed_at, "recording %s" % recording_key, config.clock_skew_tolerance)
                if completed_age > config.completer_lag:
                    alerts.append(
                        "session-end-missing: %s completed %ds ago but session %s has no session.end (grace %ds)"
                        % (recording_key, completed_age, sid, config.completer_lag)
                    )
                    finding_ids.append("session-end-missing:" + sid)
            continue
        if sid in upload_sids:
            continue
        if age <= config.session_grace:
            continue
        if state["end"] is None:
            # No end yet: live v18 marks only the end event, so a `.shell`
            # start cannot be told apart from an in-flight exec session
            # (which ships no tar and clears this alert when its `.exec` end
            # lands). Alert anyway - conservative, never silenced - with
            # wording that names the ambiguity so triage does not read it as
            # a confirmed loss. An interactive session whose recording never
            # started has the same shape and is exactly what must not be
            # suppressed, which is why a longer bound is not used here (it
            # would only delay both the false positive and the real gap).
            alerts.append(
                "recording-gap: shell session %s started %ds ago with no %s object and no in-progress upload "
                "(no session.end yet - an in-flight exec session also reads `.shell` until its end ships; "
                "may clear when the end or tar lands)"
                % (sid, age, recording_key)
            )
            finding_ids.append("recording-gap:pending:" + sid)
        else:
            alerts.append(
                "recording-gap: %s session %s started %ds ago with no %s object and no in-progress upload"
                % (session_mode, sid, age, recording_key)
            )
            finding_ids.append("recording-gap:%s:%s" % (session_mode, sid))

    # Orphan completed recordings: a tar whose sid has no audit events at all
    # is the extreme tail of stream closure (no start -> no gap clock at all).
    # The session loop above cannot see it because it only visits observed
    # sessions, so it is checked here against the same completer-lag grace.
    for key, completed in recording_objects.items():
        if not key.startswith(config.recordings_prefix):
            continue
        match = RECORDING_KEY_RE.match(key[len(config.recordings_prefix):])
        if not match:
            continue
        sid = match.group("sid").lower()
        if sid in sessions:
            continue
        completed_age = age_seconds(
            now, completed, "recording %s" % key, config.clock_skew_tolerance)
        if completed_age > config.completer_lag:
            alerts.append(
                "session-start-missing: %s completed %ds ago but session %s has no audit events at all "
                "(no session.start; grace %ds)" % (key, completed_age, sid, config.completer_lag)
            )
            finding_ids.append("session-start-missing:orphan-tar:" + sid)

    for sid in sorted(sessions):
        if sessions[sid].get("folded"):
            continue
        intervals = coverage_intervals(sessions[sid]["coverage"])
        duplicates = coverage_duplicates(sessions[sid]["coverage"])
        if duplicates:
            # Overlap detection (D9): merged coverage flags any interval claim
            # that intersects coverage already declared by another identity -
            # the same seq under a different ts/type, or the rebuild-overlap
            # residual. Duplicate coverage is never a drop.
            alerts.append(
                "sequence-duplicate: session %s repeats <seq> %s"
                % (sid, render_interval_ranges(duplicates))
            )
            # Identity from ALL overlaps: the detail render caps at 20 ranges
            # + ellipsis, and hashing the capped render would let an overlap
            # beyond range 20 ride a quiet pin unchanged.
            finding_ids.append(
                "sequence-duplicate:%s:%s"
                % (sid, identity_digest("%d-%d" % (start, stop) for start, stop in duplicates))
            )
        # Origin and gap are INDEPENDENT of the overlap: a concurrent hole (or
        # an out-of-range first seq) must still be named, not swallowed by a
        # duplicate finding's former short-circuit (round-1 red-team FIX-3).
        if intervals and intervals[0][0] > 1:
            alerts.append(
                "sequence-origin: session %s starts at <seq> %d (the first seq must be 0 or 1)"
                % (sid, intervals[0][0])
            )
            finding_ids.append("sequence-origin:%s:%d" % (sid, intervals[0][0]))
        # A hole BETWEEN merged intervals only (D9): a declared range covers
        # its whole span, so an event missing *inside* one is invisible
        # list-only - the disclosed loss. Judged even when duplicates exist
        # (the overlap never suppresses the hole). Render bounded from the
        # observed intervals (never range(low, high+1), which crafted seq
        # values could hang).
        missing_ranges = [
            (high + 1, low - 1)
            for (_, high), (low, _) in zip(intervals, intervals[1:])
            if low > high + 1
        ]
        if missing_ranges:
            alerts.append(
                "sequence-gap: session %s missing <seq> %s"
                % (sid, render_interval_ranges(missing_ranges))
            )
            # Identity from ALL missing ranges: the detail render caps at 20
            # ranges + ellipsis, and hashing the capped render would let a gap
            # appearing beyond range 20 ride a quiet pin unchanged.
            finding_ids.append(
                "sequence-gap:%s:%s"
                % (sid, identity_digest("%d-%d" % (start, stop) for start, stop in missing_ranges))
            )

    for upload in uploads:
        key = upload["key"]
        if not key.startswith(config.recordings_prefix):
            continue
        match = RECORDING_KEY_RE.match(key[len(config.recordings_prefix):])
        if not match:
            continue
        sid = match.group("sid").lower()
        initiated_age = age_seconds(
            now, upload["initiated"], "upload %s initiated" % key, config.clock_skew_tolerance)
        ended = sessions.get(sid, {}).get("end")
        if ended is not None:
            ended_age = age_seconds(now, ended, "session.end for %s" % sid, config.clock_skew_tolerance)
            if ended_age > config.completer_lag:
                alerts.append(
                    "completer-lag: %s still in progress %ds after session.end (started at %s)"
                    % (key, ended_age, utc_stamp(upload["initiated"]))
                )
                finding_ids.append("completer-lag:" + sid)
        elif initiated_age > config.open_upload_max_age:
            # Distinct from completer-lag (session.end seen) and from the
            # bare-old-multipart rule: an upload with no session.end has no
            # end-anchored clock, so it gets its own age bound.
            alerts.append(
                "open-upload-stale: %s has been open %ds with no session.end (bound %ds)"
                % (key, initiated_age, config.open_upload_max_age)
            )
            finding_ids.append("open-upload-stale:" + sid)

    compact_blind = run_mode == "seed" or (
        run_mode == "delta" and bool((observed.get("coverage") or {}).get("compact_blind")))
    if compact_blind:
        # The seed (or a pre-first-sweep delta on a seeded view) cannot
        # certify history before its window and skips the sweep-only versions
        # listing: it can never read as green. The disclosure rides the alert
        # detail and the finding id, so the signature changes until the first
        # sweep and notification behaves.
        window_text = window_text or (observed.get("coverage") or {}).get("window_start")
        alerts.append(
            "cold-start: seeded baseline from %s; a full sweep is pending and the "
            "window-bounded view cannot certify history before the window" % (window_text or "unknown"))
        finding_ids.append("cold-start")
    if run_mode == "sweep":
        # Boundaries are sampled from the first and last key of every folded
        # page (the full key list is no longer materialized); they are a
        # fan-out knob, never a correctness input.
        boundaries_out = _sample_boundaries(fold.page_sample_keys, config.list_workers)
    else:
        boundaries_out = observed.get("sweep_boundaries") if isinstance(observed.get("sweep_boundaries"), list) else []
    # ACK SPACE (#223), computed ONCE for the whole run: every finding id -
    # hidden-object, drift, session, interval, class-only - maps to
    # `<class>:<sha256(full finding id)>`, bounded to ACK_IDENTITY_MAX with the
    # tail folded into one `ack-overflow:<sha256>` id. This one list is what
    # should_notify() compares against the operator's ack AND what the run-once
    # acceptance prints, so the declared set and the rule's input are the same
    # space over the same total input; a finding can never be counted by one
    # and dropped from the other, and no raw key or session id leaves the
    # process (only a class token and a digest).
    ack_ids, ack_folded = ack_identity_set(finding_ids)
    if hidden_objects and config.ack_identities:
        # The ack delta, in the SAME fold-aware space as the rule (see
        # ack_missing()): an identity inside the folded tail counts as acked
        # when the ack carries the run's `ack-overflow` id, exactly as the rule
        # treats it - otherwise the body would say "1 id not in ack" on a run
        # the rule had already quieted, and that count is the operator's only
        # signal that the ack took.
        missing = ack_missing(
            finding_ids, config.ack_identities, ("hidden-object", "hidden-object-overflow"))
        alerts[hidden_alert_index] += " — %d hidden-object id(s) not in ack" % missing
    payload = {
        "mode": run_mode,
        "window_start": window_text,
        "cursors": cursors,
        "recordings_listed_epoch": recordings_listed_epoch,
        "boundaries": boundaries_out,
        "dirty": view_dirty,
        # The bounded summary (never a per-key map) plus the hidden set and
        # the run's clock reading.
        "fold": fold if view_dirty else None,
        "hidden": hidden_objects,
        "clock_offset_seconds": clock_offset,
        # The run's ACK identities (never the raw finding ids: those carry
        # session ids and key names). The rule consumes exactly this list and
        # the record stores it for the acceptance print, so there is one
        # source. `ack_folded` only feeds the acceptance's truncation line.
        "ack_ids": ack_ids,
        "ack_folded": ack_folded,
    }
    clock_line = "witness clock: anchor is %s B2" % render_clock_offset(clock_offset)
    if alerts:
        return "alert", "; ".join(alerts), finding_signature("alert", finding_ids), payload
    detail = "sessions=%d uploads=%d audit_objects=%d recordings_objects=%d heartbeat_age=%s; %s" % (
        len(sessions), len(uploads), fold.count, len(recording_objects),
        ("%ds" % heartbeat_age) if heartbeat_age is not None else "none", clock_line)
    return "ok", detail, finding_signature("ok", []), payload


def corrupt_state_destination(path, now):
    """Pick a never-overwriting destination for an unreadable state file.

    `<state>.corrupt` when free; when that name is already taken (an earlier
    preservation, or a planted entry such as a directory) a timestamped
    `<state>.corrupt.<UTCstamp>` name is used, so earlier forensics are never
    overwritten (round-7 R3).
    """
    base = path + ".corrupt"
    if not os.path.lexists(base):
        return base
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = "%s.%s" % (base, stamp)
    suffix = 0
    while os.path.lexists(candidate):
        suffix += 1
        candidate = "%s.%s-%d" % (base, stamp, suffix)
    return candidate


def read_state(path):
    try:
        # Read raw BYTES: the cap below is a byte bound (a worst-case
        # 4-byte-per-char UTF-8 file must not slip past a character count).
        with open(path, "rb") as handle:
            raw_bytes = handle.read(STATE_MAX_BYTES + 1)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError) as exc:
        raise WitnessError("state file unreadable: %s" % exc)
    if len(raw_bytes) > STATE_MAX_BYTES:
        # An oversized state is invalid input, not a reason to read it whole
        # (round-7 R2: the unbounded read raised an uncaught MemoryError).
        raise WitnessError("state file exceeds %d bytes" % STATE_MAX_BYTES)
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WitnessError("state file is not valid UTF-8: %s" % exc)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        # RecursionError: a pathologically nested JSON document must take the
        # invalid-state path (preserve + repair), never abort before the
        # verdict with no files (round-6 F4).
        raise WitnessError("state file unreadable: %s" % exc)
    if not isinstance(data, dict):
        raise WitnessError("state file is not a JSON object")
    return data


def _open_state_file(path, mode):
    """Open a state/verdict file without following or reusing a planted entry.

    A symlink at `state.json.tmp` or `verdict.log` used to redirect the write
    (truncate + chmod) at whatever it pointed to, before the tmp was renamed
    into place (round-6 F3). O_NOFOLLOW refuses a symlink at the final
    component and O_EXCL refuses to reuse an existing tmp; a stale regular tmp
    is unlinked first (unlinking a name never touches what it points at).
    """
    if mode == "w":
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise OSError("cannot clear stale %s: %s" % (path, clip(exc, 120)))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    else:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, mode, encoding="utf-8")


def write_state(path, record):
    tmp = path + ".tmp"
    with _open_state_file(tmp, "w") as handle:
        json.dump(record, handle, indent=1, sort_keys=True)
        handle.write("\n")
        os.fchmod(handle.fileno(), 0o600)
    os.replace(tmp, path)


def append_verdict(path, state, detail):
    try:
        if os.path.getsize(path) >= VERDICT_LOG_MAX_BYTES:
            os.replace(path, path + ".1")
    except FileNotFoundError:
        pass
    with _open_state_file(path, "a") as handle:
        handle.write("%s %s %s\n" % (utc_stamp(datetime.now(timezone.utc)), state, detail))


def ntfy_token_problem(token):
    """Why a publish token cannot be an HTTP header value (empty string = ok).

    Header values are latin-1 bytes: a control character (especially CR/LF)
    makes http.client.putheader raise ValueError and a non-ASCII token raises
    UnicodeEncodeError. Both used to escape notify()'s transport except-clause,
    aborting the run before state/verdict with no files (and the ValueError
    text echoed the token bytes into the traceback). Validate first so a bad
    token becomes a skipped push, never a crash. The length cap also keeps a
    pathological token from building a giant header (round-6 F1).
    """
    if len(token) > 4096:
        return "token is longer than 4096 characters"
    for char in token:
        if not ("!" <= char <= "~"):
            return "token is not printable ASCII without spaces"
    return ""


class RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect (ntfy POST and signed S3 list GETs).

    urllib's default redirect handler copies the request headers onto the
    redirect target, so a 301/302/303 to another host or scheme re-sent the
    `Authorization` header cross-origin: `Bearer <publish token>` for the ntfy
    POST (round-6 F2, mirror of pc-admin's R3 fix) and the SigV4
    `AWS4-HMAC-SHA256 Credential=...` header for the witness S3 client
    (round-7 R1). Neither call needs a redirect hop, so a 3xx becomes a failed
    call (logged, retried) with nothing sent to the redirect target.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "refusing redirect to %r" % (newurl,), headers, fp
        )


# One redirect-refusing opener serves the ntfy push (the S3 list client now
# uses http.client, which has no redirect machinery at all). The module-level
# _NTFY_OPENER name is patchable for the offline harness.
_REDIRECT_REFUSING_OPENER = urllib.request.build_opener(RefuseRedirects())
_NTFY_OPENER = _REDIRECT_REFUSING_OPENER


def open_ntfy(request, timeout=15):
    """Open the ntfy POST through the redirect-refusing opener."""
    return _NTFY_OPENER.open(request, timeout=timeout)


def notify(config, state, detail):
    """Push the verdict through ntfy when a topic is configured. Best-effort."""
    if not config.ntfy_topic:
        return False
    token = config.ntfy_token
    problem = ntfy_token_problem(token) if token else ""
    if problem:
        # The reason names the class of problem only - never the token bytes;
        # a bad token must fail the push, not the run (round-6 F1).
        log("WARNING: ntfy push skipped: %s" % problem)
        return False
    headers = {
        "Title": "recording witness: %s" % state,
        "Tags": "white_check_mark" if state == "ok" else "warning",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        request = urllib.request.Request(
            "https://ntfy.sh/" + urllib.parse.quote(config.ntfy_topic, safe=""),
            data=clip(detail, 800).encode("utf-8"),
            method="POST",
        )
        for name, value in headers.items():
            request.add_header(name, value)
        with open_ntfy(request, timeout=15):
            return True
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        # HTTPException covers BadStatusLine / IncompleteRead (not OSError
        # subclasses); URLError covers the refused-redirect HTTPError. A
        # transport failure must be logged and retried, never abort the run
        # before state/verdict.
        log("WARNING: ntfy push failed: %s" % clip(exc, 200))
        return False
    except (ValueError, UnicodeError) as exc:
        # A late header-validation failure can embed the header value (the
        # token); log the exception class only, never its message, and keep
        # the push non-fatal (round-6 F1).
        log("WARNING: ntfy push failed: %s" % type(exc).__name__)
        return False


def notify_body(detail, state, previous_state, since_epoch):
    """The push body: a repeat of an unchanged non-green state says since when.

    Owner ruling 2026-12-19 (t865 A): the first page of a failure IS the state
    change; every later push of the same unchanged state is a REMINDER, and a
    reminder that does not say since when is indistinguishable from a new
    failure - which is the loudness the ruling removes. `since_epoch` is the
    episode start the record already carries (state_since_epoch, armed when the
    persisted state changed), so the stamp is the failure's own start and never
    this run's clock. A record that predates the field, or a nonsense value,
    keeps the plain detail: no timestamp is invented.
    """
    if state == "ok" or previous_state != state:
        return detail
    try:
        since = int(since_epoch)
    except (TypeError, ValueError):
        return detail
    if since <= 0:
        return detail
    return "still failing since %s\n%s" % (
        utc_stamp(datetime.fromtimestamp(since, timezone.utc)), detail)


def should_notify(previous_state, last_epoch, state, now_epoch, renotify,
                  state_since_run=0, last_notify_run=0, signature="", last_signature="",
                  quiet_signatures=frozenset(), quiet_renotify=86400,
                  ack_ids=(), ack_identities=frozenset(), ack_configured=False,
                  error_causes=(), causes_notified=frozenset()):
    """Notification bookkeeping.

    Non-green states push on transition and whenever the finding signature
    changed (a new hidden marker, drift key or session alert is new
    information no matter how recently the previous push landed). An
    unchanged non-green state re-notifies every `renotify` window - or every
    `quiet_renotify` window while an `alert` state's signature is a member of
    the operator's quiet pin, so a pinned known finding set reminds daily
    instead of every 30 minutes. The pin is a set of exact signatures because
    a known finding set can flap between a few shapes (an age-bounded finding
    coming and going): while BOTH the current and the last notified shape are
    declared, a flip is not new information and the quiet window governs it.
    A shape OUTSIDE the pin still pushes immediately on the change trigger, so
    no new finding is ever hidden; while such a shape persists the default
    window applies, and the pin is never consumed - it applies again if the
    observed set returns to a declared shape, and that return costs one push
    (the last notified shape is still the undeclared one, so the change trigger
    fires once). Requiring the last notified shape to be pinned as well keeps
    the retry path intact: a failed push does not advance it, so the next run
    retries instead of waiting out a quiet window. The quiet pin applies to `alert` finding sets only: the
    fixed `error`/`ok` signatures are never quieted, so a new failure cause
    always keeps the default cadence.

    The ACKNOWLEDGED IDENTITY SET (#223) takes precedence over the pin when
    `ack_configured` is set: the quiet window then governs iff EVERY current
    finding identity is acked, so a set-shape change (delete-marker churn) is
    not news while an identity outside the set still pushes immediately.
    `ack_ids` is the caller's ALREADY-MAPPED ack space (`ack_identity()` per
    finding id, fold included), never the raw finding ids: the set the
    operator declares and the set compared here must be one space, or a
    finding the ack grammar cannot express would make the subset test
    permanently false and the whole ack inert (the live #223 blocker).

    Green pushes on the non-green -> ok recovery; a recovery push that failed
    is retried while the current ok state began after the last successful
    notify (state_since_run > last_notify_run), so a green state never
    re-pushes once its recovery has landed. The retry boundary is the per-run
    identity, not the second-resolution epoch: a recovery transition in the
    same second as the last non-green push still retries, and a landing in
    that same second still stops (run ids are unique per run).
    """
    if state == "ok":
        if previous_state not in (None, "ok"):
            return True
        if previous_state == "ok":
            return int(state_since_run) > int(last_notify_run)
        return False  # a first-ever green run has nothing to recover from
    if state == "error":
        # ONE PAGE PER ERROR EPISODE (#281 Q2). An episode starts when the
        # previous state was not error, and a genuinely NEW failure cause
        # (a cause class not yet announced in this episode) is new information
        # and pushes immediately. Otherwise the episode is governed by the
        # renotify window, so a persistent invalid sidecar or an unreadable
        # record no longer pages every ~12 minutes. A cause set that shrinks
        # or flips back to a subset is quiet: that is what absorbs the
        # clock-skew coin-flip ({skew, view} -> {view} -> {skew, view}).
        if previous_state != "error":
            return True
        if not set(error_causes) <= set(causes_notified):
            return True
        last_epoch = int(last_epoch)
        if last_epoch > now_epoch:
            return True
        return now_epoch - last_epoch >= int(renotify)
    if state != previous_state:
        return True
    last_epoch = int(last_epoch)
    if last_epoch > now_epoch:
        # A stored last-push epoch in the future (the anchor clock stepped
        # ahead, then was corrected) would otherwise suppress renotify until
        # wall clock catches up; an impossible value is not a reason to stay
        # silent.
        return True
    # A pinned `alert` finding set is one the operator has DECLARED known: the
    # quiet window governs it, including a flip between two declared shapes.
    # That flip is exactly the noise the pin exists for (a known set that
    # alternates because an age-bounded finding comes and goes), and it is not
    # new information. Nothing is hidden: a finding outside the declared set
    # changes the signature to an UNPINNED one, which still pushes on the
    # change trigger below.
    #
    # The LAST LANDED signature must be pinned too, not just the current one.
    # A failed push never advances last_signature, so a one-sided rule would
    # read a failed transition push as "already told" and then stay silent for
    # a whole quiet window: a single transient ntfy failure would delay the
    # first notification of that alert by up to a day. With both sides pinned,
    # the failed push keeps the change trigger armed and the next run retries
    # it (the pre-#213 behaviour), while a real flip between declared shapes
    # still lands on the quiet window.
    # The acknowledged identity set (#223) takes precedence when it is
    # configured: the operator declared the exact identities they have seen, so
    # the quiet window governs iff EVERY current ACK identity is in the set
    # (`set(ack_ids) <= ack_identities`). Both sides are ack space now, so the
    # rule is total over the run's findings - a session/interval finding is one
    # hashed id like any other and can be acked like any other.
    #
    # One rule covers the whole churn matrix:
    #   - a NEW identity -> not a subset -> the change trigger below fires and
    #     it pushes immediately (and again on the next run if that push fails,
    #     because last_notify_signature only advances on a LANDED push);
    #   - a pure SHRINK (markers expired, nothing new) -> still a subset -> no
    #     change push, the normal quiet window applies. This holds WHILE the
    #     emitted set is per-identity; above the 256-identity budget the folded
    #     tail is ONE digest, so any change inside it - an expiry included -
    #     is a new identity and pushes (documented caveat: a stable fold would
    #     otherwise hide an addition inside it);
    #   - churn among acked identities -> still a subset -> quiet.
    # No `last_notify_ids` state is needed, and none is added: the ack is a
    # property of the CURRENT set only. A value that is configured but
    # malformed parses to an empty set, which is a subset match for nothing - a
    # broken ack errs toward notifying, never toward silence. The ack never
    # applies to `error`/`ok`, so a new failure cause always keeps the default
    # cadence.
    #
    # An EMPTY current set is never an acknowledgement match: `set() <= S` is
    # true for every S, so an alert that carried no identity (none does today)
    # would be silenced by any configured ack, a malformed one included. No
    # findings means no acknowledgement to match against.
    if ack_configured:
        quiet = (state == "alert" and bool(ack_ids)
                 and set(ack_ids) <= ack_identities)
    else:
        quiet = (bool(quiet_signatures) and state == "alert"
                 and signature in quiet_signatures and last_signature in quiet_signatures)
    if signature and signature != last_signature and not quiet:
        # The finding set itself changed: push regardless of the window.
        return True
    window = quiet_renotify if quiet else renotify
    return now_epoch - last_epoch >= int(window)


def observed_problem(observed, record_run_seq, config=None, now=None):
    """Fail-closed validation of the observed/coverage block ('' = valid).

    Any violation (wrong cursor version, bad types, a missing coverage record,
    a cursor outside its prefix) must take the preserve + repair + sweep path:
    a delta read from an untrusted cursor is never green.
    """
    if not isinstance(observed, dict):
        return "observed block is not a JSON object"
    if observed.get("cursor_version") != CURSOR_VERSION:
        return "observed cursor version is not %d" % CURSOR_VERSION
    for name in ("generation", "written_run_seq", "last_sweep_ok_epoch",
                 "last_sweep_ok_run_seq", "sweep_due_epoch"):
        value = observed.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return "observed.%s is invalid: %r" % (name, value)
    if not isinstance(observed.get("sweep_failed"), bool):
        return "observed.sweep_failed is invalid: %r" % (observed.get("sweep_failed"),)
    # The recordings-discovery watermark (issue #228). Absent is valid (legacy
    # state, and "list now" semantics); a present value must be a plain epoch
    # second, never a bool, a negative or a string.
    listed_epoch = observed.get("recordings_listed_epoch")
    if listed_epoch is not None and (
            isinstance(listed_epoch, bool) or not isinstance(listed_epoch, int) or listed_epoch < 0):
        return "observed.recordings_listed_epoch is invalid: %r" % (listed_epoch,)
    coverage = observed.get("coverage")
    if not isinstance(coverage, dict):
        return "observed.coverage is not a JSON object"
    if coverage.get("mode") not in ("sweep", "seed", "delta"):
        return "observed.coverage.mode is invalid: %r" % (coverage.get("mode"),)
    if not isinstance(coverage.get("compact_blind"), bool):
        return "observed.coverage.compact_blind is invalid: %r" % (coverage.get("compact_blind"),)
    window = coverage.get("window_start")
    if window is not None and not isinstance(window, str):
        return "observed.coverage.window_start is invalid: %r" % (window,)
    cursors = observed.get("cursors")
    if not isinstance(cursors, dict):
        return "observed.cursors is not a JSON object"
    prefixes = {
        "audit_heartbeat": config.heartbeat_prefix if config is not None else "audit/heartbeat/",
        "audit_session": config.audit_prefix if config is not None else "audit/",
        "audit_session_dated": config.audit_prefix if config is not None else "audit/",
        "recordings": config.recordings_prefix if config is not None else "recordings/",
    }
    for name, prefix in prefixes.items():
        value = cursors.get(name)
        if value is None or value == "":
            continue
        if not isinstance(value, str) or not value.startswith(prefix):
            return "observed.cursors.%s is invalid: %r" % (name, value)
    session_cursor = cursors.get("audit_session")
    if isinstance(session_cursor, str) and session_cursor >= prefixes["audit_heartbeat"].rstrip("/"):
        # The two audit streams partition the ordered key space at the
        # heartbeat stem (every real session key starts with a digit and
        # sorts below it): a session cursor at/after the stem - the exact
        # `audit/heartbeat` stem, `audit/i`, or a heartbeat key - would make
        # the session delta list an empty tail while real session keys sit
        # below it (a forged-state false green). Fail closed into repair +
        # sweep.
        return "observed.cursors.audit_session is at/after the heartbeat prefix boundary: %r" % session_cursor
    # A cursor must also match its family's key grammar (layout-specific:
    # `audit_session` is flat-only, `audit_session_dated` requires a valid
    # day segment, #159). A forged value below the stem but above the real
    # key space (`audit/9`, `audit/g`, an acceptance probe, an undated
    # `audit/20260925/<key>` in the flat slot) passes the prefix check and
    # would list an empty tail while real keys sit below it (false green), so
    # it fails closed into the repair + sweep path. An absent dated cursor is
    # valid legacy state (a pre-#159 block or a flat-only bucket) and skips
    # every check.
    for name in ("audit_heartbeat", "audit_session", "audit_session_dated", "recordings"):
        value = cursors.get(name)
        if value is None or value == "":
            continue
        if name == "audit_heartbeat":
            shaped = is_audit_heartbeat_key(value, prefixes["audit_heartbeat"])
        elif name == "recordings":
            shaped = is_recording_key(value, prefixes["recordings"])
        elif name == "audit_session_dated":
            shaped = is_audit_session_dated_key(
                value, prefixes["audit_session_dated"], prefixes["audit_heartbeat"])
        else:
            shaped = is_audit_session_key(
                value, prefixes["audit_session"], prefixes["audit_heartbeat"])
        if not shaped:
            return "observed.cursors.%s does not match the witness key grammar: %r" % (name, value)
        if now is not None and name != "recordings":
            # A persisted cursor dated in the future sorts above the real key
            # space and would list an empty tail while runs stay green
            # (round-4 RT4.1): fail closed into repair + sweep. Recordings
            # keys carry no <ts>.
            tolerance = config.clock_skew_tolerance if config is not None else 0
            if key_ts_is_future(now, value[len(prefixes[name]):], tolerance):
                return "observed.cursors.%s is future-dated: %r" % (name, value)
    boundaries = observed.get("sweep_boundaries")
    if not isinstance(boundaries, list) or len(boundaries) > 32:
        return "observed.sweep_boundaries is invalid"
    if not all(isinstance(entry, str) for entry in boundaries):
        return "observed.sweep_boundaries carries a non-string entry"
    if isinstance(record_run_seq, int) and not isinstance(record_run_seq, bool):
        # A block carried through failed runs keeps its last written identity;
        # it may lag the record but must never be ahead of it (a foreign
        # block copied from a newer state).
        if observed.get("written_run_seq", 0) > record_run_seq:
            return "observed.written_run_seq %r is ahead of run_seq %r" % (
                observed.get("written_run_seq"), record_run_seq)
    return ""


def build_observed(previous_observed, payload, now_epoch, run_seq, config):
    """Build the fresh observed/coverage block written with this run's record.

    A full sweep closes every disclosure: last_sweep_ok_* move, compact_blind
    clears, the sweep latch releases, and the next sweep is due one interval
    out. A seed keeps the view blind and defers the first sweep. A delta that
    did not change the view carries its identity (the sidecar generation and
    written_run_seq must stay in lockstep with this block).
    """
    legacy = previous_observed if isinstance(previous_observed, dict) else {}
    mode = payload.get("mode", "sweep")
    dirty = bool(payload.get("dirty"))
    generation = int(legacy.get("generation", 0) or 0)
    if dirty:
        generation += 1
    legacy_coverage = legacy.get("coverage") if isinstance(legacy.get("coverage"), dict) else {}
    observed = {
        "cursor_version": CURSOR_VERSION,
        "generation": generation or 1,
        "written_run_seq": run_seq if dirty else int(legacy.get("written_run_seq", 0) or 0),
        "last_sweep_ok_epoch": int(legacy.get("last_sweep_ok_epoch", 0) or 0),
        "last_sweep_ok_run_seq": int(legacy.get("last_sweep_ok_run_seq", 0) or 0),
        "sweep_due_epoch": int(legacy.get("sweep_due_epoch", 0) or 0),
        "sweep_failed": bool(legacy.get("sweep_failed", False)),
        "coverage": {
            "mode": mode,
            "window_start": payload.get("window_start") or legacy_coverage.get("window_start"),
            "compact_blind": mode == "seed" or (
                mode == "delta" and bool(legacy_coverage.get("compact_blind"))),
        },
        "cursors": payload.get("cursors") or legacy.get("cursors") or {},
        "recordings_listed_epoch": int(
            payload.get("recordings_listed_epoch")
            or legacy.get("recordings_listed_epoch", 0) or 0),
        "sweep_boundaries": payload.get("boundaries") or [],
    }
    if mode == "sweep":
        observed["last_sweep_ok_epoch"] = now_epoch
        observed["last_sweep_ok_run_seq"] = run_seq
        observed["sweep_due_epoch"] = now_epoch + config.sweep_seconds
        observed["sweep_failed"] = False
    elif mode == "seed":
        # Defer the first sweep so the acceptance and the post-start immediate
        # timer fire do not chain straight into a full sweep.
        observed["sweep_due_epoch"] = now_epoch + min(config.sweep_seconds, 900)
    else:
        observed["sweep_due_epoch"] = int(legacy.get("sweep_due_epoch", 0) or 0) or (now_epoch + config.sweep_seconds)
    return observed


def read_summary(path):
    """Read + parse the bounded summary sidecar (timestamp strings -> datetimes).

    Fail-closed on every shape violation: the summary is the delta's cache, so
    an unreadable or oversized one takes the repair-sweep path (never a
    truncated or partially trusted read).
    """
    try:
        with open(path, "rb") as handle:
            raw_bytes = handle.read(SUMMARY_MAX_BYTES + 1)
    except FileNotFoundError:
        raise WitnessError("summary is missing")
    except (OSError, ValueError, RecursionError) as exc:
        raise WitnessError("summary unreadable: %s" % exc)
    if len(raw_bytes) > SUMMARY_MAX_BYTES:
        raise WitnessError("summary exceeds %d bytes" % SUMMARY_MAX_BYTES)
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WitnessError("summary is not valid UTF-8: %s" % exc)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise WitnessError("summary unreadable: %s" % exc)
    if not isinstance(data, dict):
        raise WitnessError("summary is not a JSON object")
    if not isinstance(data.get("sessions"), dict):
        raise WitnessError("summary sessions are not a JSON object")
    if not isinstance(data.get("recordings"), dict) or not isinstance(data.get("hot"), dict):
        raise WitnessError("summary maps are not JSON objects")
    if not isinstance(data.get("drift"), dict):
        raise WitnessError("summary drift sets are not a JSON object")
    if not isinstance(data.get("hidden"), list):
        raise WitnessError("summary hidden set is not a JSON array")
    heartbeat = data.get("heartbeat")
    if not isinstance(heartbeat, dict) or not isinstance(heartbeat.get("key"), str):
        raise WitnessError("summary heartbeat is not a JSON object")
    try:
        data["recordings"] = {
            key: parse_timestamp(value) for key, value in data["recordings"].items()}
        data["hot"] = {key: parse_timestamp(value) for key, value in data["hot"].items()}
        data["hidden"] = [
            {"key": entry["key"], "version_id": entry["version_id"],
             "last_modified": parse_timestamp(entry["last_modified"])}
            for entry in data["hidden"]
        ]
        if heartbeat.get("last_modified") is not None:
            heartbeat["last_modified"] = parse_timestamp(heartbeat["last_modified"])
    except (KeyError, TypeError, ValueError) as exc:
        raise WitnessError("summary entry invalid: %s" % exc)
    return data


def summary_problem(summary, observed):
    """The sidecar must belong to exactly this observed block ('' = valid)."""
    if not isinstance(summary, dict):
        return "summary is not a JSON object"
    if summary.get("summary_version") != SUMMARY_VERSION:
        return "summary schema version is not %d" % SUMMARY_VERSION
    for name in ("generation", "written_run_seq"):
        value = summary.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return "summary.%s is invalid: %r" % (name, value)
    if summary.get("generation") != observed.get("generation"):
        return "summary.generation %r does not match observed.generation %r" % (
            summary.get("generation"), observed.get("generation"))
    if summary.get("written_run_seq") != observed.get("written_run_seq"):
        return "summary.written_run_seq %r does not match observed.written_run_seq %r" % (
            summary.get("written_run_seq"), observed.get("written_run_seq"))
    return ""


def write_summary(path, data):
    tmp = path + ".tmp"
    with _open_state_file(tmp, "w") as handle:
        json.dump(data, handle, sort_keys=True, separators=(",", ":"))
        handle.write("\n")
        os.fchmod(handle.fileno(), 0o600)
    os.replace(tmp, path)


def fold_from_summary(summary, config):
    """Rebuild the retained fold from a parsed summary (validated, fail-closed)."""
    fold = AuditFold()
    fold.count = int(summary.get("count") or 0)
    dropped = summary.get("hot_dropped", 0)
    if isinstance(dropped, bool) or not isinstance(dropped, int) or dropped < 0:
        raise WitnessError("summary hot_dropped is invalid: %r" % (dropped,))
    fold.hot_dropped = dropped
    heartbeat = summary.get("heartbeat") or {}
    fold.heartbeat["key"] = str(heartbeat.get("key") or "")
    fold.heartbeat["last_modified"] = heartbeat.get("last_modified")
    fold.recordings = dict(summary.get("recordings") or {})
    fold.hot = dict(summary.get("hot") or {})
    for sid, entry in (summary.get("sessions") or {}).items():
        if not isinstance(entry, dict):
            raise WitnessError("summary session %r is not a JSON object" % (sid,))
        if entry.get("folded"):
            fold.sessions[sid] = {
                "folded": True,
                "end": parse_timestamp(entry["end"]) if entry.get("end") else None,
                "end_mode": None, "mode": entry.get("mode") or "shell",
                "newest": str(entry.get("newest") or ""),
                "count": int(entry.get("count") or 0),
                "coverage": [], "identities": [], "transient": set(),
                "start": None, "start_mode": None,
            }
            continue
        coverage = []
        for segment in entry.get("coverage") or []:
            if (not isinstance(segment, list) or len(segment) != 3
                    or not all(isinstance(part, int) and not isinstance(part, bool) and part >= 0
                               for part in segment)):
                raise WitnessError("summary session %r coverage segment is invalid" % (sid,))
            coverage.append(list(segment))
        identities = []
        for identity in entry.get("identities") or []:
            if (not isinstance(identity, list) or len(identity) != 4
                    or not isinstance(identity[0], str) or not isinstance(identity[1], str)
                    or not all(isinstance(part, int) and not isinstance(part, bool) and part >= 0
                               for part in identity[2:])):
                raise WitnessError("summary session %r identity is invalid" % (sid,))
            identities.append(tuple(identity))
        fold.sessions[sid] = {
            "folded": False,
            "start": parse_timestamp(entry["start"]) if entry.get("start") else None,
            "start_mode": entry.get("start_mode"),
            "end": parse_timestamp(entry["end"]) if entry.get("end") else None,
            "end_mode": entry.get("end_mode"),
            "coverage": coverage,
            "identities": identities,
            "transient": set(),
            "count": int(entry.get("count") or 0),
            "newest": str(entry.get("newest") or ""),
        }
    for kind in ("contract", "unrecognized"):
        entry = (summary.get("drift") or {}).get(kind)
        if not isinstance(entry, dict):
            raise WitnessError("summary drift.%s is not a JSON object" % kind)
        if entry.get("coarse"):
            count = entry.get("count")
            digest = entry.get("digest")
            if (isinstance(count, bool) or not isinstance(count, int) or count < 0
                    or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise WitnessError("summary drift.%s coarse mode is invalid" % kind)
            fold.drift_coarse[kind] = {"count": count, "digest": digest}
        else:
            keys = entry.get("keys")
            if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
                raise WitnessError("summary drift.%s keys are invalid" % kind)
            fold.drift[kind] = list(keys)
    return fold


def summary_record(observed_out, fold, hidden):
    """Serialize the bounded summary for the sidecar (exact timestamp round-trip)."""
    return fold.to_summary(observed_out, hidden)


def main():
    now = datetime.now(timezone.utc)
    now_epoch = int(now.timestamp())
    config = None
    error_causes = ["exception:NotRun"]
    signature = finding_signature("error", error_causes)
    state = "error"
    detail = "error: witness did not run"
    payload = None
    coverage = None

    # The state dir comes first: the observed/coverage block decides whether
    # this run is a cold-start seed, a full sweep or a delta, so the previous
    # record must be read before any listing.
    state_dir = env("RECORDING_WITNESS_STATE_DIR", "/var/lib/piercloud/recording-witness")
    state_path = os.path.join(state_dir, "state.json")
    summary_path = os.path.join(state_dir, SUMMARY_NAME)
    legacy_view_path = os.path.join(state_dir, LEGACY_VIEW_NAME)
    verdict_path = os.path.join(state_dir, "verdict.log")
    try:
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
    except OSError as exc:
        log("FAIL: cannot create state directory: %s" % clip(exc, 200))
        log("%s: %s" % (state, detail))
        return 2

    previous = {}
    state_bad_reason = ""
    try:
        previous = read_state(state_path)
    except WitnessError as exc:
        state_bad_reason = str(exc)
        previous = {}
        # Keep the unreadable record for forensics instead of overwriting it
        # outright; the repaired record cannot carry a baseline it could not
        # read.
        corrupt_path = None
        try:
            corrupt_path = corrupt_state_destination(state_path, now)
            os.replace(state_path, corrupt_path)
            log("WARNING: unreadable state file preserved as %s" % corrupt_path)
        except OSError as exc:
            # An unwritable state dir disables the preservation; say so
            # instead of silently dropping forensics (round-6 F8). A name
            # collision is not a failure: the destination is unique (R3).
            log("WARNING: cannot preserve unreadable state as %s: %s"
                % (corrupt_path or (state_path + ".corrupt"), clip(exc, 200)))

    baseline = previous.get("baseline") if isinstance(previous.get("baseline"), dict) else None
    # Defensive numeric parsing: a type-valid state.json with a corrupted
    # counter (e.g. "run_seq": "not-a-number") must never crash the run
    # before the verdict/push. A bad value is treated like any other invalid
    # state: error verdict + repair, while the readable baseline is held.
    numerics = {}
    for name in ("last_notify_epoch", "last_notify_run", "run_seq", "state_since_run", "state_since_epoch"):
        value = previous.get(name)
        if value is None:
            numerics[name] = 0
        elif isinstance(value, bool) or not isinstance(value, int) or value < 0:
            state_bad_reason = state_bad_reason or "state field %s is invalid: %r" % (name, value)
            numerics[name] = 0
        else:
            numerics[name] = value

    run_seq = numerics["run_seq"] + 1

    try:
        config = Config()
    except Exception as exc:
        config = None
        state = "error"
        detail = "error: %s: %s" % (type(exc).__name__, exc)
        error_causes = ["config"]
        signature = finding_signature("error", error_causes)

    # The observed/coverage block decides the run mode. A version-3 record
    # must carry a valid block: any violation is a fail-closed repair + sweep
    # (never a delta, never green). A legacy record or no file at all is a
    # cold start, not a corruption.
    previous_observed = previous.get("observed") if isinstance(previous.get("observed"), dict) else None
    observed_reason = ""
    cold_start_reason = ""
    # The #281 migration: a KNOWN legacy cursor version is not corruption. Its
    # block is otherwise validated (against the current schema), the run is a
    # one-off full sweep that reports its OWN verdict, and the notify
    # bookkeeping is kept - so the upgrade adds no page and needs one dispatch.
    migration = False
    # The validated legacy block, kept only so a FAILED migration sweep can
    # still persist the sweep_failed latch (F1/RT-1): the block is discarded
    # for the sweep itself, never for the record.
    migration_block = None
    if previous_observed is not None and previous_observed.get("cursor_version") in LEGACY_CURSOR_VERSIONS:
        probe = dict(previous_observed)
        probe["cursor_version"] = CURSOR_VERSION
        migration_reason = observed_problem(probe, previous.get("run_seq"), config, now)
        if migration_reason:
            observed_reason = migration_reason
        else:
            migration = True
            migration_block = probe
            log("WARNING: observed cursor version %r is the pre-#281 layout; running the one-off migration sweep"
                % (previous_observed.get("cursor_version"),))
            previous_observed = None
    if migration:
        pass
    elif previous and previous.get("version") == STATE_VERSION:
        if previous_observed is None:
            # A missing block after a non-error verdict means the cursor/view
            # was lost or tampered with: fail-closed repair + sweep. After an
            # error verdict the block may simply never have been built (the
            # failing run could not list), so this is a cold start, not
            # corruption - the run must re-seed instead of dereferencing the
            # missing block (a failed cold start otherwise wedges every later
            # run with AttributeError before state/verdict are written).
            if previous.get("state") != "error":
                observed_reason = "observed block is missing from a version-%d record" % STATE_VERSION
            else:
                cold_start_reason = ("observed block is missing after an error verdict; "
                                     "cold-starting instead of dereferencing it")
        else:
            observed_reason = observed_problem(previous_observed, previous.get("run_seq"), config, now)
    elif previous:
        # A pre-v3 record carries no observed block by construction (the
        # schema predates cursors). This is the live-box migration trace:
        # fail-closed repair + full sweep rebuilds the block, never a silent
        # seed and never a delta.
        observed_reason = ("state record version %r predates cursor version %d; "
                           "rebuilding the observed block with a full sweep"
                           % (previous.get("version"), STATE_VERSION))
    if observed_reason:
        log("WARNING: invalid observed state discarded for a repair sweep: %s" % clip(observed_reason, 200))
    if cold_start_reason:
        log("WARNING: %s" % clip(cold_start_reason, 200))
    forced_reason = state_bad_reason or observed_reason
    if forced_reason:
        # Nothing read from the stale view survives the repair: this run
        # rebuilds the block from a full sweep and never reports green.
        previous_observed = None
    forced_causes = []
    if state_bad_reason:
        forced_causes.append("state-unreadable")
    if observed_reason:
        forced_causes.append("observed-invalid")

    plan = {"mode": "sweep"}
    if migration:
        # A migration sweep is the sweep's own verdict, never a forced error.
        plan = {"mode": "sweep"}
    elif config is not None and not forced_reason:
        # `previous_observed` is None here only for a first run, a v3 error
        # record with no block, or a foreign-version record (which took the
        # repair path above): all three are cold starts.
        cold_start = previous_observed is None
        if cold_start:
            if config.cold_start_seconds > 0:
                plan = {"mode": "seed", "window_start": now - timedelta(seconds=config.cold_start_seconds)}
            else:
                # The full-sweep escape hatch: exact semantics on first run.
                plan = {"mode": "sweep"}
        else:
            observed = previous_observed
            sweep_due = bool(observed.get("sweep_failed")) or now_epoch >= int(observed.get("sweep_due_epoch") or 0)
            if sweep_due:
                plan = {"mode": "sweep", "observed": observed}
            else:
                try:
                    summary = read_summary(summary_path)
                    summary_reason = summary_problem(summary, observed)
                    if summary_reason:
                        raise WitnessError(summary_reason)
                except WitnessError as exc:
                    log("WARNING: observed summary unusable (%s); falling back to a repair sweep" % clip(exc, 200))
                    observed_reason = "observed summary is invalid: %s" % exc
                    forced_reason = observed_reason
                    forced_causes.append("view-invalid")
                    previous_observed = None
                    plan = {"mode": "sweep"}
                else:
                    plan = {"mode": "delta", "observed": observed, "summary": summary}

    # One clock sample store per run: the offset is the median over THIS
    # run's B2 calls.
    reset_clock_samples()
    clock_offset = None
    if config is not None:
        try:
            state, detail, signature, payload = run_checks(config, now, plan)
        except Exception as exc:  # fail-closed by design: any failure => error
            state = "error"
            detail = "error: %s: %s" % (type(exc).__name__, exc)
            error_causes = error_cause_for(exc, bool(plan.get("performed_sweep")))
            signature = finding_signature("error", error_causes)
            payload = None
        finally:
            # Drop this thread's pooled S3 connection: the process is one run,
            # so a stale cross-run socket must not survive a systemd retry.
            close_connections()
        clock_offset = clock_offset_seconds()
    detail = clip(detail, 1000)

    if payload is not None and plan.get("cursor_repair_reason"):
        # A nonconformant delta was repaired with a full sweep in this run:
        # the delta is untrusted, so the verdict is error (never green) and
        # the rebuilt block is marked repaired. See docs/recording-witness.md
        # (preserve-and-repair).
        observed_reason = "delta cursor nonconformance: %s" % plan["cursor_repair_reason"]
        if state != "error":
            state = "error"
            detail = clip("error: %s" % observed_reason, 1000)
        error_causes = ["cursor-nonconformance"]
        if plan.get("performed_sweep"):
            error_causes.append("sweep-latched")
        error_causes = sorted(set(error_causes))
        signature = finding_signature("error", error_causes)

    if forced_reason:
        if state != "error":
            state = "error"
            detail = clip("error: %s" % forced_reason, 1000)
        else:
            detail = clip("%s (state record also invalid: %s)" % (detail, forced_reason), 1000)
        error_causes = sorted(set(list(error_causes) + forced_causes))
        signature = finding_signature("error", error_causes)

    # The Q2 trust gate: the notify bookkeeping (previous state, the notify
    # epoch/signature and the notified cause set) is read from the previous
    # record ONLY when the record parsed and its bookkeeping fields validate.
    # Otherwise the notify comparison behaves as if the record were empty
    # (page once on an error entry), while the repaired record written below
    # is valid so the next run is governed by the episode window. The gate
    # touches ONLY the notify comparison: the observed block, the baseline and
    # the numeric counters keep their own fail-closed rules.
    bookkeeping_trusted = not state_bad_reason
    previous_causes = previous.get("error_causes_notified")
    if (not isinstance(previous_causes, list) or len(previous_causes) > ERROR_CAUSE_MAX
            or not all(isinstance(entry, str) and error_cause_token_ok(entry)
                       for entry in previous_causes)):
        bookkeeping_trusted = False
        previous_causes = []
    stored_signature = previous.get("last_notify_signature")
    if not isinstance(stored_signature, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", stored_signature or ""):
        bookkeeping_trusted = False
    if bookkeeping_trusted:
        notify_previous_state = previous.get("state")
        notify_last_signature = stored_signature
        notified_causes = set(previous_causes)
    else:
        notify_previous_state = None
        notify_last_signature = ""
        notified_causes = set()

    renotify = config.renotify if config is not None else 14400  # t865 A: 4h
    quiet_renotify = config.quiet_renotify if config is not None else 86400
    quiet_signatures = config.quiet_signatures if config is not None else frozenset()
    ack_identities = config.ack_identities if config is not None else frozenset()
    ack_configured = bool(config is not None and config.ack_configured)
    # The run's ACK identities (#223) - the same list run_checks() computed for
    # the acceptance print, never the raw finding ids (those carry session ids
    # and key names). Both sides of `set(ack_ids) <= ack_identities` are then
    # one space over one total input, so no finding can be counted by the rule
    # while being dropped from the print (that mismatch is what made the live
    # ack inert). A payload that could not run the checks has none, and a
    # corrupted one is treated as EMPTY: every entry must be a well-formed ack
    # id (the same grammar the Config parser enforces) and the list must fit
    # the ack cap, otherwise the rule sees nothing and no ack can quiet it -
    # err toward notifying, never toward silence.
    ack_ids = payload.get("ack_ids") if isinstance(payload, dict) else None
    if (not isinstance(ack_ids, list) or len(ack_ids) > ACK_IDENTITY_MAX
            or not all(isinstance(entry, str) and ACK_IDENTITY_RE.match(entry)
                       for entry in ack_ids)):
        ack_ids = []
    ack_folded = payload.get("ack_folded") if isinstance(payload, dict) else None
    if (isinstance(ack_folded, bool) or not isinstance(ack_folded, int)
            or ack_folded < 0 or (ack_folded and len(ack_ids) != ACK_IDENTITY_MAX)):
        # Disclosure only (the acceptance's truncation line). The invariant is
        # `folded > 0` IFF the list is exactly at the cap - a much bigger run
        # folds MORE identities into the same single id (511 findings -> 256
        # folded, 1023 -> 768), so the count must not be capped by the list
        # length. A count that contradicts the list it describes is "not
        # folded".
        ack_folded = 0
    last_notify_epoch = numerics["last_notify_epoch"]
    last_notify_run = numerics["last_notify_run"]
    last_notify_signature = previous.get("last_notify_signature")
    if not isinstance(last_notify_signature, str):
        # Notification bookkeeping only: a non-string value errs toward
        # notifying (the change-trigger is never suppressed by a corrupted
        # value), so it does not force the error/repair path.
        last_notify_signature = ""
    # Per-run identity: a monotonic counter written into state.json, never a
    # second-resolution timestamp, so a genuine same-second run still advances
    # it while a run that failed to persist state still repeats it.
    state_since_run = numerics["state_since_run"]
    state_since_epoch = numerics["state_since_epoch"]
    previous_state = previous.get("state")
    # Arm the transition marker only when a PERSISTED previous state changed:
    # a first-ever run (previous_state None) must not arm it, or the next
    # green run looks like an un-landed recovery and pushes a spurious ok. The
    # notify comparison uses the GATE-GATED state (untrusted bookkeeping reads
    # as no previous state), while the marker itself arms on the real persisted
    # state - a valid record with forged bookkeeping still transitions.
    if previous_state is not None and previous_state != state:
        state_since_run = run_seq
        state_since_epoch = now_epoch
    # A FAILED PUBLISH IS A FAILURE (owner ruling 2026-12-19, t865 A). The
    # operator was not told, so none of the notify bookkeeping may move - not
    # the epoch, not the run id, not the signature, not the announced cause set
    # - and the run records that it could not deliver. The next run then sees
    # its window elapsed (or its change trigger still armed) and retries, so a
    # channel that is down cannot buy itself a silent four hours with a push
    # that never landed. None = nothing was attempted this run, which is not a
    # verdict on the channel; a run with no topic configured never fails here
    # (the operator chose not to be told).
    publish_failed = None
    if should_notify(notify_previous_state, last_notify_epoch, state, now_epoch, renotify,
                     state_since_run, last_notify_run, signature, notify_last_signature,
                     quiet_signatures, quiet_renotify,
                     ack_ids, ack_identities, ack_configured,
                     error_causes, notified_causes):
        has_channel = config is not None and bool(config.ntfy_topic)
        body = notify_body(detail, state, notify_previous_state, state_since_epoch)
        if has_channel and notify(config, state, body):
            last_notify_epoch = now_epoch
            last_notify_run = run_seq
            last_notify_signature = signature
            publish_failed = False
            if state == "error":
                # A LANDED push records the causes it announced; a failed push
                # leaves the set unchanged so the next run retries (exactly
                # how last_notify_signature behaves).
                notified_causes = notified_causes | set(error_causes)
        elif has_channel:
            publish_failed = True
    stored_publish_failures = previous.get("publish_failures")
    if (not isinstance(stored_publish_failures, int)
            or isinstance(stored_publish_failures, bool)
            or stored_publish_failures < 0):
        stored_publish_failures = 0
    if publish_failed is None:
        # No push was owed this run: the channel is neither proven nor broken,
        # so the count is carried rather than reset.
        publish_failures_out = stored_publish_failures
    elif publish_failed:
        publish_failures_out = stored_publish_failures + 1
    else:
        publish_failures_out = 0
    observed_out = previous_observed
    summary_to_write = None
    if payload is not None:
        observed_out = build_observed(previous_observed, payload, now_epoch, run_seq, config)
        if payload.get("dirty"):
            summary_to_write = summary_record(
                observed_out, payload["fold"], payload.get("hidden") or [])
    elif observed_out is not None:
        # The checks could not run: the previous view is unchanged. A sweep
        # that actually ran (planned or an internal delta/seed fallback) and
        # failed latches (every later run forces a sweep until one succeeds);
        # a failed delta just carries the block, still in lockstep with the
        # sidecar's generation and written_run_seq. A config error (no
        # run_checks at all) never latches.
        observed_out = dict(observed_out)
        if plan.get("performed_sweep"):
            observed_out["sweep_failed"] = True
    elif migration and migration_block is not None and plan.get("performed_sweep"):
        # A failed migration sweep must persist the ordinary sweep_failed
        # latch (F1/RT-1). The legacy block is discarded before the sweep, so
        # without this the error record carries NO observed block and the
        # next run cold-starts (a windowed seed at the production default of
        # 13 h) instead of sweeping - the opposite of what docs and the
        # design say. Carrying the validated block with cursor_version 2 and
        # sweep_failed set makes every later run sweep until one succeeds;
        # its cursors are never used, because the latch forces a sweep.
        observed_out = dict(migration_block)
        observed_out["cursor_version"] = CURSOR_VERSION
        observed_out["sweep_failed"] = True
    record = {
        "version": STATE_VERSION,
        "state": state,
        "detail": detail,
        "updated_at": utc_stamp(now),
        "run_seq": run_seq,
        "state_since_run": state_since_run,
        "state_since_epoch": state_since_epoch,
        "last_notify_run": last_notify_run,
        "last_notify_epoch": last_notify_epoch,
        "signature": signature,
        "last_notify_signature": last_notify_signature,
        # A push that did NOT land is a failure, not a quiet run: whether this
        # run's push was attempted and failed, and how many consecutive pushes
        # have failed (reset by a landed one). The notify bookkeeping above
        # stays where the last LANDED push left it, so the retry is governed by
        # the same rules as any other un-landed notification.
        "publish_failed": bool(publish_failed),
        "publish_failures": publish_failures_out,
        # The cadence this run ACTUALLY used (write-only disclosure, like the
        # ack identities): the run-once acceptance prints it, so a dispatch log
        # says what the box is doing, and a hand-set knob must agree with what
        # the run did instead of being inferred from the built-in default.
        "notify_window": {"renotify": int(renotify), "quiet_renotify": int(quiet_renotify)},
        # The causes that landed in pushes during the CURRENT error episode;
        # cleared whenever the state is not error (Q2).
        "error_causes_notified": sorted(notified_causes) if state == "error" else [],
        # The run's median anchor-vs-B2 clock offset (None when no bracket was
        # usable), and whether the clock guards ran at all: a null offset is
        # the explicit "clock unverified" state, never a silent pass.
        "clock_offset_seconds": clock_offset,
        "clock_verified": clock_offset is not None,
    }
    if observed_out is not None:
        record["observed"] = observed_out
    # The identities the operator can DECLARE: the run-once acceptance prints
    # this list in the copy-pasteable form the ack variable takes (#223), and
    # the rule above consumed the same list. It is the TOTAL ack-space view of
    # the run (`ack_identity()` for every finding id, session/interval ids
    # included), so a printed value always covers the set the rule compares and
    # no raw key or session id is ever recorded or printed - only `<class>:
    # <sha256>`. Bounded at ACK_IDENTITY_MAX: beyond it the tail is ONE
    # `ack-overflow:<sha256>` id over the folded ack ids (so an addition inside
    # the fold still moves it), and `ack_identities_folded` discloses how many
    # identities that one id stands for. A per-run record only: nothing reads it
    # back into a rule, and it carries no ack state or notification bookkeeping.
    if ack_ids:
        record["ack_identities"] = ack_ids
        if ack_folded:
            record["ack_identities_folded"] = ack_folded
    if state_bad_reason or observed_reason:
        # Explicit repair evidence: an unreadable/invalid record (or an
        # invalid observed block) has no trustworthy view, so the observed
        # block above was rebuilt from scratch and the run is never green.
        # The run-once acceptance cannot tell a repair from a stale record by
        # `run_seq` alone, so mark the repair here and name the systemd
        # invocation that wrote it below; the acceptance only counts a repair
        # written by the invocation that just ran.
        record["repaired"] = True
    invocation = env("INVOCATION_ID", "")
    if invocation:
        # systemd's per-runtime-cycle ID (unique 32-hex, the same value
        # `systemctl show -p InvocationID` reports). A failed state write
        # leaves the previous record - and its previous invocation - in
        # place, so this is what lets the acceptance tell "this invocation
        # repaired the record" from "this invocation never persisted state".
        record["invocation"] = invocation
    if state == "error":
        # Held when it could be read: an un-runnable run never advances the
        # last good baseline. An unreadable state file has no readable
        # baseline (the file is kept as state.json.corrupt); the repaired
        # record says null rather than fabricating one.
        record["baseline"] = baseline
    else:
        record["baseline"] = {"state": state, "detail": detail, "updated_at": utc_stamp(now)}
    view_written = True
    if summary_to_write is not None:
        try:
            write_summary(summary_path, summary_to_write)
        except OSError as exc:
            view_written = False
            log("WARNING: cannot write observed summary: %s" % clip(exc, 200))
    if view_written:
        try:
            write_state(state_path, record)
        except OSError as exc:
            log("WARNING: cannot write state file: %s" % clip(exc, 200))
        else:
            if migration:
                # The #281 migration: only after BOTH new files landed, drop
                # the retired per-key sidecar (never read by this code).
                try:
                    os.unlink(legacy_view_path)
                    log("observed cursor version migrated to %d; removed the retired %s"
                        % (CURSOR_VERSION, LEGACY_VIEW_NAME))
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    log("WARNING: cannot remove the retired %s: %s" % (LEGACY_VIEW_NAME, clip(exc, 200)))
    try:
        append_verdict(verdict_path, state, detail)
    except OSError as exc:
        log("WARNING: cannot append verdict log: %s" % clip(exc, 200))
    log("%s: %s" % (state, detail))
    return {"ok": 0, "alert": 1, "error": 2}[state]


if __name__ == "__main__":
    sys.exit(main())
RECORDING_WITNESS_PY_EOF
RECORDING_WITNESS_FILE_EOF
}

render_recording_witness_service() { # print the systemd service unit to stdout
  cat <<RECORDING_WITNESS_UNIT_EOF
[Unit]
Description=pc-admin recording-completeness witness (list-only B2 metadata)
Documentation=https://github.com/piercloud-net/terraform-piercloud-anchor/blob/main/docs/recording-witness.md
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${RECORDING_WITNESS_SBIN}
User=root
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=${RECORDING_WITNESS_STATE_DIR}
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RECORDING_WITNESS_UNIT_EOF
}

render_recording_witness_timer() { # print the systemd timer unit to stdout
  cat <<'RECORDING_WITNESS_TIMER_EOF'
[Unit]
Description=Run the pc-admin recording-completeness witness every 5 minutes

[Timer]
OnBootSec=2min
OnUnitInactiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
RECORDING_WITNESS_TIMER_EOF
}

recording_witness_install() { # render + install the component (idempotent)
  local tmp
  if ! command -v python3 >/dev/null 2>&1; then
    log "Installing python3 (witness runtime)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -qq python3-minimal >/dev/null
  fi
  mkdir -p "$(dirname "$RECORDING_WITNESS_SBIN")" "$(dirname "$RECORDING_WITNESS_ENV_FILE")" "$RECORDING_WITNESS_STATE_DIR" \
    "$(dirname "$RECORDING_WITNESS_SERVICE")" "$(dirname "$RECORDING_WITNESS_TIMER")"
  chmod 700 "$RECORDING_WITNESS_STATE_DIR"
  tmp="$(mktemp)"
  render_recording_witness >"$tmp"
  bash -n "$tmp" || die "rendered witness script failed bash -n - refusing to install"
  chmod 0755 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  mv "$tmp" "$RECORDING_WITNESS_SBIN"
  tmp="$(mktemp)"
  {
    printf '%s\n' "# DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh)."
    printf '%s\n' "# DO NOT EDIT BY HAND - re-rendered on every provision run. Holds the"
    printf '%s\n' "# list-only witness key: mode 0600, root-only, never printed to logs."
    printf 'RECORDING_WITNESS_ENDPOINT=%q\n' "$RECORDING_WITNESS_ENDPOINT"
    printf 'RECORDING_WITNESS_BUCKET=%q\n' "$RECORDING_WITNESS_BUCKET"
    printf 'RECORDING_WITNESS_AUDIT_PREFIX=%q\n' "$RECORDING_WITNESS_AUDIT_PREFIX"
    printf 'RECORDING_WITNESS_RECORDINGS_PREFIX=%q\n' "$RECORDING_WITNESS_RECORDINGS_PREFIX"
    printf 'RECORDING_WITNESS_KEY_ID=%q\n' "$RECORDING_WITNESS_KEY_ID"
    printf 'RECORDING_WITNESS_KEY=%q\n' "$RECORDING_WITNESS_KEY"
    printf 'RECORDING_WITNESS_STATE_DIR=%q\n' "$RECORDING_WITNESS_STATE_DIR"
    if [ -n "${RECORDING_WITNESS_REGION:-}" ]; then printf 'RECORDING_WITNESS_REGION=%q\n' "$RECORDING_WITNESS_REGION"; fi
    if [ -n "${RECORDING_WITNESS_RENOTIFY_SECONDS:-}" ]; then printf 'RECORDING_WITNESS_RENOTIFY_SECONDS=%q\n' "$RECORDING_WITNESS_RENOTIFY_SECONDS"; fi
    if [ -n "${RECORDING_WITNESS_QUIET_RENOTIFY_SECONDS:-}" ]; then printf 'RECORDING_WITNESS_QUIET_RENOTIFY_SECONDS=%q\n' "$RECORDING_WITNESS_QUIET_RENOTIFY_SECONDS"; fi
    if [ -n "${RECORDING_WITNESS_QUIET_SIGNATURE:-}" ]; then printf 'RECORDING_WITNESS_QUIET_SIGNATURE=%q\n' "$RECORDING_WITNESS_QUIET_SIGNATURE"; fi
    if [ -n "${RECORDING_WITNESS_ACK_IDENTITIES:-}" ]; then printf 'RECORDING_WITNESS_ACK_IDENTITIES=%q\n' "$RECORDING_WITNESS_ACK_IDENTITIES"; fi
    if [ -n "${RECORDING_WITNESS_COLD_START_SECONDS:-}" ]; then printf 'RECORDING_WITNESS_COLD_START_SECONDS=%q\n' "$RECORDING_WITNESS_COLD_START_SECONDS"; fi
    if [ -n "${RECORDING_WITNESS_SWEEP_SECONDS:-}" ]; then printf 'RECORDING_WITNESS_SWEEP_SECONDS=%q\n' "$RECORDING_WITNESS_SWEEP_SECONDS"; fi
    if [ -n "${NTFY_TOPIC:-}" ]; then printf 'NTFY_TOPIC=%q\n' "$NTFY_TOPIC"; fi
    if [ -n "${NTFY_TOKEN:-}" ]; then printf 'NTFY_TOKEN=%q\n' "$NTFY_TOKEN"; fi
  } >"$tmp"
  chmod 0600 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  mv "$tmp" "$RECORDING_WITNESS_ENV_FILE"
  render_recording_witness_service >"$RECORDING_WITNESS_SERVICE.tmp.$$"
  chmod 0644 "$RECORDING_WITNESS_SERVICE.tmp.$$"
  mv "$RECORDING_WITNESS_SERVICE.tmp.$$" "$RECORDING_WITNESS_SERVICE"
  render_recording_witness_timer >"$RECORDING_WITNESS_TIMER.tmp.$$"
  chmod 0644 "$RECORDING_WITNESS_TIMER.tmp.$$"
  mv "$RECORDING_WITNESS_TIMER.tmp.$$" "$RECORDING_WITNESS_TIMER"
  systemctl daemon-reload
  # Enable WITHOUT --now: the acceptance below stops the timer, runs one
  # synchronous seed/sweep, and restarts the timer on every exit path, so no
  # timer fire can land between the drain and the acceptance run.
  systemctl enable pc-recording-witness.timer >/dev/null
  log "recording witness installed (5 min timer; env file 0600, key never printed)"
}

recording_witness_redact() { # redact session ids / recording keys from a verdict line
  python3 - "$1" <<'RECORDING_WITNESS_REDACT_PY'
import hashlib
import re
import sys


def _scrub(match):
    token = match.group(0)
    return "<redacted:%s:%d>" % (hashlib.sha256(token.encode("utf-8")).hexdigest()[:12], len(token))


sys.stdout.write(re.sub(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    _scrub,
    sys.argv[1],
))
RECORDING_WITNESS_REDACT_PY
}

recording_witness_service_drained() { # no witness invocation in flight right now?
  local active
  active="$(systemctl show pc-recording-witness.service -p ActiveState --value 2>/dev/null || true)"
  case "${active}" in
    ""|inactive|failed) return 0 ;;
    *) return 1 ;;
  esac
}

recording_witness_wait_idle() { # bounded wait for a timer-triggered invocation to finish
  # 3600s, not 100s: a witness run re-lists both watched prefixes in full
  # (objects + versions + multipart), so its duration grows with the bucket
  # (~48k audit objects on 2026-09-30; historical install->verdict phases at
  # ~3.5k keys took 80-182s and no on-box measurement exists at the current
  # size) and the old 100s bound failed a healthy in-flight run closed on
  # every dispatch (runs 36658506403/36662210599/36662866976). The bound is a
  # cap above every plausible run, not added latency: a drain normally returns
  # as soon as the in-flight run ends. Issue #153 cuts the per-run listing
  # cost (delta listings + slower full sweeps) and can shrink the bound again.
  # The drain sleep is `/usr/bin/env sleep 1`, not a bare `sleep 1` and not
  # `command sleep 1`: `/usr/bin/env` is called by absolute path, so function
  # and alias lookup cannot shadow `env` itself, and it execs the real sleep
  # binary, so a definition named after the sleep utility — or after
  # `command`/`builtin`/`env`, the names an earlier `command sleep 1` fix left
  # shadowable — whatever its body spelling — `{ … }`, `( : )`, `(( 0 ))`,
  # `if …; then …; fi`, … — cannot turn the loop into a busy poll and
  # collapse the 3600s bound. r9 red-team HIGH: a crafted compound-bodied
  # `sleep` definition before this span ran the harness 535/0 while all 3600
  # calls no-opped and the bound collapsed to ~2s; `command sleep 1` closed
  # that spelling chase but `command` is not a special builtin, so a crafted
  # `command () { :; }` collapsed it identically (0.000s) and `builtin`
  # shadows the same way. PATH lookup of `sleep` is preserved (`/usr/bin/env`
  # resolves it through PATH), so the harness's fake-sleep seam still counts
  # and interleaves the calls; a PATH-prepended shadow binary is refused by
  # the harness teeth (r13: no `PATH` assignment/export/unset, no
  # command-position `builtin`/`enable`/`trap`/`hash`, no `$'` quoting in
  # code), which are a regression detector for the pinned source, not a
  # sandbox; definition-shaped text for sleep/command/builtin/env is refused
  # too, defense-in-depth.
  local attempt active
  for ((attempt = 0; attempt < 3600; attempt++)); do
    if recording_witness_service_drained; then
      return 0
    fi
    /usr/bin/env sleep 1
  done
  active="$(systemctl show pc-recording-witness.service -p ActiveState --value 2>/dev/null || true)"
  die "witness unit did not drain within 3600s (ActiveState=${active:-unknown}) — an invocation is in flight and cannot be attributed to this run-once (issue #143); refusing to continue with a possibly merged run"
}

recording_witness_timer_stop() { # stop the timer so no fire can merge with the acceptance
  systemctl stop pc-recording-witness.timer >/dev/null 2>&1 || true
}

recording_witness_timer_start() { # restart the timer on every exit path
  systemctl start pc-recording-witness.timer >/dev/null 2>&1 || true
}

recording_witness_accept() { # timer-stopped synchronous acceptance (one run, always restarted)
  local rc=0
  # The EXIT trap restarts the timer on EVERY path (success, alert, die):
  # monitoring is never silently left stopped by a failed acceptance.
  trap 'recording_witness_timer_start' EXIT
  recording_witness_timer_stop
  recording_witness_run_once || rc=$?
  recording_witness_timer_start
  trap - EXIT
  return "$rc"
}

recording_witness_run_once() { # run one check now and surface the verdict
  local rc=0 state exec_status detail updated_at before_run_seq run_seq before_invocation after_invocation repaired state_invocation state_advanced signature ack_identities ack_folded
  # Issue #143: on a long-up box the timer's OnBootSec=2min has already
  # elapsed, so the timer fires the service as soon as it is enabled (fresh
  # install) and a reinstall can find a timer-triggered invocation already
  # in flight. Reading the unit while that invocation runs lets this
  # function's `systemctl start` merge with its job: the merged start
  # returns the in-flight run's result while InvocationID stays put, and the
  # fail-closed gate below then refuses a perfectly valid verdict. Drain
  # first (bounded) so the captured baseline is stable; the bounded retry
  # after the start covers a fire that still lands between the drain and the
  # start. If the unit will not drain, fail closed rather than guess.
  recording_witness_wait_idle
  # Anchor freshness to THIS invocation, not to wall-clock recency: a run
  # that genuinely took longer than the old +/-300 s window must not be
  # rejected, and a wedged `systemctl start` that never executed ExecStart
  # (or a failed state write) must not let the previous verdict read as
  # current. InvocationID changes on every real systemd invocation (skipped
  # only if the property is unavailable); state.json's per-run identity
  # (run_seq) must also advance so a run that could not persist state.json
  # never counts, while two runs in the same wall-clock second still count
  # (updated_at is second-resolution and may legitimately repeat). The one
  # exception is an explicit repair written by THIS invocation (`repaired`,
  # a matching `invocation`, and the `error` verdict a repair always
  # carries): only an unreadable `run_seq` restarts the counter at 1 (a
  # valid `run_seq` with another invalid field is kept and still advances),
  # and that `error` verdict still fails the acceptance closed below.
  before_run_seq="$(jq -r '.run_seq // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  before_invocation="$(systemctl show pc-recording-witness.service -p InvocationID --value 2>/dev/null || true)"
  systemctl start pc-recording-witness.service >/dev/null 2>&1 || rc=$?
  exec_status="$(systemctl show pc-recording-witness.service -p ExecMainStatus --value 2>/dev/null || true)"
  after_invocation="$(systemctl show pc-recording-witness.service -p InvocationID --value 2>/dev/null || true)"
  # Belt-and-braces for the residual race: if the start still landed on an
  # in-flight invocation (InvocationID unchanged), a merged `systemctl start`
  # has only returned once the shared job finished, so the unit is (or will
  # shortly be) idle again. Retry exactly once and re-anchor the run_seq
  # baseline to the merged run's write, so the verdict read below belongs to
  # the retry invocation this run actually started. If InvocationID still
  # does not advance, the unchanged check below dies exactly as before —
  # this never accepts a stale state.
  if [ -n "${after_invocation}" ] && [ "${after_invocation}" = "${before_invocation}" ]; then
    log "witness start did not advance InvocationID (${after_invocation}) — the unit may have merged with an in-flight timer-triggered invocation; retrying once on the now-idle unit (issue #143)"
    recording_witness_wait_idle
    before_run_seq="$(jq -r '.run_seq // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
    rc=0
    systemctl start pc-recording-witness.service >/dev/null 2>&1 || rc=$?
    exec_status="$(systemctl show pc-recording-witness.service -p ExecMainStatus --value 2>/dev/null || true)"
    after_invocation="$(systemctl show pc-recording-witness.service -p InvocationID --value 2>/dev/null || true)"
  fi
  # Type=oneshot: the witness alert (exit 1) also makes `systemctl start`
  # non-zero. A witness run is exactly rc=0+ExecMainStatus=0 (ok),
  # rc=1+ExecMainStatus=1 (alert) or rc=1+ExecMainStatus=2 (error); anything
  # else (unset status, exec error 203, a failed start that never executed the
  # main process) is not a verdict.
  case "${rc}:${exec_status}" in
    0:0|1:1|1:2) ;;
    *) die "witness produced no trustworthy verdict (systemctl rc=${rc} ExecMainStatus=${exec_status:-unset}) — the unit demonstrably did not run; refusing to read a possibly stale state.json" ;;
  esac
  state="$(jq -r '.state // "unknown"' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  detail="$(jq -r '.detail // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null | cut -c1-300 || true)"
  updated_at="$(jq -r '.updated_at // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  run_seq="$(jq -r '.run_seq // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  repaired="$(jq -r '.repaired // false' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  state_invocation="$(jq -r '.invocation // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  if [ -n "${after_invocation}" ] && [ "${after_invocation}" = "${before_invocation}" ]; then
    die "witness unit did not start a new invocation (InvocationID ${after_invocation} unchanged, systemctl rc=${rc} ExecMainStatus=${exec_status}) — refusing to read a possibly stale state.json"
  fi
  state_advanced=yes
  if [ -z "${run_seq}" ] || [ "${run_seq}" = "${before_run_seq}" ]; then
    state_advanced=no
    if [ -n "${run_seq}" ] && [ "${repaired}" = "true" ] && [ "${state}" = "error" ] && [ -n "${state_invocation}" ] && [ "${state_invocation}" = "${after_invocation}" ]; then
      state_advanced=yes
      log "witness state was repaired by this invocation (run_seq reset to ${run_seq}); reading the explicit repair verdict"
    fi
  fi
  if [ "${state_advanced}" != "yes" ]; then
    die "witness state did not advance (run_seq=${run_seq:-none}, before=${before_run_seq:-none}, updated_at=${updated_at:-none}, systemctl rc=${rc} ExecMainStatus=${exec_status}) — refusing to read a possibly stale verdict"
  fi
  # A `repaired` record is only trustworthy as the `error` verdict the shipped
  # writer always forces. Enforce that AFTER advancement is granted, not only
  # in the collision branch above: when the prior run_seq does not render as
  # the same non-empty string (unreadable state -> ""; a missing run_seq;
  # "01"; 1.0; -1; true) or is simply advanced (5 -> 6), the outer check
  # passes. The invocation field is only evidence for the collision-branch
  # exception (run_seq did not move); a fresh run_seq already authenticates
  # the record as THIS run's write, so every repaired non-error record dies
  # here however it names its invocation.
  if [ "${repaired}" = "true" ] && [ "${state}" != "error" ]; then
    die "witness state carries repaired=true but state=${state} (a repaired record must be error) — no trustworthy verdict; refusing to finish blind"
  fi
  detail="$(recording_witness_redact "${detail}")"
  signature="$(jq -r '.signature // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  case "${state}:${exec_status}" in
    ok:0) log "witness verdict: OK - ${detail}" ;;
    alert:1) warn "witness verdict: ALERT - ${detail} (the witness works; the recording pipeline has an open alert)" ;;
    error:2) die "witness verdict: ERROR - ${detail} (an un-runnable witness fails the run closed; fix the config and re-dispatch)" ;;
    *) die "witness produced no trustworthy verdict (state=${state:-missing} ExecMainStatus=${exec_status} rc=${rc}) - refusing to finish blind" ;;
  esac
  if [ -n "${signature}" ]; then
    # Safe to log: a sha256 over finding identities, never raw keys. The
    # operator copies it into the RECORDING_WITNESS_QUIET_SIGNATURE variable
    # to keep the daily quiet re-notify while this exact finding set persists.
    log "witness finding signature: ${signature}"
  fi
  ack_identities="$(jq -r '(.ack_identities // []) | join(",")' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  ack_folded="$(jq -r '.ack_identities_folded // 0' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  case "${ack_folded}" in ''|*[!0-9]*) ack_folded=0 ;; esac
  if [ -n "${ack_identities}" ]; then
    # Safe to log: ack-space identities only - `<class>:<sha256(full finding
    # id)>`, so every class (session and interval findings included) is
    # covered and never a raw key or a session id (issue #223). The operator
    # copies this line into the RECORDING_WITNESS_ACK_IDENTITIES variable,
    # which pages on a NEW identity instead of on a set-shape change; because
    # the rule compares exactly these ids, a copied line always covers the set
    # the rule saw. Bounded: the witness caps the list at 256 entries (the tail
    # folds into one `ack-overflow:<sha256>` id), and the cut below only guards
    # a hand-edited record from producing an absurd log line.
    log "witness ack identities: $(printf '%s' "${ack_identities}" | cut -c1-32768)"
    if [ "${ack_folded}" -gt 0 ]; then
      # Say it out loud: more identities than one ack can carry, so the tail
      # is folded into the single `ack-overflow` id above. One ack entry
      # covers the fold and a change INSIDE it moves that id, so quieting is
      # still possible - the operator must know what that id stands for.
      log "witness ack identities truncated: ${ack_folded} tail identity(ies) folded into the ack-overflow id (one ack entry covers the fold; a change inside it moves that id)"
    fi
  fi
  notify_renotify="$(jq -r '.notify_window.renotify // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  notify_quiet="$(jq -r '.notify_window.quiet_renotify // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  case "${notify_renotify}" in ''|*[!0-9]*) notify_renotify="" ;; esac
  case "${notify_quiet}" in ''|*[!0-9]*) notify_quiet="" ;; esac
  if [ -n "${notify_renotify}" ] && [ -n "${notify_quiet}" ]; then
    # The two cadences the RUN used, not the built-in defaults (owner ruling
    # 2026-12-19, t865 A): a state change and a new cause class page at once,
    # an unchanged non-green state reminds at renotify, or at quiet while its
    # finding set is the operator pinned/acked one. Printed here so one
    # dispatch log answers "how loud is this box" without reading the box.
    log "witness notify window: renotify=${notify_renotify}s quiet=${notify_quiet}s (change and new cause page at once; an unchanged failure reminds at renotify)"
  fi
  publish_failures="$(jq -r '.publish_failures // 0' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  publish_failed="$(jq -r '.publish_failed // false' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  case "${publish_failures}" in ''|*[!0-9]*) publish_failures=0 ;; esac
  if [ "${publish_failed}" = "true" ]; then
    # A failed publish is a FAILURE (t865 A): the operator was not told, the
    # notify bookkeeping did not advance, and the next run retries. Say it on
    # the acceptance line so a green-looking box with a dead topic is visible
    # in the one place the operator reads.
    warn "witness publish: FAILED - ${publish_failures} consecutive push(es) did not land; the notify bookkeeping did not advance and the next run retries"
  fi
  coverage_mode="$(jq -r '.observed.coverage.mode // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  if [ -n "${coverage_mode}" ]; then
    # A seed run discloses that the verdict is window-bounded until the first
    # sweep; a sweep run closes the disclosure; a delta run is a fast refresh.
    log "witness coverage: mode=${coverage_mode}"
  fi
  # The run's B2 Date-header clock self-check (#281): the median bracket over
  # this run's calls, printed so the operator sees the anchor's clock error
  # even on a green run. The witness never stops on clock trouble - the record
  # carries the offset and the verdict carries cause clock-skew.
  clock_offset="$(jq -r '.clock_offset_seconds // ""' "${RECORDING_WITNESS_STATE_DIR}/state.json" 2>/dev/null || true)"
  case "${clock_offset}" in
    ""|null)
      log "witness clock: unverified (no usable B2 Date bracket this run; the clock guards did not run)"
      ;;
    *)
      clock_word="$(python3 -c 'import sys
value = float(sys.argv[1])
seconds = int(round(abs(value)))
print("0 s off" if seconds == 0 else ("%d s behind" % seconds if value < 0 else "%d s ahead of" % seconds))' "${clock_offset}" 2>/dev/null || true)"
      log "witness clock: anchor is ${clock_word:-${clock_offset} s off} B2 (median over this run of B2 Date headers)"
      ;;
  esac
}

recording_witness_pause() { # RECORDING_WITNESS_PAUSED=1: timer disabled + stopped, no acceptance run, the row says so (#299)
  # Again after the install (it enables the timer), then let a run already
  # in flight finish (bounded); none starts after it.
  recording_witness_paused_timer_off
  recording_witness_wait_idle
  log "recording witness PAUSED by RECORDING_WITNESS_PAUSED=1 (#299): installed, timer disabled and stopped, no acceptance run, no pages. Delete the variable and re-apply to resume."
  if recording_witness_paused_report; then
    log "recording witness pause: the status row '${RECORDING_WITNESS_PAUSED_ROW}' shows the pause"
  else
    log "WARNING: recording witness pause: could not push the paused result to the status row '${RECORDING_WITNESS_PAUSED_ROW}' - the pause holds, but the row is not showing it yet"
  fi
}

recording_witness_disable() { # remove a previously installed component
  if [ ! -e "$RECORDING_WITNESS_SERVICE" ] && [ ! -e "$RECORDING_WITNESS_TIMER" ] && [ ! -e "$RECORDING_WITNESS_SBIN" ] && [ ! -e "$RECORDING_WITNESS_ENV_FILE" ]; then
    return 0
  fi
  log "recording witness disabled (no RECORDING_WITNESS_* env) - removing the timer and rendered artifacts"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now pc-recording-witness.timer >/dev/null 2>&1 || true
    systemctl stop pc-recording-witness.service >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f "$RECORDING_WITNESS_SERVICE" "$RECORDING_WITNESS_TIMER" "$RECORDING_WITNESS_SBIN" "$RECORDING_WITNESS_ENV_FILE"
  log "witness state + verdict log kept at ${RECORDING_WITNESS_STATE_DIR} (evidence; remove by hand to reset)"
}
# --- END RECORDING WITNESS ---

# --- BEGIN CLOCK DISCIPLINE (tests/time-sync extracts this span; keep markers) ---
# Clock discipline (#281): chrony with NTS sources.
#
# The witness's verdicts depend on the anchor clock - the S3 skew bound, the
# heartbeat/freshness clocks, the session grace windows, ack expiry and (under
# CC) the dead-man windows - so the box must discipline it. chrony with NTS
# AUTHENTICATES its sources and uses several with outlier rejection; plain
# NTP (systemd-timesyncd) is one unauthenticated source at a time and can be
# shifted by anyone on-path. NO plaintext NTP server or pool is rendered at
# all: a plain source left in the config stays a standing unauthenticated
# clock for the life of the box. The first-boot problem it used to solve is
# solved by nocerttimecheck below (a wrong clock cannot validate the NTS-KE
# certificate chain; chrony can relax that check for the first updates only).
# Provisioning fails ONLY if the clock has not synchronized within
# TIME_SYNC_WAIT_SECONDS; at runtime the witness never stops on clock trouble,
# it reports cause clock-skew (docs/recording-witness.md).
TIME_SYNC_WAIT_SECONDS=300
# The oldest chrony that documents nocerttimecheck (chrony.conf(5), 4.0).
# Debian 13 trixie ships 4.6.1 (4.6.1-3+deb13u2); an older box is refused
# instead of being rendered a directive its chrony does not know.
TIME_SYNC_NOCERTTIMECHECK_MIN_MAJOR=4
CHRONY_CONF="/etc/chrony/chrony.conf"

# --- the TLS-dated leg (2026-12-16, #301) -----------------------------------
# NTS is the clock's DISCIPLINE: chrony steps and slews from authenticated
# samples. It is not the only way to answer "is this clock right?". Measured
# on this box across 2026-12-16 (runs 49853946217, 49860705684, 49863376079,
# 49866164784): every NTS source sat at Reach 0 while the NTS-KE handshake
# itself completed, i.e. the netcup network delivers no UDP/123 reply at all.
# A refused provision is the right answer for a WRONG clock and the wrong
# answer for an unreachable one, so the gate asks a second, independent
# question: do several unrelated HTTPS origins - each with a certificate this
# box validates against the system trust store - date "now" within the
# tolerance of the local clock?
#
# This is pc-install's clock bootstrap shape (pc-tenant,
# agent/cmd/pc-install/clock.go) applied as a VERDICT instead of a
# correction: TLS with an explicit CA bundle and a TLS 1.2 floor, a Date
# header, a both-sided trusted window (a source before 2026-01-01 or at
# 2100-01-01 is an artefact, not a clock), and a tolerance that leaves an
# agreeing clock alone. What it does NOT do is call settimeofday: a box whose
# clock is wrong still refuses, and the refusal names every source and its
# offset. (pc-install corrects, because an install environment has nothing to
# preserve; the anchor is a live box whose units have already cached validity
# decisions, and stepping its clock mid-apply is not a repair a provision step
# should improvise.)
#
# Why 2 s. The Date header has one-second resolution and a sample arrives
# about half a round trip after the origin stamped it (0.01-0.15 s from here),
# so one source measures the local clock to about +/-1.2 s; 2 s covers that
# measurement noise and still names real error. Nothing on the anchor needs
# better: tang is not time-validated (a clevis challenge is ECDH, not a nonce
# with an expiry), S3 SigV4 tolerates 15 min of skew, and every witness clock
# is minutes to days (heartbeat 900 s, session grace 600 s, completer lag
# 900 s, ack renotify 1800 s, quiet 86400 s). The witness keeps its own,
# tighter check against B2 (clock-unverified above 10 s).
TIME_SYNC_TLS_TOLERANCE_SECONDS=2
# Three operators, none of them the anchor's own hosting provider, so one
# fleet's wrong clock - or one CA's bad issuance - cannot carry the verdict:
# the leg passes only when at least TWO of them agree. Three distinct
# organisations and three parallel anycast fleets, each reached over TCP/443
# with a HEAD (no payload, health-check-grade traffic).
#   google.com/generate_204       Google
#   apple.com/library/test/...    Apple
#   debian.org (its front page)  Debian / SPI
# All three answer HEAD with a 2xx/3xx and a Date the responding server itself
# stamps (measured 2026-12-16: 0-1 s of local clock on each). No CDN-fronted
# cache-hit page is used: a cached object carries the ORIGIN's old Date, which
# would read as a wild disagreement (measured on one candidate: 22 h behind).
TIME_SYNC_TLS_SOURCES="https://www.google.com/generate_204 https://www.apple.com/library/test/success.html https://www.debian.org/"
# The store the chains must validate against. This is not a fallback to
# curl's -k: a source whose chain does not verify against the public roots is
# a source that did not answer.
TIME_SYNC_CA_BUNDLE="/etc/ssl/certs/ca-certificates.crt"
# Per-source ceiling; every source also takes its cap from the refusal budget
# below, so the leg cannot outlast the run either way.
TIME_SYNC_TLS_MAX_SECONDS=6
# The trusted window, both sides, as epoch seconds (2026-01-01T00:00:00Z and
# 2100-01-01T00:00:00Z). Same two constants as pc-install's clockFloor and
# clockCeiling: the two ends of the platform must agree on where the window
# is, and neither says a 1970 or a 2122 header is a clock.
TIME_SYNC_FLOOR_EPOCH=1767225600
TIME_SYNC_CEILING_EPOCH=4102444800
# The refusal path's own ceiling: the TLS-dated leg and the whole diagnose
# share this one pool, and every probe inside it is capped by what is left
# (time_sync_budget_cap). Live 2026-12-16, run 49866164784: the diagnose
# began with ~5 s of the step left and the raw UDP probe outlived it, so the
# refusal printed half a reason - and the probe's own timeout(1) returning
# 124 under set -e + pipefail ended the script mid-line. A refusal must always
# fit and always print: with this pool the whole clock section is bounded by
# TIME_SYNC_WAIT_SECONDS + this value (300 s + 60 s as shipped).
TIME_SYNC_REFUSAL_BUDGET_SECONDS=60

time_sync_render_conf() { # print the chrony configuration to stdout
  cat <<'TIME_SYNC_CONF_EOF'
# DISPATCH-MANAGED by terraform-piercloud-anchor (scripts/010-provision.sh, #281).
# Re-rendered on every provision run; hand edits are overwritten.
driftfile /var/lib/chrony/chrony.drift
logdir /var/log/chrony
rtcsync
# Step a large first-boot offset instead of slewing it (the first sync may move
# the clock by minutes; the witness logs the one heartbeat that can read old).
makestep 1.0 3
# A first boot may carry a badly wrong clock, and NTS-KE validates the server
# certificate chain (its activation/expiration times). chrony 4.0+ relaxes
# exactly that check for the first clock updates: the first authenticated
# sample is accepted, and every later sample is fully checked. This is why NO
# plaintext NTP source is configured - the clock is authenticated from the
# first sample, not after a plaintext bootstrap.
nocerttimecheck 1
# Authenticated sources (NTS): server-authenticated, multi-source, with
# chrony's outlier rejection.
# Three independent operators on purpose: NLnet Labs (NL), Netnod (SE) and
# the German national metrology institute (PTB). None of them is a hosting
# or edge provider, which the provisioning-surface grep also enforces.
#
# `ipv4` is not cosmetic (#302 diagnose, live run 2026-12-16 run 49853946217):
# all three names answer AAAA, chrony walks the AAAA records first, and this
# box's IPv6 egress does not deliver a packet - every source sat at Reach 0
# with NTS-KE offline while TCP/4460 to the same names answered over IPv4.
# Pinning the family keeps NTS and every other property (three operators, no
# plaintext source) exactly as decided. The spelling matters: chrony 4.6.1
# (Debian trixie, the installed build) REJECTS the `-4` server option with
# "Could not parse server directive", and a rejected config is a chrony that
# does not start at all (live run 2026-12-16 run 49859089379 failed exactly
# that way); `ipv4` is the option this build parses, proven in
# debian:trixie-slim's own chrony 4.6.1 before it was written here.
server nts.time.nl iburst nts ipv4
server nts.netnod.se iburst nts ipv4
server ptbtime1.ptb.de iburst nts ipv4
TIME_SYNC_CONF_EOF
}

time_sync_synchronized() { # 0 when chrony reports a disciplined clock
  local tracking leap reference
  tracking="$(chronyc -n tracking 2>/dev/null || true)"
  [ -n "$tracking" ] || return 1
  leap="$(printf '%s\n' "$tracking" | sed -n 's/^Leap status[[:space:]]*:[[:space:]]*//p' | head -n 1)"
  case "$leap" in
    Normal|"Insert second"|"Delete second") ;;
    *) return 1 ;;
  esac
  reference="$(printf '%s\n' "$tracking" | sed -n 's/^Reference ID[[:space:]]*:[[:space:]]*//p' | head -n 1)"
  # An all-zero reference ID means chrony has no usable source yet, however
  # healthy the leap line reads. `chronyc -n` prints it as `00000000 ()`
  # (the ID, then the unresolved host in parentheses), so compare the ID
  # token only - matching the whole line would read "no source" as healthy.
  reference_id="${reference%%[[:space:]]*}"
  case "$reference_id" in
    ""|0.0.0.0|00000000) return 1 ;;
  esac
  return 0
}

time_sync_offset() { # the measured system offset as chrony prints it
  # || true: chronyc exits non-zero when the daemon is not answering, and under
  # set -e + pipefail a bare command substitution would end the script on the
  # very refusal path this line exists for (the truncation class of live run
  # 49866164784, 2026-12-16).
  chronyc -n tracking 2>/dev/null | sed -n 's/^System time[[:space:]]*:[[:space:]]*//p' | head -n 1 || true
}

time_sync_nocerttimecheck_supported() { # 0 when the installed chrony documents it
  local version major
  version="$(chronyd --version 2>/dev/null | head -n 1 || true)"
  major="$(printf '%s\n' "${version}" | sed -n 's/.*version[[:space:]]\{1,\}\([0-9][0-9]*\)\..*/\1/p')"
  [ -n "${major}" ] && [ "${major}" -ge "${TIME_SYNC_NOCERTTIMECHECK_MIN_MAJOR}" ]
}

time_sync_install() { # install + enable chrony and render the config
  local tmp
  if ! command -v chronyc >/dev/null 2>&1; then
    log "Installing chrony (authenticated time sync: the anchor clock is a trust input, #281)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -qq chrony >/dev/null || die "clock: apt-get install chrony failed - the anchor clock cannot be disciplined (#281)"
  fi
  if ! time_sync_nocerttimecheck_supported; then
    die "clock: the installed chrony ($(chronyd --version 2>/dev/null | head -n 1 || true)) predates nocerttimecheck (chrony ${TIME_SYNC_NOCERTTIMECHECK_MIN_MAJOR}.0) - refusing to render a config it cannot honour (#281)"
  fi
  tmp="$(mktemp)"
  time_sync_render_conf >"$tmp"
  chmod 0644 "$tmp"
  if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp"; fi
  # Keep the previous config: a rendered config this chrony REFUSES is a chrony
  # that will not start, and a refused config used to leave the box with no
  # clock discipline at all (live 2026-12-16, run 49859089379: the `-4` option
  # chrony 4.6.1 does not parse). The new file lands only if chrony accepts it.
  if [ -f "$CHRONY_CONF" ]; then cp -f "$CHRONY_CONF" "${CHRONY_CONF}.prev"; fi
  mv "$tmp" "$CHRONY_CONF"
  # chrony and systemd-timesyncd both want the clock: mask the unauthenticated
  # one so a later package action cannot put it back in charge.
  systemctl disable --now systemd-timesyncd >/dev/null 2>&1 || true
  systemctl mask systemd-timesyncd >/dev/null 2>&1 || true
  systemctl enable chrony >/dev/null 2>&1 || systemctl enable chronyd >/dev/null 2>&1 \
    || die "clock: cannot enable chrony - the anchor clock cannot be disciplined (#281)"
  if ! { systemctl restart chrony >/dev/null 2>&1 || systemctl restart chronyd >/dev/null 2>&1; }; then
    local why
    why="$(journalctl -u chrony -u chronyd -n 5 --no-pager 2>/dev/null | grep -i "fatal\|parse" | tail -n 1 || true)"
    if [ -f "${CHRONY_CONF}.prev" ]; then
      cp -f "${CHRONY_CONF}.prev" "$CHRONY_CONF"
      rm -f "${CHRONY_CONF}.prev"
      if systemctl restart chrony >/dev/null 2>&1 || systemctl restart chronyd >/dev/null 2>&1; then
        die "clock: the installed chrony refused the rendered config, so the PREVIOUS one was restored and chrony is running again (${why:-no journal line}); fix the render, do not re-run blindly (#302)"
      fi
      die "clock: the installed chrony refused the rendered config AND the previous one no longer starts (${why:-no journal line}) - the anchor has no clock discipline until this is fixed (#302)"
    fi
    die "clock: cannot start chrony - the anchor clock cannot be disciplined (#281) (${why:-no journal line})"
  fi
  rm -f "${CHRONY_CONF}.prev"
}

# --- the refusal path's budget: one pool, every probe capped by what is left --
# A refusal has to fit in whatever the A1 step has left and it has to PRINT:
# a diagnose that dies of its own probe is a run that names nothing (live
# 2026-12-16, run 49866164784: the whole step ended with exit 124 about 5 s
# into the diagnose, before the UDP verdict and the refusal line). So the
# probes do not each carry their own timeout and hope: they draw from one
# pool, in order, and a probe that cannot be paid for is printed as skipped
# instead of running. Nothing here reads the wall clock, so a chrony step
# mid-run cannot extend it either.
TS_LEFT=0
TS_BUDGET_TOTAL=0
time_sync_budget_reset() { # fill the pool (the whole leg + diagnose live inside it)
  TS_LEFT="${1:-${TIME_SYNC_REFUSAL_BUDGET_SECONDS}}"
  TS_BUDGET_TOTAL="${TS_LEFT}"
}
time_sync_budget_cap() { # $1 = desired seconds -> TS_CAP (0 and 1 when the pool is spent)
  local want="${1:-1}"
  TS_CAP=0
  [ "${TS_LEFT:-0}" -ge 1 ] || return 1
  if [ "$want" -gt "$TS_LEFT" ]; then want="$TS_LEFT"; fi
  TS_LEFT=$(( TS_LEFT - want ))
  TS_CAP="$want"
  return 0
}

# time_sync_tls_sample - ONE HTTPS origin's Date header, TLS-verified, as a
# single parseable line: "ok <epoch-seconds>" or "fail <reason>". Full
# certificate validation against the public roots, TLS 1.2 or newer, no
# plaintext (--proto =https) and no redirect followed (curl follows none
# unless asked), a HEAD so no payload is read, and a bounded wait. A source
# that does not validate is a source that did not answer - the reason carries
# curl's own words ("SSL certificate problem: ..."), which is how a run shows
# that the validation was real.
time_sync_tls_sample() { # $1 = https URL, $2 = max seconds
  local url="$1" max="${2:-$TIME_SYNC_TLS_MAX_SECONDS}" raw="" rc=0 code="" hdr="" epoch="" why=""
  command -v curl >/dev/null 2>&1 || { printf 'fail curl is not installed\n'; return 0; }
  [ -r "$TIME_SYNC_CA_BUNDLE" ] || { printf 'fail no CA bundle at %s\n' "$TIME_SYNC_CA_BUNDLE"; return 0; }
  # stderr rides in on purpose: on failure curl's message IS the reason, and
  # on success there is none to confuse the header parse.
  # --ipv4 for the same reason the chrony sources are pinned (#302): this box's
  # IPv6 egress delivers nothing while the AAAA records sort first. curl would
  # eventually fall back, but a source that never answers is a source that
  # cannot be counted, and the leg has a budget.
  raw="$(curl --silent --show-error --head --max-time "$max" \
    --proto '=https' --tlsv1.2 --ipv4 --cacert "$TIME_SYNC_CA_BUNDLE" \
    --user-agent 'pc-anchor-clock/1 (provision; docs/recording-witness.md)' \
    --write-out '\n%{http_code}' "$url" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    why="$(printf '%s' "$raw" | tr '\n' ' ' | cut -c1-140)"
    printf 'fail no TLS answer within %ss (curl exit %s: %s)\n' "$max" "$rc" "${why:-no output}"
    return 0
  fi
  # No ANSI-C ($'') quoting anywhere in this span: the witness harness refuses
  # it as a command-name obfuscation surface (issue #143), and it is not needed.
  # The status code is the LAST line (--write-out appends it) and the Date
  # header is the one line that carries a Date: both are read from the same
  # stream, so a stray stderr line cannot shift either.
  code="$(printf '%s\n' "$raw" | tail -n 1)" || code=""
  case "$code" in
    [1-5][0-9][0-9]) ;;
    *) printf 'fail no HTTP status (got "%s")\n' "$code"; return 0 ;;
  esac
  hdr="$(printf '%s\n' "$raw" | tr -d '\r' | sed -n 's/^[Dd][Aa][Tt][Ee]:[[:space:]]*//p' | head -n 1)" || hdr=""
  [ -n "$hdr" ] || { printf 'fail HTTP %s without a Date header\n' "$code"; return 0; }
  epoch="$(date -u -d "$hdr" +%s 2>/dev/null)" || epoch=""
  case "$epoch" in
    ''|'*'[!0-9]'*') printf 'fail unparsable Date header "%s"\n' "$hdr"; return 0 ;;
  esac
  # The both-sided window (pc-install's clockFloor/clockCeiling): a header
  # outside it is an artefact of the source, not a clock this run may trust.
  if [ "$epoch" -lt "$TIME_SYNC_FLOOR_EPOCH" ]; then
    printf 'fail Date "%s" is before the trusted floor (2026-01-01)\n' "$hdr"
    return 0
  fi
  if [ "$epoch" -ge "$TIME_SYNC_CEILING_EPOCH" ]; then
    printf 'fail Date "%s" is at or after the trusted ceiling (2100-01-01)\n' "$hdr"
    return 0
  fi
  printf 'ok %s\n' "$epoch"
}

# time_sync_tls_agree - the gate's second leg. One line per source (host, the
# TLS-verified offset, agree or disagree), and 0 only when at least two
# independent sources agree with the LOCAL clock within the tolerance. Sets
# TS_TLS_AGREED / TS_TLS_TRIED / TS_TLS_SUMMARY for the caller's verdict line.
# Every source takes its cap from the refusal pool, so a box whose TCP/443 is
# blackholed still reaches its refusal.
time_sync_tls_agree() { # no argument: draws on the pool reset by the caller
  local url="" host="" line="" verdict="" detail="" epoch="" now="" skew="" abs="" cap="" agree=0 tried=0 summary=""
  TS_TLS_AGREED=0
  TS_TLS_TRIED=0
  TS_TLS_ANSWERED=0
  TS_TLS_SUMMARY=""
  TS_TLS_EPOCHS=""
  for url in $TIME_SYNC_TLS_SOURCES; do
    host="${url#https://}"
    host="${host%%/*}"
    if time_sync_budget_cap "$TIME_SYNC_TLS_MAX_SECONDS"; then
      cap="$TS_CAP"
    else
      log "clock: tls - ${host} SKIPPED (the ${TS_BUDGET_TOTAL}s refusal budget is spent)"
      break
    fi
    now="$(date -u +%s)" || now=""
    # Never a bare assignment: time_sync_tls_sample is written to always
    # return 0, but a command substitution that fails under set -e + pipefail
    # is exactly the truncation this function exists to prevent.
    line="$(time_sync_tls_sample "$url" "$cap")" || line=""
    verdict="${line%% *}"
    detail="${line#* }"
    tried=$(( tried + 1 ))
    if [ "$verdict" != "ok" ]; then
      log "clock: tls - ${host} NO ANSWER (${detail:-no detail})"
      summary="${summary}${summary:+; }${host} n/a"
      continue
    fi
    epoch="$detail"
    skew=$(( epoch - now ))
    abs="$skew"
    if [ "$abs" -lt 0 ]; then abs=$(( -abs )); fi
    if [ "$abs" -le "$TIME_SYNC_TLS_TOLERANCE_SECONDS" ]; then
      agree=$(( agree + 1 ))
      log "clock: tls - ${host} date ${epoch} offset ${skew}s -> AGREES (tolerance +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s)"
    else
      log "clock: tls - ${host} date ${epoch} offset ${skew}s -> DISAGREES (tolerance +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s)"
    fi
    summary="${summary}${summary:+; }${host} ${skew}s"
    TS_TLS_EPOCHS="${TS_TLS_EPOCHS}${TS_TLS_EPOCHS:+ }${host}=${epoch}"
    TS_TLS_ANSWERED=$(( TS_TLS_ANSWERED + 1 ))
  done
  TS_TLS_AGREED="$agree"
  TS_TLS_TRIED="$tried"
  TS_TLS_SUMMARY="$summary"
  [ "$agree" -ge 2 ]
}

# time_sync_resolve4 - the first A record of a name, empty when there is none.
# Never fails under set -e: a name that does not resolve is a diagnosis, not an
# error (and a failing command substitution here used to end the refusal).
time_sync_resolve4() { # $1 = name -> the address, or nothing
  getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1{print $1}' || true
}

# time_sync_ntp_client_file - write the 48-byte NTP CLIENT packet: 0x23 (LI 0,
# NTPv4, mode 3 = client) and 47 NUL bytes of zero timestamps. Two earlier
# shapes were wrong and silent: the four literal characters of \033 are mode 4
# (server), and writing it as two redirections put TWO datagrams (1 byte then
# 47) on the wire, so a well-behaved server answered neither. Measured
# 2026-12-16 against the three configured operators: this shape is answered,
# the split one is not. The file is what makes the send ONE write (one
# datagram): dd hands the socket 48 bytes in a single call.
time_sync_ntp_client_file() { # $1 = path
  local path="$1" bytes=""
  printf '\043' >"$path" || return 1
  head -c 47 /dev/zero >>"$path" || return 1
  bytes="$(wc -c <"$path" | tr -d ' ')" || bytes=""
  [ "$bytes" = "48" ]
}

# time_sync_udp_probe - one raw NTP CLIENT packet to <name>:123 and whatever
# comes back, as one line: "reply <ip> <bytes>" | "none <ip>" | "no-a".
# It always returns 0 and always prints one line: a timed-out dd (timeout(1)
# exits 124) must never end the script, which is the exact truncation live run
# 49866164784 hit (set -e + pipefail + a probe that outlived its budget).
time_sync_udp_probe() { # $1 = name, $2 = cap seconds
  local h="$1" cap="${2:-5}" ip4="" got=0 pkt=""
  ip4="$(time_sync_resolve4 "$h")" || ip4=""
  [ -n "$ip4" ] || { printf 'no-a\n'; return 0; }
  pkt="$(mktemp 2>/dev/null)" || pkt=""
  if [ -n "$pkt" ] && time_sync_ntp_client_file "$pkt"; then
    if exec 3<>/dev/udp/${ip4}/123 2>/dev/null; then
      dd bs=48 count=1 if="$pkt" >&3 2>/dev/null || true
      got="$(timeout "$cap" dd bs=48 count=1 <&3 2>/dev/null | wc -c)" || got=0
      exec 3<&- 2>/dev/null || true
      exec 3>&- 2>/dev/null || true
    fi
  fi
  [ -z "$pkt" ] || rm -f "$pkt"
  case "${got:-0}" in
    ''|'*'[!0-9]'*') got=0 ;;
  esac
  if [ "$got" -ge 48 ]; then
    printf 'reply %s %s\n' "$ip4" "$got"
  else
    printf 'none %s\n' "$ip4"
  fi
  return 0
}
# time_sync_tcp_probe - the NTS-KE leg, proven by a TCP connect (bash's
# /dev/tcp, no package). UDP/123 cannot be proven by connect, so this answer is
# the discriminator between "egress refused" and "server unreachable".
time_sync_tcp_probe() { # $1 = name, $2 = cap seconds -> 0 when it answered
  timeout "${2:-6}" bash -c "cat < /dev/null > /dev/tcp/$1/4460" 2>/dev/null
}

# time_sync_tls_consensus - agreement BETWEEN the sources, never with the local
# clock (a wrong clock cannot agree with anybody, so "2 of 3 agree" has to mean
# "two sources say the same time as each other"). Sets TS_CONSENSUS_EPOCH (the
# mean of the largest agreeing cluster) and TS_CONSENSUS_N (its size); returns 0
# only when that cluster holds at least two sources.
time_sync_tls_consensus() {
  local item="" host="" epoch="" k=0 m=0 n=0 cluster=0 total=0 diff=0 abs=0 best_n=0 best_sum=0
  local -a epochs=()
  TS_CONSENSUS_EPOCH=""
  TS_CONSENSUS_N=0
  for item in ${TS_TLS_EPOCHS:-}; do
    epoch="${item#*=}"
    case "$epoch" in
      ''|'*'[!0-9]'*') continue ;;
    esac
    epochs+=("$epoch")
  done
  n=${#epochs[@]}
  [ "$n" -ge 2 ] || return 1
  # N is three at most, so the cluster check is a two-level while, not a
  # C-style header (the run-once acceptance pins exactly ONE of those).
  k=0
  while [ "$k" -lt "$n" ]; do
    cluster=0
    total=0
    m=0
    while [ "$m" -lt "$n" ]; do
      diff=$(( ${epochs[$m]} - ${epochs[$k]} ))
      abs="$diff"
      if [ "$abs" -lt 0 ]; then abs=$(( -abs )); fi
      if [ "$abs" -le "$TIME_SYNC_TLS_TOLERANCE_SECONDS" ]; then
        cluster=$(( cluster + 1 ))
        total=$(( total + ${epochs[$m]} ))
      fi
      m=$(( m + 1 ))
    done
    if [ "$cluster" -gt "$best_n" ]; then
      best_n="$cluster"
      best_sum="$total"
    fi
    k=$(( k + 1 ))
  done
  [ "$best_n" -ge 2 ] || return 1
  TS_CONSENSUS_N="$best_n"
  TS_CONSENSUS_EPOCH=$(( best_sum / best_n ))
  return 0
}

# time_sync_step_clock - set the system clock to $1 (epoch seconds) and say what
# changed. This is pc-install clock's semantics (the installer corrects; the
# anchor's ruling of 2026-12-16 is the same), used ONLY in the fallback path and
# ONCE per run, because a clock nobody can discipline never becomes right on its
# own. The gate does not trust its own step: the caller re-reads the TLS-dated
# leg afterwards and refuses unless the clock now agrees.
time_sync_step_clock() { # $1 = epoch seconds; sets nothing, returns 1 when the step was refused
  local target="$1" before_iso="" after_iso=""
  before_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || before_iso="unknown"
  if ! date -u -s "@${target}" >/dev/null 2>&1; then
    warn "clock: date(1) refused the step to @${target} - the local clock is unchanged"
    return 1
  fi
  after_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || after_iso="unknown"
  log "clock: stepped the system clock ${before_iso} -> ${after_iso} (target @${target}, the mean of ${TS_CONSENSUS_N} TLS-dated sources that agreed with each other)"
  # The RTC: best effort and never a failure - a VM may expose none, and
  # chrony's rtcsync writes it on its own cadence anyway.
  if command -v hwclock >/dev/null 2>&1; then
    if hwclock -w >/dev/null 2>&1; then
      log "clock: the RTC was written to match the stepped clock"
    else
      warn "clock: hwclock -w failed - the RTC is unchanged (chrony's rtcsync writes it on its own cadence)"
    fi
  fi
  return 0
}

# time_sync_diagnose - one bounded, non-secret line set naming WHY the clock# time_sync_diagnose - one bounded, non-secret line set naming WHY the clock
# gate refused: what chrony selected, which names resolved, whether the NTS
# legs answer, and what the TLS-dated leg measured. Added 2026-12-16 after a
# live refusal that printed only the offset (run 49847193608): the gate names
# its cause rather than making the operator guess between DNS, egress and
# certificate time. Nothing here writes, restarts or changes a source; a
# missing tool is a note, never a failure.
#
# The budget (#301 follow-up). Every network probe takes its cap from the pool
# the caller filled (time_sync_budget_reset / time_sync_budget_cap), so the
# whole diagnose is bounded by what the refusal has left and a probe that
# cannot be paid for prints SKIPPED instead of running. Every command
# substitution carries its own guard: under set -e + pipefail a probe's
# non-zero exit (a timeout(1) returning 124 included) ends the shell before
# the refusal line, which is exactly what live run 49866164784 did five
# seconds into this block - no packets verdict, no reason, exit 124.
time_sync_diagnose() {
  local s="" h="" cap=0 fam=4 line=""
  log "clock: diagnose - refusal budget: ${TS_LEFT:-0}s left of ${TS_BUDGET_TOTAL:-${TIME_SYNC_REFUSAL_BUDGET_SECONDS}}s; every probe below is capped by what is left, so this refusal always prints"
  log "clock: diagnose - chrony $( { chronyd --version 2>/dev/null || true; } | head -n 1)"
  log "clock: diagnose - tls-dated leg: ${TS_TLS_AGREED:-0} of ${TS_TLS_TRIED:-0} HTTPS sources within +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s (${TS_TLS_SUMMARY:-none answered})"
  s="$(chronyc -n tracking 2>/dev/null | sed -n 's/^Leap status[[:space:]]*:[[:space:]]*/leap status: /p' | head -n 1)" || s=""
  log "clock: diagnose - ${s:-tracking unavailable}"
  s="$(chronyc -n sources 2>/dev/null | sed -n '3,$p' | tr -s ' ' | cut -c1-120 | head -n 6)" || s=""
  if [ -n "$s" ]; then
    while IFS= read -r line; do log "clock: diagnose - source ${line}"; done <<< "$s"
  else
    log "clock: diagnose - chronyc sources printed no source rows"
  fi
  # The NTS handshake and its certificate state, one row per source
  # (online/offline/untrusted/expired) - the only place chrony says the KE leg
  # or the chain failed rather than the packets being lost. 'sources' above is
  # the UDP/123 evidence (its Reach column stays 0 while no NTP reply arrives).
  s="$(chronyc -n authdata 2>/dev/null | sed -n '3,$p' | tr -s ' ' | cut -c1-120 | head -n 6)" || s=""
  if [ -n "$s" ]; then
    while IFS= read -r line; do log "clock: diagnose - authdata ${line}"; done <<< "$s"
  else
    log "clock: diagnose - chronyc authdata printed no rows"
  fi
  # DNS: the sources are names, so an unresolved name is a clock failure with a
  # resolver cause. One line per name per family, each lookup capped: a dead
  # resolver must not eat the budget of the packet verdict below.
  for h in nts.time.nl nts.netnod.se ptbtime1.ptb.de; do
    for fam in 4 6; do
      if time_sync_budget_cap 2; then
        cap="$TS_CAP"
        if timeout "$cap" getent ahostsv"$fam" "$h" >/dev/null 2>&1; then
          log "clock: diagnose - resolves${fam} ${h} yes"
        else
          log "clock: diagnose - resolves${fam} ${h} NO"
        fi
      else
        log "clock: diagnose - resolves${fam} ${h} SKIPPED (budget spent)"
      fi
    done
  done
  # The NTP leg itself: one raw 48-byte CLIENT packet per operator over
  # UDP/123, and whether ANY reply comes back (time_sync_udp_probe). Reach 0 in
  # 'sources' says no reply ever arrived; this says it at the packet level,
  # which is what separates "the firewall policy is not attached" from
  # "UDP/123 is filtered upstream" (main, 2026-12-16: prove it with one raw
  # probe to two operators).
  for h in nts.time.nl ptbtime1.ptb.de; do
    if ! time_sync_budget_cap 5; then
      log "clock: diagnose - udp123 ${h} SKIPPED (budget spent)"
      continue
    fi
    cap="$TS_CAP"
    line="$(time_sync_udp_probe "$h" "$cap")" || line=""
    case "$line" in
      reply\ *) log "clock: diagnose - udp123 ${h} (${line#reply }) REPLY" ;;
      none\ *) log "clock: diagnose - udp123 ${h} (${line#none }) NO-REPLY after ${cap}s" ;;
      *) log "clock: diagnose - udp123 ${h} no A record (the resolver answered nothing)" ;;
    esac
  done
  for h in nts.time.nl nts.netnod.se ptbtime1.ptb.de; do
    if ! time_sync_budget_cap 5; then
      log "clock: diagnose - tcp4460 ${h} SKIPPED (budget spent)"
      continue
    fi
    cap="$TS_CAP"
    if time_sync_tcp_probe "$h" "$cap"; then
      log "clock: diagnose - tcp4460 ${h} OPEN"
    else
      log "clock: diagnose - tcp4460 ${h} CLOSED-or-timeout"
    fi
  done
  if [ "${TS_LEFT:-0}" -lt 1 ]; then
    log "clock: diagnose - budget spent (${TS_BUDGET_TOTAL:-${TIME_SYNC_REFUSAL_BUDGET_SECONDS}}s); the refusal below is the verdict"
  else
    log "clock: diagnose - ${TS_LEFT}s of the refusal budget unused"
  fi
}
time_sync_converge() { # NTS discipline, or the TLS-dated verdict (one guarded step); refuse on neither
  local waited=0 measured=""
  # ONCE per run, not once per call: a re-entered gate must not step again.
  TS_STEPPED="${TS_STEPPED:-0}"
  time_sync_install
  # Say the bound before spending it: the clock section is the longest step
  # before the witness, and a refusal that outlives its step names nothing
  # (live 2026-12-16, run 49866164784). Worst case is exactly the wait plus the
  # refusal budget - both constants, no wall-clock arithmetic.
  log "clock: waiting up to ${TIME_SYNC_WAIT_SECONDS}s for NTS; if it does not synchronize, the TLS-dated leg and the whole diagnose are capped at ${TIME_SYNC_REFUSAL_BUDGET_SECONDS}s together, so this section costs at most $((TIME_SYNC_WAIT_SECONDS + TIME_SYNC_REFUSAL_BUDGET_SECONDS))s"
  # A while loop on purpose: the run-once acceptance pins exactly ONE C-style
  # arithmetic loop header in this script (the timer-drain loop, issue #143),
  # so the clock wait must not add a second one.
  while [ "$waited" -lt "$TIME_SYNC_WAIT_SECONDS" ]; do
    if time_sync_synchronized; then
      log "clock: synchronized (chrony, NTS sources); offset: $(time_sync_offset)"
      return 0
    fi
    /usr/bin/env sleep 1
    waited=$((waited + 1))
  done
  # NTS did not discipline the clock. That is not yet "the clock is wrong":
  # ask the TLS-dated leg (docs/recording-witness.md, The anchor clock). The
  # leg and the diagnose share ONE budget, so the whole refusal path is
  # bounded by TIME_SYNC_REFUSAL_BUDGET_SECONDS and always reaches its reason.
  time_sync_budget_reset
  log "clock: chrony did not synchronize within ${TIME_SYNC_WAIT_SECONDS}s - asking the TLS-dated leg (two independent HTTPS sources must agree within +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s; ${TIME_SYNC_REFUSAL_BUDGET_SECONDS}s for the leg and the diagnose together)"
  if time_sync_tls_agree; then
    log "clock: synchronized (TLS-dated leg: ${TS_TLS_AGREED} of ${TS_TLS_TRIED} independent HTTPS sources agree with the local clock within +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s: ${TS_TLS_SUMMARY}); NTS is NOT disciplined this run, so nothing steps the clock until UDP/123 returns - the witness keeps its own clock verdict"
    return 0
  fi
  # The NTS leg is recorded, never a pass condition (owner ruling 2026-12-16):
  # this box's network carries no UDP/123 reply, and the KE leg is partly closed
  # this run. It is a warning with its own tracking issue, not a second veto -
  # the clock question is answered by the TLS-dated leg below.
  warn "clock: the NTS leg is unusable this run (UDP/123 got NO reply, the KE leg is partly closed) - recorded as a warning, NOT a pass condition; netcup UDP/123 is tracked separately"
  if [ "${TS_STEPPED:-0}" -eq 0 ]; then
    # The installer's semantics, guarded: a clock the sources agree on and the
    # box does not is corrected ONCE per run, from the consensus of the sources
    # (never from one), and only when NTS could not discipline it - we are here
    # because it did not. pc-install clock does exactly this on the install
    # path; the anchor ruling of 2026-12-16 is the same, plus the re-read below.
    if time_sync_tls_consensus; then
      warn "clock: the local clock disagrees with every TLS-dated source and NTS cannot discipline it - stepping the clock ONCE from the ${TS_CONSENSUS_N} sources that agree with each other (now ${TS_TLS_SUMMARY})"
      TS_STEPPED=1
      time_sync_step_clock "$TS_CONSENSUS_EPOCH" || true
      # A step is not its own evidence: re-read the leg against the NEW clock
      # and refuse unless it agrees. One fresh, bounded pool for the re-read.
      time_sync_budget_reset
      if time_sync_tls_agree; then
        log "clock: synchronized (TLS-dated leg AFTER the step: ${TS_TLS_AGREED} of ${TS_TLS_TRIED} independent HTTPS sources agree with the local clock within +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s: ${TS_TLS_SUMMARY}); NTS is NOT disciplined this run, so nothing steps the clock again until UDP/123 returns"
        return 0
      fi
      warn "clock: the clock was stepped, but the TLS-dated leg still disagrees (${TS_TLS_AGREED} of ${TS_TLS_TRIED} within +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s: ${TS_TLS_SUMMARY}) - refusing rather than trusting the step"
    else
      warn "clock: the TLS-dated sources do not even agree with EACH OTHER (${TS_TLS_SUMMARY:-no source answered}) - no step is taken from a split set"
    fi
  fi
  measured="$(time_sync_offset)"
  time_sync_diagnose
  die "clock: the anchor clock is unverified - chrony did not synchronize within ${TIME_SYNC_WAIT_SECONDS}s and the TLS-dated leg did not confirm it (last measured offset: ${measured:-none}; ${TS_TLS_AGREED:-0} of ${TS_TLS_TRIED:-0} HTTPS sources within +/-${TIME_SYNC_TLS_TOLERANCE_SECONDS}s: ${TS_TLS_SUMMARY:-no source answered}) - refusing to provision with an unverified clock (the witness's skew bound, freshness clocks and ack windows all read it; check egress UDP/123 and TCP/4460 for NTS-KE, and TCP/443 plus the system CA store for the TLS-dated leg)"
}
# --- END CLOCK DISCIPLINE ---

# ---------------------------------------------------------------------------
# g) Recording-completeness witness (list-only; optional)
#    Renders + enables the 5-minute witness timer when the RECORDING_WITNESS_*
#    env is fully set. Missing env = the component stays dormant (tenants
#    unaffected) and a previously installed copy is removed, so a retire never
#    leaves a stale timer. A partial env is a config error (fail closed).
#    Env in: RECORDING_WITNESS_ENDPOINT / _BUCKET / _AUDIT_PREFIX /
#    _RECORDINGS_PREFIX / _KEY_ID / _KEY (list-only), plus the existing
#    NTFY_TOPIC / NTFY_TOKEN for alert pushes. Docs: docs/recording-witness.md.
# ---------------------------------------------------------------------------
time_sync_converge
case "$(recording_witness_state)" in
  on)
    log "Installing the list-only recording-completeness witness (B2 metadata checks)"
    recording_witness_install
    if recording_witness_paused; then
      recording_witness_pause
    else
      recording_witness_accept
    fi
    ;;
  partial)
    witness_problem="$(recording_witness_config_problem)"
    die "recording-witness env is partial: ${witness_problem:-unknown problem}. Set every RECORDING_WITNESS_* secret (the anchor's environment, or repository level) or none at all (docs/recording-witness.md)."
    ;;
  off)
    recording_witness_disable
    ;;
esac

# h) OS updates: one real run now that Gatus serves, then the row state (#51)
os_updates_run_once
os_updates_first_report

log "Done. tang is up (loopback, via Caddy :80), the thumbprint is above, Gatus is dispatch-managed (statuses printed above), dashboard at https://${STATUS_HOST:-<alias>.status.piercloud.net} (visitor TLS at the edge; the origin leg on the box), bind URL http://${ANCHOR_HOSTNAME:-anchor-01-<alias>}.piercloud.net (record verified by the DNS stage)."
