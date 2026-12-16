#!/usr/bin/env bash
# tests/time-sync/run-test.sh — anchor clock discipline (#281, #301).
#
# Extracts the REAL CLOCK DISCIPLINE span from scripts/010-provision.sh (never
# a copy; same pattern as tests/os-updates) and proves:
#   (a) the rendered chrony config authenticates EVERY source (NTS, several
#       of them) and renders no plaintext NTP server or pool at all; the
#       first-boot certificate-time problem is solved by nocerttimecheck, not
#       by an unauthenticated source (chrony >= 4.0, refused otherwise);
#   (b) provisioning refuses when NEITHER leg verifies the clock, and names why;
#   (c) the wait is bounded by that constant (the loop never spins past it);
#   (d) a synchronized clock passes and the measured offset is logged;
#   (e) chrony is enabled and the unauthenticated systemd-timesyncd is masked,
#       so a later package action cannot put it back in charge;
#   (f) the witness's runtime posture is unchanged: a clock problem is a
#       verdict (cause clock-skew), never a stopped witness (pinned by the
#       recording-witness harness; the marker here keeps the split honest);
#   (g) the TLS-dated leg (#301): a Date header read over TLS with full
#       certificate validation, the both-sided trusted window, and a verdict
#       that needs TWO independent sources inside the tolerance — one agreeing
#       source is never enough, and a source outside the window is no answer;
#   (h) the refusal path is bounded and ALWAYS prints: every probe draws on
#       one budget, a probe that cannot be paid for is printed as skipped, and
#       no probe's failure (a timeout(1) returning 124 included) can end the
#       script before the refusal line — the truncation live run 49866164784
#       hit five seconds into the diagnose.
set -euo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HARNESS_DIR}/../.." && pwd)"
PROVISION="${ROOT}/scripts/010-provision.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/time-sync.XXXXXX")"
cleanup() { rm -rf "${WORK}"; }
trap cleanup EXIT

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }
is()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi; }
has() { case "$3" in *"$2"*) ok "$1" ;; *) bad "$1 (missing '$2' in: ${3})" ;; esac; }
hasnt() { case "$3" in *"$2"*) bad "$1 (unexpected '$2' in: ${3})" ;; *) ok "$1" ;; esac; }

BEGIN='# --- BEGIN CLOCK DISCIPLINE (tests/time-sync extracts this span; keep markers) ---'
END='# --- END CLOCK DISCIPLINE ---'
begin_line="$(grep -nF -- "${BEGIN}" "${PROVISION}" | cut -d: -f1)"
end_line="$(grep -nF -- "${END}" "${PROVISION}" | cut -d: -f1)"
[ -n "${begin_line}" ] && [ -n "${end_line}" ] || { printf 'FAIL clock-discipline markers missing\n'; exit 1; }
sed -n "$((begin_line + 1)),$((end_line - 1))p" "${PROVISION}" >"${WORK}/span.src"
[ -s "${WORK}/span.src" ] || { printf 'FAIL extracted clock span is empty\n'; exit 1; }

# The span calls provision's log/die; stub them so a refusal is observable.
log() { printf '[time-sync] %s\n' "$*"; }
warn() { printf '[time-sync] WARNING: %s\n' "$*"; }
die() { printf 'REFUSED: %s\n' "$*"; exit 1; }
source "${WORK}/span.src"

# -- (a) the rendered config ------------------------------------------------
conf="$(time_sync_render_conf)"
has "chrony config pins a drift file" "driftfile /var/lib/chrony/chrony.drift" "${conf}"
has "chrony config steps a large first-boot offset" "makestep 1.0 3" "${conf}"
has "chrony config keeps the RTC in sync" "rtcsync" "${conf}"
has "chrony config authenticates NLnet Labs over NTS" "server nts.time.nl iburst nts" "${conf}"
has "chrony config authenticates Netnod over NTS" "server nts.netnod.se iburst nts" "${conf}"
has "chrony config authenticates PTB over NTS" "server ptbtime1.ptb.de iburst nts" "${conf}"
has "chrony config relaxes the certificate time check for the first updates only" "nocerttimecheck 1" "${conf}"
# TM-1/RT-3: a plaintext NTP source left in the config is a PERMANENT
# unauthenticated clock (nothing retires it), so no pool or server line may
# exist without nts. This fails at 941a4ec (the pool line is unconditional).
plain_sources="$(printf '%s\n' "${conf}" | grep -E '^(pool|server|peer)[[:space:]]' | grep -vE '[[:space:]]nts( ipv4)?$' || true)"
is "chrony config renders no plaintext NTP server or pool" "" "${plain_sources}"
if printf '%s\n' "${conf}" | grep -qE '^pool[[:space:]]'; then
  bad "chrony config still carries a plain NTP pool (a permanent unauthenticated source)"
else
  ok "chrony config carries no plain NTP pool"
fi
nts_count="$(printf '%s\n' "${conf}" | grep -cE '^server .* nts( ipv4)?$' || true)"
is "the config uses several authenticated sources (outlier rejection)" "3" "${nts_count}"
# Every source pins the address family: the box's IPv6 egress delivers nothing
# while the AAAA records sort first, so an unpinned name is a blind clock
# (live 2026-12-16, run 49853946217: Reach 0 on all three, TCP/4460 fine over v4).
nts_v4_count="$(printf '%s\n' "${conf}" | grep -cE '^server .* nts ipv4$' || true)"
is "every authenticated source is pinned to IPv4" "3" "${nts_v4_count}"
nts_unpinned="$(printf '%s\n' "${conf}" | grep -E '^server .* nts$' | grep -vE ' nts ipv4$' || true)"
is "no authenticated source is left family-unpinned" "" "${nts_unpinned}"
# The first-boot relaxation is chrony 4.0+ only: an older box must be REFUSED
# rather than rendered a directive its chrony silently ignores.
is "the nocerttimecheck floor is the chrony version that documents it" "4" "${TIME_SYNC_NOCERTTIMECHECK_MIN_MAJOR}"
is "the provisioning wait is the decided 300 s" "300" "${TIME_SYNC_WAIT_SECONDS}"

# -- (g1) the TLS-dated leg, against the REAL sample reader -----------------
# Hermetic: curl is replaced by a stub that answers the way an origin, a broken
# CA store or a man in the middle would; the argv it is called with is
# captured, so the TLS posture is asserted and not implied.
CURL_ARGS="${WORK}/curl.args"
: >"${CURL_ARGS}"
now_epoch="$(date -u +%s)"
fresh_hdr="$(date -u -d "@${now_epoch}" '+%a, %d %b %Y %H:%M:%S GMT')"
stale_hdr="$(date -u -d "@$((now_epoch - 9))" '+%a, %d %b %Y %H:%M:%S GMT')"
wild_hdr="$(date -u -d '2122-01-30T13:30:27Z' '+%a, %d %b %Y %H:%M:%S GMT')"
ancient_hdr="$(date -u -d '1999-12-31T23:59:59Z' '+%a, %d %b %Y %H:%M:%S GMT')"
curl() {
  printf '%s\n' "$*" >>"${CURL_ARGS}"
  case "${TS_CURL_MODE:-fresh}" in
    fresh)   printf 'HTTP/1.1 204 No Content\r\nDate: %s\r\n\r\n204' "${fresh_hdr}" ;;
    stale)   printf 'HTTP/1.1 204 No Content\r\nDate: %s\r\n\r\n204' "${stale_hdr}" ;;
    wild)    printf 'HTTP/1.1 200 OK\r\nDate: %s\r\n\r\n200' "${wild_hdr}" ;;
    ancient) printf 'HTTP/1.1 200 OK\r\nDate: %s\r\n\r\n200' "${ancient_hdr}" ;;
    nodate)  printf 'HTTP/1.1 204 No Content\r\nServer: ntp\r\n\r\n204' ;;
    garbage) printf 'HTTP/1.1 200 OK\r\nDate: yesterday-ish\r\n\r\n200' ;;
    certfail) printf 'curl: (60) SSL certificate problem: unable to get local issuer certificate\n' >&2; return 60 ;;
    refused) printf 'curl: (7) Failed to connect to the origin port 443: Connection refused\n' >&2; return 7 ;;
    *)       printf 'HTTP/1.1 500 Oops\r\n\r\n500' ;;
  esac
}
TS_CURL_MODE=fresh; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
is "a TLS-verified Date header is read as epoch seconds" "ok ${now_epoch}" "${sample}"
TS_CURL_MODE=wild; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "a Date at the 2100 ceiling is refused, not used" "at or after the trusted ceiling" "${sample}"
TS_CURL_MODE=ancient; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "a Date before the 2026 floor is refused, not used" "before the trusted floor" "${sample}"
TS_CURL_MODE=nodate; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "an answer without a Date header is no sample" "without a Date header" "${sample}"
TS_CURL_MODE=garbage; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "an unparsable Date header is no sample" "unparsable Date header" "${sample}"
TS_CURL_MODE=certfail; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "a certificate that does not validate is no sample" "curl exit 60" "${sample}"
has "the failure carries the TLS reason, so validation is visible" "SSL certificate problem" "${sample}"
TS_CURL_MODE=refused; sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "an unreachable origin is no sample" "curl exit 7" "${sample}"
TS_CURL_MODE=fresh
# The posture, from the argv of the runs above.
curl_argv="$(cat "${CURL_ARGS}")"
has "the sample is fetched over HTTPS only" "--proto =https" "${curl_argv}"
has "the TLS floor is 1.2" "--tlsv1.2" "${curl_argv}"
has "the family is pinned to IPv4 (the box's v6 egress delivers nothing)" "--ipv4" "${curl_argv}"
has "the chain is validated against the system trust store" "--cacert ${TIME_SYNC_CA_BUNDLE}" "${curl_argv}"
has "the sample is a HEAD (no payload is read)" "--head" "${curl_argv}"
hasnt "there is no insecure fallback" "--insecure" "${curl_argv}"
hasnt "there is no -k short form either" " -k" "${curl_argv}"
TIME_SYNC_CA_BUNDLE="${WORK}/no-such-bundle.pem"
sample="$(time_sync_tls_sample https://example.invalid/x 3)"
has "a missing CA store is a named refusal, never an unverified read" "no CA bundle" "${sample}"
TIME_SYNC_CA_BUNDLE="/etc/ssl/certs/ca-certificates.crt"
# The window constants are pc-install's own two (2026-01-01, 2100-01-01).
is "the floor is 2026-01-01 UTC" "1767225600" "${TIME_SYNC_FLOOR_EPOCH}"
is "the ceiling is 2100-01-01 UTC" "4102444800" "${TIME_SYNC_CEILING_EPOCH}"
is "the tolerance is the decided 2 s" "2" "${TIME_SYNC_TLS_TOLERANCE_SECONDS}"
is "the shipped refusal budget is the decided 60 s" "60" "${TIME_SYNC_REFUSAL_BUDGET_SECONDS}"
is "three independent operators are configured" "3" "$(printf '%s\n' ${TIME_SYNC_TLS_SOURCES} | wc -l | tr -d ' ')"
hasnt "no source is the anchor's hosting provider" "netcup" "${TIME_SYNC_TLS_SOURCES}"
unset -f curl

# -- (g2) the leg's verdict, and (h) the refusal path's budget -------------
# From here on the network seams are stubbed: the harness proves the GATE, and
# never depends on the runner's own connectivity or on a live origin.
TIME_SYNC_WAIT_SECONDS=0
time_sync_udp_probe() { printf 'none 192.0.2.1\n'; return 0; }
time_sync_tcp_probe() { return 1; }
time_sync_resolve4() { printf '192.0.2.1\n'; }
chronyc() { return 1; }               # a chrony that answers nothing at all
chronyd() { printf 'chronyd (chrony) version 4.6.1 (+CMDMON +NTP +NTS)\n'; }
apt-get() { return 0; }
systemctl() { return 0; }
CHRONY_CONF="${WORK}/chrony.conf"

# The sample reader is the seam here: one line per source, so the matrix below
# is about the VERDICT, not about TLS again.
TS_LEG_CASE="agree"
time_sync_tls_sample() {
  case "${TS_LEG_CASE}:$1" in
    agree:*)            printf 'ok %s\n' "$(date -u +%s)" ;;
    two:*google*)       printf 'ok %s\n' "$(date -u +%s)" ;;
    two:*debian*)   printf 'ok %s\n' "$(( $(date -u +%s) + 1 ))" ;;
    two:*apple*)        printf 'ok %s\n' "$(( $(date -u +%s) + 9 ))" ;;
    one:*google*)       printf 'ok %s\n' "$(date -u +%s)" ;;
    *)                  printf 'fail no TLS answer within 3s (curl exit 28: timeout)\n' ;;
  esac
}
time_sync_agrees() { case "${TS_LEG_CASE}" in agree) return 0 ;; two) return 0 ;; *) return 1 ;; esac; }

TS_LEG_CASE=agree
time_sync_budget_reset
rc=0; time_sync_tls_agree >"${WORK}/leg.out" 2>&1 || rc=$?; out="$(cat "${WORK}/leg.out")"
is "three agreeing sources pass the TLS-dated leg" "0" "${rc}"
is "the leg reports every agreement" "3" "${TS_TLS_AGREED}"
has "the leg logs each source with its offset" "www.google.com date" "${out}"

TS_LEG_CASE=two
time_sync_budget_reset
rc=0; time_sync_tls_agree >"${WORK}/leg.out" 2>&1 || rc=$?; out="$(cat "${WORK}/leg.out")"
is "two of three agreeing is enough" "0" "${rc}"
is "the agreeing count is the verdict's own" "2" "${TS_TLS_AGREED}"
has "a disagreeing source is named as such" "DISAGREES" "${out}"

TS_LEG_CASE=one
time_sync_budget_reset
rc=0; time_sync_tls_agree >"${WORK}/leg.out" 2>&1 || rc=$?; out="$(cat "${WORK}/leg.out")"
is "ONE agreeing source never carries the verdict" "1" "${rc}"
is "the refusal path knows how many agreed" "1" "${TS_TLS_AGREED}"
has "the summary names an agreeing source and its offset" "www.google.com 0s" "${TS_TLS_SUMMARY}"
has "the summary names the unanswered sources too" "www.debian.org n/a" "${TS_TLS_SUMMARY}"

TS_LEG_CASE=dark
time_sync_budget_reset
rc=0; time_sync_tls_agree >"${WORK}/leg.out" 2>&1 || rc=$?; out="$(cat "${WORK}/leg.out")"
is "no source answering fails the leg" "1" "${rc}"
is "every source was tried" "3" "${TS_TLS_TRIED}"
has "an unanswered source is reported as NO ANSWER" "NO ANSWER" "${out}"

# The budget: the leg and the diagnose share ONE pool, a probe that cannot be
# paid for is SKIPPED, and the pool is decremented by the cap granted, so the
# worst case is bounded by construction rather than by hope.
time_sync_budget_reset 6
is "the pool is the refusal budget" "6" "${TS_LEFT}"
if time_sync_budget_cap 4; then is "a cap inside the pool is granted" "4" "${TS_CAP}"; else bad "a cap inside the pool was refused"; fi
is "the granted cap is deducted" "2" "${TS_LEFT}"
if time_sync_budget_cap 4; then is "the last cap is trimmed to what is left" "2" "${TS_CAP}"; else bad "the last cap was refused"; fi
is "the pool is spent" "0" "${TS_LEFT}"
if time_sync_budget_cap 4; then bad "a spent pool still granted a cap"; else ok "a spent pool grants nothing"; fi
time_sync_budget_reset 6
rc=0; time_sync_tls_agree >"${WORK}/leg.out" 2>&1 || rc=$?; out="$(cat "${WORK}/leg.out")"
is "a starved pool fails the leg" "1" "${rc}"
is "a starved pool stops after what it could pay for" "1" "${TS_TLS_TRIED}"
has "an unpayable source is printed as skipped, not run" "SKIPPED (the 6s refusal budget is spent)" "${out}"

# -- (b)/(c) the refusal and its bound -------------------------------------
# Neither leg verifies the clock: the converge must refuse after exactly
# TIME_SYNC_WAIT_SECONDS sleeps, print the whole diagnose, and always reach the
# refusal line - even though chronyc, the UDP probe and the TCP probe all fail.
TS_LEG_CASE=dark
TIME_SYNC_WAIT_SECONDS=3
TIME_SYNC_REFUSAL_BUDGET_SECONDS=60
rc=0
SECONDS=0
converge_out="$(time_sync_converge 2>&1)" || rc=$?
waited=${SECONDS}
is "an unverified clock refuses the provision" "1" "${rc}"
has "the refusal names the wait bound" "did not synchronize within 3s" "${converge_out}"
has "the refusal names the NTS egress paths" "TCP/4460" "${converge_out}"
has "the refusal names the TLS-dated leg's reach" "TCP/443" "${converge_out}"
has "the refusal prints the measured offset" "last measured offset:" "${converge_out}"
has "the refusal names the sources and their offsets" "www.google.com n/a" "${converge_out}"
has "the diagnose prints the packets verdict" "udp123 nts.time.nl (192.0.2.1) NO-REPLY" "${converge_out}"
has "the diagnose prints the TLS leg's own count" "tls-dated leg: 0 of 3" "${converge_out}"
has "the diagnose announces its budget" "refusal budget:" "${converge_out}"
# A chronyc that fails must not end the refusal (set -e + pipefail).
has "a silent chrony is a note, not an abort" "tracking unavailable" "${converge_out}"
if [ "${waited}" -ge 2 ] && [ "${waited}" -le 6 ]; then
  ok "the wait is bounded by TIME_SYNC_WAIT_SECONDS (waited ${waited}s of 3s)"
else
  bad "the wait was not bounded by TIME_SYNC_WAIT_SECONDS (waited ${waited}s of 3s)"
fi
is "the config was rendered to the pinned path" "yes" \
  "$([ -s "${CHRONY_CONF}" ] && echo yes || echo no)"

# A budget too small for the fleet must still print the reason: the probes that
# cannot be paid for say SKIPPED, and the refusal line is the last thing logged.
TIME_SYNC_WAIT_SECONDS=0
TIME_SYNC_REFUSAL_BUDGET_SECONDS=2
TS_LEG_CASE=dark
rc=0
converge_out="$(time_sync_converge 2>&1)" || rc=$?
is "a starved budget still refuses" "1" "${rc}"
has "a starved budget skips the probes it cannot pay for" "SKIPPED" "${converge_out}"
has "a starved budget still prints the refusal reason" "the anchor clock is unverified" "${converge_out}"
has "a starved budget says the refusal is the verdict" "budget spent" "${converge_out}"
TIME_SYNC_REFUSAL_BUDGET_SECONDS=60

# No probe may end the script: the REAL readers are exercised against targets
# that answer nothing, and each must return instead of aborting. This is the
# 49866164784 regression tooth (a timeout(1) returning 124 under set -e +
# pipefail killed the diagnose five seconds in).
source "${WORK}/span.src"          # the real readers back (the stubs above were the gate's)
log() { printf '[time-sync] %s\n' "$*"; }
die() { printf 'REFUSED: %s\n' "$*"; exit 1; }
time_sync_tls_sample() { printf 'fail no TLS answer (harness)\n'; return 0; }
time_sync_resolve4() { printf '192.0.2.1\n'; }
chronyc() { return 1; }
chronyd() { printf 'chronyd (chrony) version 4.6.1 (+CMDMON +NTP +NTS)\n'; }
apt-get() { return 0; }
systemctl() { return 0; }
CHRONY_CONF="${WORK}/chrony.conf"
# The packet corner probes measure: a bad first byte and a split write both
# look exactly like "UDP/123 is filtered", so the bytes are pinned here.
pkt="${WORK}/ntp-client.bin"
if time_sync_ntp_client_file "${pkt}"; then ok "the NTP client packet is written"; else bad "the NTP client packet was not written"; fi
is "the client packet is exactly 48 bytes" "48" "$(wc -c <"${pkt}" | tr -d ' ')"
is "its first byte is LI 0, NTPv4, mode 3 (client)" "23" "$(od -An -tx1 -N1 "${pkt}" | tr -d ' ')"
is "the remaining 47 bytes are the zero timestamps" "00" "$(od -An -tx1 -j1 -N1 "${pkt}" | tr -d ' ')"
udp_out="$(time_sync_udp_probe blackhole 1)" || udp_out="aborted"
has "a blackholed UDP probe reports instead of aborting" "none 192.0.2.1" "${udp_out}"
udp_rc=0
time_sync_udp_probe blackhole 1 >/dev/null || udp_rc=$?
is "a blackholed UDP probe is not a failure of the script" "0" "${udp_rc}"
tcp_rc=0
time_sync_tcp_probe 127.0.0.1 1 || tcp_rc=$?
is "a closed TCP probe returns its verdict without aborting" "1" "${tcp_rc}"
time_sync_udp_probe() { printf 'none 192.0.2.1\n'; return 0; }
time_sync_tcp_probe() { return 1; }
TIME_SYNC_WAIT_SECONDS=0
TIME_SYNC_REFUSAL_BUDGET_SECONDS=60

# -- (i) the guarded step (dev7, owner ruling 2026-12-16) -------------------
# Consensus is measured BETWEEN the sources (a wrong local clock cannot agree
# with anybody), so this matrix is pure arithmetic and needs no network.
TS_TLS_EPOCHS="www.google.com=1000 www.apple.com=1001 www.debian.org=1002"
rc=0; time_sync_tls_consensus || rc=$?
is "three sources within 2 s of each other are a consensus" "0" "${rc}"
is "the consensus names its size" "3" "${TS_CONSENSUS_N}"
is "the consensus is their mean" "1001" "${TS_CONSENSUS_EPOCH}"
TS_TLS_EPOCHS="www.google.com=1000 www.apple.com=1001 www.debian.org=1500"
rc=0; time_sync_tls_consensus || rc=$?
is "a split set still has a two-source consensus" "0" "${rc}"
is "the outlier is not in it" "2" "${TS_CONSENSUS_N}"
TS_TLS_EPOCHS="www.google.com=1000 www.apple.com=1100 www.debian.org=1200"
rc=0; time_sync_tls_consensus || rc=$?
is "a set with no agreement is no consensus" "1" "${rc}"
TS_TLS_EPOCHS="www.google.com=1000"
rc=0; time_sync_tls_consensus || rc=$?
is "ONE source is never a consensus" "1" "${rc}"
TS_TLS_EPOCHS=""
rc=0; time_sync_tls_consensus || rc=$?
is "no source is no consensus" "1" "${rc}"
# The real stepper refuses an unusable target without touching the clock.
step_rc=0
time_sync_step_clock "" >/dev/null 2>&1 || step_rc=$?
is "a step to an unusable target is refused, not attempted" "1" "${step_rc}"

# The converge orchestration: disagree -> one step -> re-read -> pass, and the
# two refusals around it. The leg and the stepper are the seams here.
STEP_CALLS="${WORK}/step.calls"
time_sync_step_clock() { printf '%s\n' "$1" >>"${STEP_CALLS}"; return 0; }
LEG_PLAN=""
time_sync_tls_agree() {
  case "${LEG_PLAN}" in
    disagree-then-agree)
      if [ -s "${STEP_CALLS}" ]; then
        TS_TLS_AGREED=3; TS_TLS_TRIED=3; TS_TLS_ANSWERED=3
        TS_TLS_SUMMARY="www.google.com 0s; www.apple.com 0s; www.debian.org 0s"
        return 0
      fi
      TS_TLS_AGREED=0; TS_TLS_TRIED=3; TS_TLS_ANSWERED=3
      TS_TLS_EPOCHS="www.google.com=1000 www.apple.com=1001 www.debian.org=1002"
      TS_TLS_SUMMARY="www.google.com -63s; www.apple.com -63s; www.debian.org -63s"
      return 1
      ;;
    disagree-always)
      TS_TLS_AGREED=0; TS_TLS_TRIED=3; TS_TLS_ANSWERED=3
      TS_TLS_EPOCHS="www.google.com=1000 www.apple.com=1001 www.debian.org=1002"
      TS_TLS_SUMMARY="www.google.com -63s; www.apple.com -63s; www.debian.org -63s"
      return 1
      ;;
    split)
      TS_TLS_AGREED=0; TS_TLS_TRIED=3; TS_TLS_ANSWERED=3
      TS_TLS_EPOCHS="www.google.com=1000 www.apple.com=1100 www.debian.org=1200"
      TS_TLS_SUMMARY="www.google.com -63s; www.apple.com 37s; www.debian.org 137s"
      return 1
      ;;
    *) return 1 ;;
  esac
}
time_sync_udp_probe() { printf 'none 192.0.2.1\n'; return 0; }
time_sync_tcp_probe() { return 1; }

: >"${STEP_CALLS}"
LEG_PLAN=disagree-then-agree
TIME_SYNC_WAIT_SECONDS=0
rc=0; converge_out="$(time_sync_converge 2>&1)" || rc=$?
is "a clock the sources agree on is stepped and then passes" "0" "${rc}"
is "the step happened exactly once" "1" "$(wc -l <"${STEP_CALLS}" | tr -d ' ')"
has "the step target is the sources' consensus" "1001" "$(cat "${STEP_CALLS}")"
has "the pass is the POST-step read, named as such" "TLS-dated leg AFTER the step" "${converge_out}"
has "the pass still discloses that NTS is not disciplined" "NTS is NOT disciplined this run" "${converge_out}"
has "NTS reachability is a warning, never a pass condition" "NOT a pass condition" "${converge_out}"

: >"${STEP_CALLS}"
LEG_PLAN=disagree-always
rc=0; converge_out="$(time_sync_converge 2>&1)" || rc=$?
is "a step the re-read does not confirm still refuses" "1" "${rc}"
has "the refusal says the step was not trusted" "refusing rather than trusting the step" "${converge_out}"

: >"${STEP_CALLS}"
LEG_PLAN=split
rc=0; converge_out="$(time_sync_converge 2>&1)" || rc=$?
is "sources that disagree with each other refuse" "1" "${rc}"
is "a split set is never stepped from" "0" "$(wc -l <"${STEP_CALLS}" | tr -d ' ')"
has "the refusal names the split" "do not even agree with EACH OTHER" "${converge_out}"

# One step per run: a gate that already stepped does not step again.
: >"${STEP_CALLS}"
TS_STEPPED=1
LEG_PLAN=disagree-always
rc=0; ( time_sync_converge ) >/dev/null 2>&1 || rc=$?
is "a run that already stepped does not step again" "0" "$(wc -l <"${STEP_CALLS}" | tr -d ' ')"
TS_STEPPED=0

# Hand the real seams back for the sections below (the stubs above are the
# step path's, not the gate's).
source "${WORK}/span.src"
log() { printf '[time-sync] %s\n' "$*"; }
warn() { printf '[time-sync] WARNING: %s\n' "$*"; }
die() { printf 'REFUSED: %s\n' "$*"; exit 1; }
time_sync_tls_sample() { printf 'fail no TLS answer (harness)\n'; return 0; }
time_sync_udp_probe() { printf 'none 192.0.2.1\n'; return 0; }
time_sync_tcp_probe() { return 1; }
chronyc() { return 1; }
chronyd() { printf 'chronyd (chrony) version 4.6.1 (+CMDMON +NTP +NTS)\n'; }
apt-get() { return 0; }
systemctl() { return 0; }
CHRONY_CONF="${WORK}/chrony.conf"
TIME_SYNC_WAIT_SECONDS=0
TIME_SYNC_REFUSAL_BUDGET_SECONDS=60

# -- (a2) an older chrony is refused, never rendered a directive it lacks ---
chronyd() { printf 'chronyd (chrony) version 3.4 (+CMDMON +NTP +RTC)\n'; }
TIME_SYNC_WAIT_SECONDS=0
rc=0
old_out="$(time_sync_converge 2>&1)" || rc=$?
is "a chrony older than nocerttimecheck refuses the provision" "1" "${rc}"
has "the refusal names the installed chrony version" "version 3.4" "${old_out}"
has "the refusal names the required directive" "nocerttimecheck" "${old_out}"
chronyd() { printf 'chronyd (chrony) version 4.6.1 (+CMDMON +NTP +NTS)\n'; }

# -- (e) install/enable posture --------------------------------------------
# A file, not a variable: the converge runs in a subshell (its die exits).
SYSTEMCTL_CALLS="${WORK}/systemctl.calls"
: >"${SYSTEMCTL_CALLS}"
systemctl() { printf '%s;' "$*" >>"${SYSTEMCTL_CALLS}"; return 0; }
systemctl_calls() { cat "${SYSTEMCTL_CALLS}" 2>/dev/null || true; }
# WAIT=0 keeps this leg instant: the posture assertions do not need a wait.
TIME_SYNC_WAIT_SECONDS=0
rc=0
# A subshell: the span's die is an exit, and a refusal must not end the test.
( time_sync_converge ) >/dev/null 2>&1 || rc=$?
is "an unsynchronized clock still refuses after the install" "1" "${rc}"
has "systemd-timesyncd is disabled (never two clock owners)" "disable --now systemd-timesyncd" "$(systemctl_calls)"
has "systemd-timesyncd is masked (a package action cannot restore it)" "mask systemd-timesyncd" "$(systemctl_calls)"
has "chrony is enabled" "enable chrony" "$(systemctl_calls)"
has "chrony is (re)started" "restart chrony" "$(systemctl_calls)"

# -- (d) a synchronized clock passes and logs the offset --------------------
# "Does not wait" is counted, not timed: the converge checks the clock,
# succeeds and returns BEFORE the loop's sleep, so the success path is exactly
# two chronyc reads (one check + one offset log) and zero sleeps. The old
# SECONDS == 0 assertion raced a second boundary and went red on the #283 CI
# runner (SECONDS=1); owner rule: timing tests get fixed, never re-run.
CHRONYC_CALLS="${WORK}/chronyc-calls.txt"
: >"${CHRONYC_CALLS}"
chronyc() {
  printf 'call\n' >>"${CHRONYC_CALLS}"
  case "$*" in
    *tracking*)
      printf 'Reference ID    : C0A8C8C8 (nts.time.nl)\nLeap status     : Normal\nSystem time     : 0.000123456 seconds slow of NTP time\n'
      ;;
  esac
}
TIME_SYNC_WAIT_SECONDS=3
rc=0
converge_out="$(time_sync_converge 2>&1)" || rc=$?
is "a synchronized clock passes provisioning" "0" "${rc}"
has "the pass logs the measured offset" "offset: 0.000123456 seconds slow of NTP time" "${converge_out}"
is "a synchronized clock checks once and never sleeps (no wall clock)" "2" "$(wc -l <"${CHRONYC_CALLS}" | tr -d ' ')"

# -- (g3) the TLS-dated leg carries the pass when NTS does not --------------
# chrony never synchronizes; two of three sources agree; the gate passes and
# says WHICH leg carried it, so a run's log can never be read as "NTS worked".
chronyc() { printf 'Reference ID    : 00000000 ()\nLeap status     : Not synchronised\nSystem time     : 3.500000000 seconds slow of NTP time\n'; }
time_sync_tls_sample() { case "$1" in *apple*) printf 'fail no TLS answer\n' ;; *) printf 'ok %s\n' "$(date -u +%s)" ;; esac; }
TIME_SYNC_WAIT_SECONDS=1
rc=0
converge_out="$(time_sync_converge 2>&1)" || rc=$?
is "the TLS-dated leg passes the gate when NTS is down" "0" "${rc}"
has "the pass names the TLS-dated leg as the one that carried it" "clock: synchronized (TLS-dated leg: 2 of 3" "${converge_out}"
has "the pass discloses that NTS is not disciplined" "NTS is NOT disciplined this run" "${converge_out}"
hasnt "the pass never claims the NTS leg" "synchronized (chrony, NTS sources)" "${converge_out}"
time_sync_tls_sample() { printf 'fail no TLS answer\n'; }

# -- time_sync_synchronized: the accept/reject matrix ----------------------
for shape in \
  "Normal|C0A8C8C8 (nts.time.nl)|accept" \
  "Not synchronised|00000000 ()|reject" \
  "Normal|00000000 ()|reject" \
  "Normal||reject" \
  "|C0A8C8C8 (nts.time.nl)|reject"; do
  # NOT leap/reference: those are local inside time_sync_synchronized, so a
  # same-named global would be shadowed to empty inside the stub.
  ts_leap="${shape%%|*}"
  rest="${shape#*|}"
  ts_ref="${rest%|*}"
  want="${rest##*|}"
  chronyc() {
    printf 'Reference ID    : %s\nLeap status     : %s\n' "${ts_ref}" "${ts_leap}"
  }
  rc=0
  time_sync_synchronized || rc=$?
  if [ "${want}" = "accept" ]; then want_rc=0; else want_rc=1; fi
  is "tracking '${ts_leap}' / '${ts_ref}' -> ${want}" "${want_rc}" "${rc}"
done

# -- (f) the runtime posture is the witness's, not the provisioner's ------
if grep -q 'clock-skew' "${ROOT}/scripts/010-provision.sh"; then
  ok "the witness reports clock trouble as a verdict cause (never stops)"
else
  bad "the witness lost the clock-skew cause class"
fi

printf '\n%s passed, %s failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]
