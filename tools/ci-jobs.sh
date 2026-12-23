#!/usr/bin/env bash
# tools/ci-jobs.sh -- the CI JOB DEFINITIONS of piercloud-net/terraform-piercloud-anchor: the job lists, the grant declarations and
# the job bodies. Nothing else.
#
# OWNERSHIP (pc-host #1286: one CI runner for every pc-* repo, run from pc-host's main; every sibling
# copy is deleted). This file belongs to the TREE UNDER TEST: pc-host's merge helper runs pc-host main's
# tools/ci-run.sh against the candidate's tree and SOURCES THIS FILE from it. The runner, the selector
# and the image library live in pc-host; this repo keeps this file, tools/ci-selection-map.json and
# docs/verification.md, and no tools/ci.sh, tools/ci-run.sh, tools/ci-select.sh or tools/lib/ci-image.sh
# (the helper's owned-paths check refuses their return).
#
# The file is SOURCED, never executed: it must declare and define, and its top-level code runs once, in
# the runner's own process, before any job starts. At the gate the data below is read from this file's
# TEXT (pc-host tools/lib/ci-tables.sh): column-0 literal declarations, one NAME=( ... ) list per line or
# a multi-line one, and job_<name>() bodies -- no top-level code, no expansions in a value.
#
# THE CONTRACT (the runner checks every item at load time and refuses the run, naming the cause; there
# is no fallback to a runner-side job list):
#   PC_CI_JOBS_FORMAT   the definitions format: 1 today.
#   ALL_JOBS            every job, in selection order. The gate's floor is <main>'s ALL_JOBS, so a head
#                       may ADD a job and never drop one.
#   PARKED_JOBS         jobs cut by an owner ruling: runnable by name, in no default set.
#   REQUIRED_JOBS       the ruleset contexts (docs/verification.md's required-contexts: block).
#   job_<name>()        one body per name in ALL_JOBS or PARKED_JOBS; a name with no body is refused
#                       before anything runs.
#
# WHAT A BODY GETS FROM THE RUNNER: repo_root (the tree under test, and the cwd), LOG_DIR, IN_CONTAINER,
# SKIP_RC and the runner's readonly helpers. Every body runs in its own set -e subshell.
#
# WHAT THIS FILE MEASURES, honestly: two of the checks this repository's own hosted CI
# runs, and only those two: `tofu fmt -check -recursive` and a `bash -n` syntax read of every tracked .sh.
# It does NOT measure the twelve checks .github/workflows/ci.yml runs (tofu validate, the four "from main"
# greps, unit-tests (scripts), bind-proof e2e, the jq guard, the scrub-canary) -- they stay hosted, and the
# conversion wraps them one at a time with a job body each.

# The fmt job skips when this host has no tofu: a fact about the host, not a pass.
SKIPPABLE_JOBS=(tofu-fmt)

# shellcheck shell=bash
# shellcheck disable=SC2034 # PC_CI_JOBS_FORMAT and the lists are read by tools/ci-run.sh.
PC_CI_JOBS_FORMAT=1

ALL_JOBS=(tofu-fmt shell)
PARKED_JOBS=()
# No job here is a ruleset context: docs/verification.md's required-contexts: block is the authority
# (pc-host's setup-repo.sh reads it) and it declares none for this repository today.
REQUIRED_JOBS=()
# The optional declarations the runner reads; absent means the default, declared so the gate's static
# parse sees the values it reads.
GATE_EXPLICIT_JOBS=()
NATIVE_ONLY_JOB=""
CONTAINER_DOCKER_JOB=""
CONTAINER_NETNS_JOBS=()
CONTAINER_UNPRIV_JOBS=()

job_tofu-fmt() {
  need_cmd tofu || { echo "tofu is not on this host: the fmt check cannot run (SKIP)"; return "$SKIP_RC"; }
  tofu fmt -check -recursive
}
job_shell() {
  local rc=0 f
  while IFS= read -r f; do
    bash -n "$f" || { echo "FAIL: $f does not parse"; rc=1; }
  done < <(git ls-files '*.sh')
  return "$rc"
}
