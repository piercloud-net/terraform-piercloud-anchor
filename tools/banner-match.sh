#!/usr/bin/env bash
# banner-match.sh - may a RED C-E banner be acknowledged for this dispatch?
# (#299; the Q2 amendment of decision 2026-12-15: a day lane dispatches with
# acknowledge_changed_workflows=true only when this prints MATCH.)
#
# A dev-tip apply is red by construction: the banner counts the run's
# executed code surface changed since the head's merge base with main, and
# dev is ahead of main by exactly the reviewed day PRs. Red is acceptable
# only when what the card counts is exactly what those PRs changed:
#
#   card set  = the files banner-workflow-diff.sh counts for <ref> (recomputed
#               here with its pathspecs; its own count, run from <ref>'s copy of
#               the script, must agree, and so must --card-count when given);
#   PR union  = every file of every PR behind the commits in
#               merge-base(origin/main, <ref>)..<ref>, restricted to the same
#               surface. Every one of those commits must be the squash merge of
#               a merged PR into dev; a direct push is a DIFFER.
#
# MATCH (exit 0) when both sets are equal; DIFFER (exit 1) otherwise, with the
# difference; exit 2 on a usage or lookup error. Read-only: git fetch, a
# throwaway detached worktree under $TMPDIR, and GitHub reads.
#
# Usage: tools/banner-match.sh <tag-or-sha> [--card-count <N>]
set -euo pipefail

ref="" card_count=""
while [ $# -gt 0 ]; do
  case "$1" in
    --card-count) card_count="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
    -*) printf 'banner-match: unknown flag %s\n' "$1" >&2; exit 2 ;;
    *) [ -z "$ref" ] || { printf 'banner-match: one ref only\n' >&2; exit 2; }; ref="$1"; shift ;;
  esac
done
[ -n "$ref" ] || { printf 'usage: tools/banner-match.sh <tag-or-sha> [--card-count <N>]\n' >&2; exit 2; }
[ -z "$card_count" ] || [[ "$card_count" =~ ^[0-9]+$ ]] || { printf 'banner-match: --card-count wants a number\n' >&2; exit 2; }

top="$(git rev-parse --show-toplevel)"
cd "$top"
git fetch -q origin main dev --tags || { printf 'banner-match: git fetch failed\n' >&2; exit 2; }
head="$(git rev-parse --verify -q "${ref}^{commit}")" || { printf 'banner-match: %s is not a commit here\n' "$ref" >&2; exit 2; }
base="$(git merge-base refs/remotes/origin/main "$head")" || { printf 'banner-match: no merge base with origin/main\n' >&2; exit 2; }
repo="$(gh repo view --json nameWithOwner -q .nameWithOwner)" || { printf 'banner-match: cannot resolve the GitHub repo\n' >&2; exit 2; }

# The banner's counted surface (.github/scripts/banner-workflow-diff.sh
# pathspecs). Drift between this list and the script is caught below: the
# script's own count must equal the size of the set computed here.
pathspecs=(
  ':(top).github/workflows' ':(top).github/scripts' ':(top)scripts/lib' ':(top)scripts/010-provision.sh'
  ':(top,glob)*.tf' ':(top,glob)*.tf.json' ':(top,glob)*.tofu' ':(top,glob)*.tofu.json'
  ':(top,glob)*.tfvars' ':(top,glob)*.tfvars.json' ':(top).terraform.lock.hcl'
)
on_surface() {
  case "$1" in
    .github/workflows/*|.github/scripts/*|scripts/lib/*|scripts/010-provision.sh|.terraform.lock.hcl) return 0 ;;
    */*) return 1 ;;
    *.tf|*.tf.json|*.tofu|*.tofu.json|*.tfvars|*.tfvars.json) return 0 ;;
  esac
  return 1
}

card="$(git diff --name-only "$base" "$head" -- "${pathspecs[@]}" | LC_ALL=C sort -u)"
card_n="$(printf '%s\n' "$card" | grep -c . || true)"

tmp="$(mktemp -d)"
cleanup() { git worktree remove --force "$tmp/wt" >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap cleanup EXIT
git worktree add -q --detach "$tmp/wt" "$head" >/dev/null 2>&1 || { printf 'banner-match: cannot check out %s\n' "$head" >&2; exit 2; }
script_n="$(cd "$tmp/wt" && bash .github/scripts/banner-workflow-diff.sh main)" || { printf 'banner-match: banner-workflow-diff.sh refused at %s\n' "$head" >&2; exit 2; }

problems=()
[ "$script_n" = "$card_n" ] || problems+=("banner-workflow-diff.sh counts ${script_n} file(s) at the ref, this tool's surface list has ${card_n} (pathspec drift: fix this tool)")
[ -z "$card_count" ] || [ "$card_count" = "$card_n" ] || problems+=("the run's card shows ${card_count} file(s), the ref has ${card_n}")

prs=()
union=""
while IFS= read -r commit; do
  [ -n "$commit" ] || continue
  pr="$(gh api "repos/${repo}/commits/${commit}/pulls" \
        --jq "[.[] | select(.merged_at != null and .base.ref == \"dev\" and .merge_commit_sha == \"${commit}\") | .number] | first // empty")" \
    || { printf 'banner-match: GitHub lookup failed for %s\n' "$commit" >&2; exit 2; }
  if [ -z "$pr" ]; then
    problems+=("commit ${commit:0:12} is not the squash merge of a merged PR into dev")
    continue
  fi
  prs+=("#${pr}")
  files="$(gh api --paginate "repos/${repo}/pulls/${pr}/files" --jq '.[] | .filename, (.previous_filename // empty)')" \
    || { printf 'banner-match: GitHub lookup failed for PR #%s\n' "$pr" >&2; exit 2; }
  while IFS= read -r f; do
    [ -n "$f" ] && on_surface "$f" && union+="${f}"$'\n'
  done <<<"$files"
done < <(git rev-list --first-parent --reverse "${base}..${head}")
union="$(printf '%s' "$union" | LC_ALL=C sort -u)"
union_n="$(printf '%s\n' "$union" | grep -c . || true)"

printf 'banner-match: ref %s = %s; merge base with origin/main %s\n' "$ref" "${head:0:12}" "${base:0:12}"
printf 'merged dev PRs since the base: %s\n' "${prs[*]:-none}"
printf 'card set (%s file(s)):\n' "$card_n"; [ -z "$card" ] || printf '  %s\n' $card
printf 'PR union on the run surface (%s file(s)):\n' "$union_n"; [ -z "$union" ] || printf '  %s\n' $union
only_card="$(LC_ALL=C comm -23 <(printf '%s\n' "$card" | grep . || true) <(printf '%s\n' "$union" | grep . || true))"
only_union="$(LC_ALL=C comm -13 <(printf '%s\n' "$card" | grep . || true) <(printf '%s\n' "$union" | grep . || true))"
[ -z "$only_card" ] || problems+=("on the card but in no merged dev PR: $(printf '%s ' $only_card)")
[ -z "$only_union" ] || problems+=("in a merged dev PR but not on the card (net-zero change?): $(printf '%s ' $only_union)")
if [ "${#problems[@]}" -eq 0 ]; then
  printf 'MATCH\n'
  exit 0
fi
printf 'DIFFER:\n'
printf '  - %s\n' "${problems[@]}"
exit 1
