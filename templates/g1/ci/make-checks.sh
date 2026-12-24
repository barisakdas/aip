#!/bin/sh
# make-checks.sh - print a g1-checks-1 JSON document for `aip gate check`.
#
# Status: template, NOT_RUN against a real hosting service (tested only locally).
#
# Usage:   make-checks.sh <headTree> [checkId=outcome ...]
#   headTree   40 lowercase hex: `git rev-parse <head>^{tree}` (the "headTree" field
#              of the subject document). The CLI blocks with CHK-STALE if it differs.
#   checkId    ^[a-z0-9][a-z0-9._-]{0,63}$ and listed in the policy's `checks`
#   outcome    passed | failed | skipped | not_run | unknown
#
# Only the CI platform's own job conclusions may be passed in here, never anything a
# file in the change claims about itself (ADR-018 section 1). Duplicate ids and any
# malformed argument make this script exit non-zero without printing a document.
set -eu

fail() {
  printf 'make-checks: %s\n' "$*" >&2
  exit 1
}

[ "$#" -ge 1 ] || fail 'usage: make-checks.sh <headTree> [checkId=outcome ...]'
tree=$1
shift
case $tree in
  *[!0-9a-f]* | '') fail 'headTree must be 40 lowercase hex characters' ;;
esac
[ "${#tree}" -eq 40 ] || fail 'headTree must be 40 lowercase hex characters'

results=
seen=' '
for arg in "$@"; do
  case $arg in
    *=*) ;;
    *) fail "argument is not checkId=outcome: $arg" ;;
  esac
  id=${arg%%=*}
  outcome=${arg#*=}
  case $id in
    '' | [!a-z0-9]* | *[!a-z0-9._-]*) fail 'invalid checkId (expected ^[a-z0-9][a-z0-9._-]{0,63}$)' ;;
  esac
  [ "${#id}" -le 64 ] || fail 'invalid checkId (longer than 64 characters)'
  case $outcome in
    passed | failed | skipped | not_run | unknown) ;;
    *) fail "invalid outcome for $id (expected passed|failed|skipped|not_run|unknown)" ;;
  esac
  case $seen in
    *" $id "*) fail "duplicate checkId: $id" ;;
  esac
  seen="$seen$id "
  entry=$(printf '{"checkId":"%s","outcome":"%s"}' "$id" "$outcome")
  if [ -z "$results" ]; then results=$entry; else results="$results,$entry"; fi
done

printf '{"schemaVersion":"g1-checks-1","headTree":"%s","results":[%s]}\n' "$tree" "$results"
