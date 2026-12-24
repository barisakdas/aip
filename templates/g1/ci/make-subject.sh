#!/bin/sh
# make-subject.sh - print a g1-subject-1 JSON document for `aip gate check`.
#
# Status: template, NOT_RUN against a real hosting service (tested only on a local
# throwaway git repository).
#
# Usage:   make-subject.sh --actor <id> [--actor <id> ...] <baseRev> <headRev> [repoDir]
# Output:  one line of JSON on stdout (ASCII only: every non-ASCII character is
#          written as a \uXXXX escape, so the output is the same on every platform).
# Exit:    0 on success, non-zero on ANY problem (fail closed, nothing partial is
#          printed). Needs only git and a POSIX shell with od, awk, sort and tr.
#
# --actor (required, repeatable): the platform identity of a person behind the change,
#   for example github:alice. Each value must match
#   ^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$ and at least one is required. The pipeline
#   passes the PR owner, all authenticated pushers and both platform-mapped
#   accounts per commit. Stop if any mapping is missing. Raw git fields can
#   be forged. Output field "actors" is the unique, sorted list; the gate
#   uses it for separation of duties (an approver may not be an actor).
#
# Run this in the TRUSTED CI job. It only reads the head checkout through git; it
# never executes anything from it. Keep the output files OUTSIDE repoDir, otherwise
# they make the tree "dirty" and the gate blocks with SUBJ-DIRTY.
#
# contentTree = tree id of the head commit with the signed approval files removed
# (computed in a temporary index; equals headTree when there are none). ONLY index
# entries whose path is exactly .ai/changes/<one segment>/approvals/<name>.json, with
# <name> matching [a-z0-9][a-z0-9._-]{0,63}, and that are regular files (mode 100644 or
# 100755; not a symlink 120000, not a gitlink 160000) are removed. Anything else under
# approvals/ (subdirectories, other extensions, links) stays in contentTree, so it is
# bound by every approval and cannot be added after approval unnoticed.
# changedPaths comes from `git diff --name-status -z --no-renames <mergebase>..<head>`.
# With --no-renames a rename is reported as D (old path) + A (new path), so a file
# moved out of a protected directory is still seen. Statuses other than A M D T make
# this script fail. The checkout needs full history (fetch-depth: 0) so that the merge
# base can be computed.
# commits lists, oldest first, every commit of `git rev-list --reverse --topo-order
# <mergebase>..<head>` as {"commit":"<40 hex>","changedPaths":[...]}. The paths of one
# commit come from `git diff-tree -r --no-commit-id --name-status -z --no-renames
# --no-ext-diff <commit>^1 <commit>` (always against the FIRST parent, also for a merge
# commit), parsed and escaped exactly like changedPaths. "commits" is the last output
# field. The last element must be headCommit. An empty range or more than 2000 commits
# fails the script. The checkout needs full history (fetch-depth: 0) for this too.
# Performance: one git diff-tree and one awk run per commit, so the cost grows
# linearly with the number of commits in the pull request (at most 2000).
set -eu

fail() {
  printf 'make-subject: %s\n' "$*" >&2
  exit 1
}

usage='usage: make-subject.sh --actor <id> [--actor <id> ...] <baseRev> <headRev> [repoDir]'
LC_ALL=C
export LC_ALL

actors_raw=
nl='
'
n_pos=0
pos1=
pos2=
pos3=
while [ "$#" -gt 0 ]; do
  case $1 in
    --actor)
      [ "$#" -ge 2 ] || fail "$usage"
      a=$2
      shift 2
      case $a in
        '' | [!A-Za-z0-9]* | *[!A-Za-z0-9._:@/-]*) fail 'invalid --actor value' ;;
      esac
      [ "${#a}" -le 128 ] || fail 'invalid --actor value (too long)'
      actors_raw="${actors_raw}${a}${nl}"
      ;;
    --)
      shift
      break
      ;;
    -*) fail "$usage" ;;
    *)
      n_pos=$((n_pos + 1))
      [ "$n_pos" -le 3 ] || fail "$usage"
      case $n_pos in 1) pos1=$1 ;; 2) pos2=$1 ;; 3) pos3=$1 ;; esac
      shift
      ;;
  esac
done
while [ "$#" -gt 0 ]; do
  n_pos=$((n_pos + 1))
  [ "$n_pos" -le 3 ] || fail "$usage"
  case $n_pos in 1) pos1=$1 ;; 2) pos2=$1 ;; 3) pos3=$1 ;; esac
  shift
done
[ "$n_pos" -ge 2 ] || fail "$usage"
[ -n "$actors_raw" ] || fail 'at least one --actor is required (platform identity, for example github:alice)'
base_rev=$pos1
head_rev=$pos2
repo=${pos3:-.}
actors_sorted=$(printf '%s' "$actors_raw" | sort -u) || fail 'sort failed'
actors_json=
while IFS= read -r a; do
  [ -n "$a" ] || continue
  if [ -z "$actors_json" ]; then actors_json="\"$a\""; else actors_json="$actors_json,\"$a\""; fi
done <<EOF
$actors_sorted
EOF
[ -n "$actors_json" ] || fail 'at least one --actor is required'
case $base_rev in -* | '') fail 'invalid base revision' ;; esac
case $head_rev in -* | '') fail 'invalid head revision' ;; esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/g1-subject.XXXXXX") || fail 'cannot create a temporary directory'
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

git_() { git -C "$repo" "$@"; }

is_sha1() {
  case $1 in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 40 ]
}

base_commit=$(git_ rev-parse --verify --end-of-options "${base_rev}^{commit}") || fail 'cannot resolve the base commit'
head_commit=$(git_ rev-parse --verify --end-of-options "${head_rev}^{commit}") || fail 'cannot resolve the head commit'
head_tree=$(git_ rev-parse --verify --end-of-options "${head_commit}^{tree}") || fail 'cannot resolve the head tree'
merge_base=$(git_ merge-base "$base_commit" "$head_commit") || fail 'no merge base (is the history fetched completely?)'
for v in "$base_commit" "$head_commit" "$head_tree" "$merge_base"; do
  is_sha1 "$v" || fail 'unexpected object id (only 40 hex SHA-1 ids are supported)'
done

# contentTree: tree id of the head commit with the signed approval files removed, so
# that a commit adding only a signed approval does not change it. Built in a temporary
# index file; the real index and the working tree are never touched.
# Selection: `ls-files -s -z` lines are "<mode> <sha> <stage><TAB><path>". A newline
# inside a path is replaced by \001 and NUL by newline before filtering, so a crafted
# file name cannot forge a second line. Only exact matches of the strict pattern below
# are removed (the pattern allows no control character, so the removed paths are safe
# to pass newline-separated to update-index).
tmp_index="$tmp/index"
env GIT_INDEX_FILE="$tmp_index" git -C "$repo" read-tree "$head_commit" || fail 'read-tree failed'
env GIT_INDEX_FILE="$tmp_index" git -C "$repo" ls-files -s -z >"$tmp/index.bin" || fail 'ls-files failed'
tr '\n\000' '\001\n' <"$tmp/index.bin" >"$tmp/index.lst" || fail 'tr failed'
tab=$(printf '\t')
rc=0
grep -E "^100(644|755) [0-9a-f]{40} 0${tab}\.ai/changes/[A-Za-z0-9._-]+/approvals/[a-z0-9][a-z0-9._-]{0,63}\.json\$" "$tmp/index.lst" >"$tmp/approvals.sel" || rc=$?
[ "$rc" -le 1 ] || fail 'grep failed'
sed "s/^[^${tab}]*${tab}//" "$tmp/approvals.sel" >"$tmp/approvals.lst" || fail 'sed failed'
env GIT_INDEX_FILE="$tmp_index" git -C "$repo" update-index --force-remove --stdin <"$tmp/approvals.lst" || fail 'update-index failed'
content_tree=$(env GIT_INDEX_FILE="$tmp_index" git -C "$repo" write-tree) || fail 'write-tree failed'
is_sha1 "$content_tree" || fail 'unexpected object id for contentTree'

status_out=$(git_ status --porcelain) || fail 'git status failed'
if [ -n "$status_out" ]; then dirty=true; else dirty=false; fi

# Parse the NUL-delimited stream (status, path, status, path, ...) in awk over the hex
# dump, because a shell variable cannot hold NUL. Strict UTF-8 decoding; JSON escaping.
parse_changes() {
od -An -v -tx1 <"$1" >"$1.hex" || { printf 'make-subject: od failed\n' >&2; return 1; }
LC_ALL=C awk '
function die(msg) { print "make-subject: " msg > "/dev/stderr"; failed = 1; exit 1 }
function hex4(n) { return sprintf("\\u%04x", n) }
function flush_field(   i, c, n, need, cp, out, j, c2, hi, lo) {
  if (idx % 2 == 0) {
    if (nb != 1) die("malformed status field")
    h = bytes[1]
    if (h == 65) st = "A"; else if (h == 77) st = "M"; else if (h == 68) st = "D"; else if (h == 84) st = "T"
    else die("unsupported change status (only A M D T are allowed)")
  } else {
    if (nb == 0) die("empty path")
    out = ""
    i = 1
    while (i <= nb) {
      c = bytes[i]
      if (c < 128) {
        if (c == 34) out = out "\\\""
        else if (c == 92) out = out "\\\\"
        else if (c < 32 || c == 127) out = out hex4(c)
        else out = out chr[c]
        i++
      } else {
        if (c >= 194 && c <= 223) { need = 1; cp = c - 192 }
        else if (c >= 224 && c <= 239) { need = 2; cp = c - 224 }
        else if (c >= 240 && c <= 244) { need = 3; cp = c - 240 }
        else die("path is not valid UTF-8")
        if (i + need > nb) die("path is not valid UTF-8")
        for (j = 1; j <= need; j++) {
          c2 = bytes[i + j]
          if (c2 < 128 || c2 > 191) die("path is not valid UTF-8")
          if (j == 1) {
            if (c == 224 && c2 < 160) die("path is not valid UTF-8")
            if (c == 237 && c2 > 159) die("path is not valid UTF-8")
            if (c == 240 && c2 < 144) die("path is not valid UTF-8")
            if (c == 244 && c2 > 143) die("path is not valid UTF-8")
          }
          cp = cp * 64 + (c2 - 128)
        }
        if (cp >= 65536) {
          cp -= 65536
          hi = 55296 + int(cp / 1024)
          lo = 56320 + (cp % 1024)
          out = out hex4(hi) hex4(lo)
        } else out = out hex4(cp)
        i += need + 1
      }
    }
    entry = "{\"status\":\"" st "\",\"path\":\"" out "\"}"
    list = (count == 0) ? entry : list "," entry
    count++
  }
  idx++
  nb = 0
}
BEGIN {
  for (k = 32; k < 127; k++) chr[k] = sprintf("%c", k)
  hexd = "0123456789abcdef"
  idx = 0; nb = 0; count = 0; list = ""
}
{
  for (f = 1; f <= NF; f++) {
    v = (index(hexd, substr($f, 1, 1)) - 1) * 16 + (index(hexd, substr($f, 2, 1)) - 1)
    if (v == 0) flush_field()
    else bytes[++nb] = v
  }
}
END {
  if (failed) exit 1
  if (nb != 0) die("truncated git output (no final NUL)")
  if (idx % 2 != 0) die("truncated git output (status without path)")
  printf "[%s]", list
}' "$1.hex"
}

git_ diff --name-status -z --no-renames --no-ext-diff "${merge_base}..${head_commit}" >"$tmp/diff.bin" || fail 'git diff failed'
paths=$(parse_changes "$tmp/diff.bin") || fail 'could not parse the changed paths'

# commits: one element per commit of merge_base..head, oldest first.
git_ rev-list --reverse --topo-order "${merge_base}..${head_commit}" >"$tmp/commits.lst" || fail 'git rev-list failed'
total_commits=$(wc -l <"$tmp/commits.lst" | tr -d ' ') || fail 'wc failed'
[ "$total_commits" -le 2000 ] || fail 'more than 2000 commits in the range'
n_commits=0
last_commit=
commits_json=
while IFS= read -r c; do
  is_sha1 "$c" || fail 'unexpected commit id'
  n_commits=$((n_commits + 1))
  [ "$n_commits" -le 2000 ] || fail 'more than 2000 commits in the range'
  git_ diff-tree -r --no-commit-id --name-status -z --no-renames --no-ext-diff "${c}^1" "$c" >"$tmp/c.bin" || fail 'git diff-tree failed'
  c_paths=$(parse_changes "$tmp/c.bin") || fail 'could not parse the changed paths of a commit'
  entry="{\"commit\":\"$c\",\"changedPaths\":$c_paths}"
  if [ -z "$commits_json" ]; then commits_json=$entry; else commits_json="$commits_json,$entry"; fi
  last_commit=$c
done <"$tmp/commits.lst"
[ "$n_commits" -ge 1 ] || fail 'no commits between the merge base and the head'
[ "$last_commit" = "$head_commit" ] || fail 'the last commit of the range is not the head commit'

printf '{"schemaVersion":"g1-subject-1","baseCommit":"%s","headCommit":"%s","headTree":"%s","contentTree":"%s","actors":[%s],"dirty":%s,"changedPaths":%s,"commits":[%s]}\n' \
  "$base_commit" "$head_commit" "$head_tree" "$content_tree" "$actors_json" "$dirty" "$paths" "$commits_json"
