#!/bin/sh
# Every end-to-end check (tools/check-*.sh), one after another (they share
# ports), on one I/O backend. A check's output is shown only if it fails.
#
# usage: tools/check-all.sh uring|threaded   (after `zig build` and
# `zig build plugins`; needs what the checks need: python3 with hpack and
# hyperframe, curl, openssl, ss and taskset; the nghttp2 tools for the
# sections that use them. LOGS=DIR keeps every check's output there.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
io=${1:-}
case $io in uring | threaded) ;; *)
  echo "usage: $0 uring|threaded" >&2
  exit 2
  ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
logs=${LOGS:-$tmp}
mkdir -p "$logs"

failed=
ran=0
for check in "$here"/check-*.sh; do
  name=$(basename "$check" .sh)
  [ "$name" != check-all ] || continue
  log=$logs/$name-$io.txt
  start=$(date +%s)
  status=0
  BURROW_IO=$io "$check" > "$log" 2>&1 || status=$?
  took=$(($(date +%s) - start))
  ran=$((ran + 1))
  if [ "$status" -eq 0 ]; then
    echo "passed: $name, $io ($took s)"
    # What it left out, for want of a tool or a kernel feature.
    grep -i '^skipped' "$log" | sed 's/^/  /' || true
  else
    failed="$failed $name"
    echo "FAILED: $name, $io ($took s, exit $status):"
    sed 's/^/  /' "$log"
  fi
done

# None found is a failure, not a pass.
[ 0 -lt "$ran" ] || { echo "no checks in $here" >&2; exit 1; }
if [ -n "$failed" ]; then
  echo "failed on $io:$failed"
  exit 1
fi
echo "all $ran checks passed on $io"
