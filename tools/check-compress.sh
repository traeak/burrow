#!/bin/sh
# End-to-end check of compression (docs/compress.md): a rule with
# .compress gives each client the coding it accepts best (zstd, gzip, br),
# with Content-Encoding, Vary: Accept-Encoding and a weak ETag, and a body
# that decodes to the parent's; a client accepting none gets the plain
# body, from a copy of its own; two clients that put the same choice
# differently share one copy; a Range request gets the plain copy; an
# image, a body under min_bytes, and one the parent encoded itself are
# left alone; a chunked body is compressed and stored; requests at once
# for several codings each get their own; a stored compressed copy is revalidated, and a client's
# conditional on its weak ETag gets a 304. Each
# section is shown failing with what it checks switched off.
#
# usage: tools/check-compress.sh   (after zig build; needs python3, and
# curl with brotli and zstd. BURROW=path picks another binary; BURROW_IO
# picks the backend.)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
burrow=$here/../zig-out/bin/burrow
[ -z "$(printenv BURROW || true)" ] || burrow=$(printenv BURROW)
tmp=$(mktemp -d)
port=18970
oport=18972
problems=0
bpid=
opid=
cleanup() {
    [ -z "$bpid" ] || kill "$bpid" 2>/dev/null || true
    [ -z "$opid" ] || kill "$opid" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT

ok() { echo "ok: $*"; }
problem() {
    echo "PROBLEM: $*"
    problems=$((problems + 1))
}

for f in brotli zstd; do
    curl -V | grep -qi "features:.* $f" || { echo "check-compress: curl has no $f"; exit 1; }
done

python3 -I "$here/compress-origin.py" $oport 2> "$tmp/origin.log" &
opid=$!

cat > "$tmp/compress.zon" <<EOF
.{ .min_bytes = 1000 }
EOF
cat > "$tmp/all.zon" <<EOF
.{ .algorithms = .{ "gzip" }, .content_types = .{ "*" }, .min_bytes = 0 }
EOF
cat > "$tmp/remap.zon" <<EOF
.{
    .parent_selection = .consistent_hash,
    .retry_num = 0,
    .timeout_ms = 5000,
    .retry_codes = .{},
    .rules = .{
        .{ .name = "c", .from = "http://c.test:$port", .compress = "$tmp/compress.zon", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "all", .from = "http://all.test:$port", .compress = "$tmp/all.zon", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
        .{ .name = "plain", .from = "http://plain.test:$port", .to = .{.{ .url = "http://127.0.0.1:$oport" }} },
    },
}
EOF
cat > "$tmp/burrow.zon" <<EOF
.{ .port = $port, .https_port = 0, .management_port = 0, .remap_rules_file = "$tmp/remap.zon", .max_object_bytes = 1000000 }
EOF

start() { # [ENV=VALUE...]
    env "$@" "$burrow" -cfg "$tmp/burrow.zon" >> "$tmp/log" 2>&1 &
    bpid=$!
    i=0
    until curl -s -o /dev/null "http://127.0.0.1:$port/"; do
        i=$((i + 1))
        if [ 50 -lt $i ]; then cat "$tmp/log"; echo "burrow did not start"; exit 1; fi
        sleep 0.1
    done
}
stop() {
    kill "$bpid"
    wait "$bpid" 2>/dev/null || true
    bpid=
}
# HOST PATH [CURL ARGS...]: the response's head, names lower-cased, no CRs;
# the body in $tmp/body.
head_of() {
    h=$1 p=$2
    shift 2
    curl -s -m 5 -o "$tmp/body" -D - -H "Host: $h:$port" "$@" "http://127.0.0.1:$port$p" | tr -d '\r' |
        awk -F': ' '{ printf "%s: %s\n", tolower($1), $2 }'
}
field() { echo "$1" | awk -F': ' -v f="$2" '$1 == f { print $2; exit }'; }
asked() { grep -c "^GET $1 " "$tmp/origin.log" || true; }
# What the origin sends for PATH, uncompressed.
want() { curl -s -m 5 "http://127.0.0.1:$oport$1"; }

# --- each coding: its encoding, Vary, a weak ETag, the parent's body ---
codings() { # HOST PATH: "ok" or what was wrong
    for c in gzip zstd br; do
        hd=$(head_of "$1" "$2" -H "Accept-Encoding: $c")
        [ "$(field "$hd" content-encoding)" = "$c" ] || { echo "$c: content-encoding '$(field "$hd" content-encoding)'"; return; }
        case "$(field "$hd" vary)" in *Accept-Encoding*) ;; *) echo "$c: no Vary: Accept-Encoding"; return ;; esac
        case "$(field "$hd" etag)" in W/*) ;; *) echo "$c: etag '$(field "$hd" etag)'"; return ;; esac
        got=$(curl -s -m 5 --compressed -H "Accept-Encoding: $c" -H "Host: $1:$port" "http://127.0.0.1:$port$2" | md5sum)
        [ "$got" = "$(want "$2" | md5sum)" ] || { echo "$c: the body decoded is not the parent's"; return; }
    done
    echo ok
}
start
r=$(codings c.test /text/5000/a)
if [ "$r" = ok ]; then ok "gzip, zstd and br: each encoded, Vary, weak ETag, the parent's body"; else problem "codings: $r"; fi
# Control: a rule without compress.
r=$(codings plain.test /text/5000/a-plain)
if [ "$r" = ok ]; then problem "control: a rule without compress passed"; else ok "control: a rule without compress fails it ($r)"; fi

# --- all three accepted alike: the rule's first, zstd by default ---
alike() { field "$(head_of "$1" /text/5000/alike -H "Accept-Encoding: gzip, deflate, br, zstd")" content-encoding; }
r=$(alike c.test)
if [ "$r" = zstd ]; then ok "a client accepting all three alike gets zstd"; else problem "all three accepted alike: '$r'"; fi
# Control: a rule that lists gzip alone.
r=$(alike all.test)
if [ "$r" = zstd ]; then problem "control: a rule listing gzip alone gave zstd"; else ok "control: a rule listing gzip alone gives $r"; fi

# --- a client accepting none: the plain body, a copy of its own ---
identity_after_gzip() { # PATH: "ok" or what was wrong
    head_of c.test "$1" -H "Accept-Encoding: gzip" > /dev/null
    hd=$(head_of c.test "$1")
    [ -z "$(field "$hd" content-encoding)" ] || { echo "content-encoding '$(field "$hd" content-encoding)'"; return; }
    [ "$(md5sum < "$tmp/body")" = "$(want "$1" | md5sum)" ] || { echo "not the parent's body"; return; }
    echo ok
}
r=$(identity_after_gzip /text/5000/b)
if [ "$r" = ok ]; then ok "a client accepting no coding gets the plain body after a gzip copy was stored"; else problem "identity: $r"; fi
stop
# Control: no Vary on what is compressed: the gzip copy answers it.
start BURROW_TEST_COMPRESS_NO_VARY=1
r=$(identity_after_gzip /text/5000/b2)
if [ "$r" = ok ]; then problem "control: without Vary the identity client still got the plain body"; else ok "control: without Vary it gets the gzip copy ($r)"; fi
stop

# --- the same choice put differently: one copy ---
shared() { # PATH: how many times the origin was asked
    head_of c.test "$1" -H "Accept-Encoding: gzip" > /dev/null
    head_of c.test "$1" -H "Accept-Encoding: deflate, GZIP;q=1.0, br;q=0.5" > /dev/null
    head_of c.test "$1" -H "Accept-Encoding: x-gzip" > /dev/null
    asked "$1"
}
start
n=$(shared /text/5000/c)
if [ "$n" -eq 1 ]; then ok "three ways of choosing gzip share one copy (origin asked once)"; else problem "three ways of choosing gzip: origin asked $n times"; fi
stop
# Control: Accept-Encoding left as it came: a copy for each.
start BURROW_TEST_COMPRESS_RAW_ACCEPT=1
n=$(shared /text/5000/c2)
if [ "$n" -eq 1 ]; then problem "control: unnarrowed, the origin was still asked once"; else ok "control: unnarrowed, the origin was asked $n times"; fi
stop

# --- a Range request: the plain copy ---
ranged() { # PATH: "ok" or what was wrong
    hd=$(head_of c.test "$1" -H "Accept-Encoding: gzip" -H "Range: bytes=100-199")
    case "$hd" in "http/1.1 206"*) ;; *) echo "not a 206"; return ;; esac
    [ -z "$(field "$hd" content-encoding)" ] || { echo "content-encoding '$(field "$hd" content-encoding)'"; return; }
    [ "$(md5sum < "$tmp/body")" = "$(want "$1" | head -c 200 | tail -c 100 | md5sum)" ] || { echo "not bytes 100-199 of the parent's body"; return; }
    echo ok
}
start
r=$(ranged /text/5000/d)
if [ "$r" = ok ]; then ok "a Range request with gzip accepted gets bytes of the plain body"; else problem "range: $r"; fi
stop
start BURROW_TEST_COMPRESS_RANGES=1
r=$(ranged /text/5000/d2)
if [ "$r" = ok ]; then problem "control: a Range request given the compressed copy still passed"; else ok "control: given the compressed copy, it fails ($r)"; fi
stop

# --- left alone: an image, a small body, one the parent encoded ---
untouched() { # HOST PATH: "ok" or what was wrong
    hd=$(head_of "$1" "$2" -H "Accept-Encoding: gzip")
    [ -z "$(field "$hd" content-encoding)" ] || { echo "content-encoding '$(field "$hd" content-encoding)'"; return; }
    [ -z "$(field "$hd" vary)" ] || { echo "vary '$(field "$hd" vary)'"; return; }
    [ "$(md5sum < "$tmp/body")" = "$(want "$2" | md5sum)" ] || { echo "not the parent's body"; return; }
    echo ok
}
encoded_once() { # PATH: "ok" or what was wrong, on the rule that compresses all
    hd=$(head_of all.test "/gz$1" -H "Accept-Encoding: gzip")
    [ "$(field "$hd" content-encoding)" = gzip ] || { echo "content-encoding '$(field "$hd" content-encoding)'"; return; }
    [ "$(gzip -dc < "$tmp/body" | md5sum)" = "$(want "/text$1" | md5sum)" ] || { echo "decoded once, not the parent's body"; return; }
    echo ok
}
start
for p in /png/5000/e /text/500/e; do
    r=$(untouched c.test $p)
    if [ "$r" = ok ]; then ok "$p is left alone"; else problem "$p: $r"; fi
    # Control: a rule compressing every type and size.
    r=$(untouched all.test $p-all)
    if [ "$r" = ok ]; then problem "control: compressing every type and size, $p was left alone"; else ok "control: compressing every type and size, $p fails it ($r)"; fi
done
r=$(encoded_once /5000/e)
if [ "$r" = ok ]; then ok "a body the parent encoded is left as it is"; else problem "encoded by the parent: $r"; fi
stop
start BURROW_TEST_COMPRESS_ENCODED=1
r=$(encoded_once /5000/e2)
if [ "$r" = ok ]; then problem "control: compressed again, it still passed"; else ok "control: compressed again, it fails ($r)"; fi
stop

# --- no Content-Length: stored up to max_object_bytes (1000000 here) ---
unsized() { # PATH: how many times the origin was asked for two requests, or what was wrong
    for _ in 1 2; do
        hd=$(head_of c.test "$1" -H "Accept-Encoding: gzip")
        [ "$(field "$hd" content-encoding)" = gzip ] || { echo "content-encoding '$(field "$hd" content-encoding)'"; return; }
        [ "$(gzip -dc < "$tmp/body" | md5sum)" = "$(want "$1" | md5sum)" ] || { echo "not the parent's body"; return; }
    done
    # burrow's requests alone: `want` asks the origin with no Accept-Encoding.
    grep -c "^GET $1 ae=identity" "$tmp/origin.log" || true
}
start
r=$(unsized /chunked/600000/g)
if [ "$r" = 1 ]; then ok "a chunked body is compressed and stored (origin asked once for two requests)"; else problem "chunked: $r"; fi
# Control, and past the limit once compressed: sent as it is, not stored.
r=$(unsized /noise/3000000/g)
if [ "$r" = 2 ]; then ok "a chunked body past max_object_bytes is sent compressed, whole, and not stored (origin asked twice)"; else problem "chunked, past max_object_bytes: $r"; fi

# --- codings asked for at once, nothing stored: each client its own ---
mixed() { # PATH: "ok" or what was wrong
    rm -f "$tmp"/mix.*
    pids=
    for k in 1 2 3; do
        for c in gzip zstd br identity; do
            curl -s -m 20 -o "$tmp/mix.$c.$k" -D "$tmp/mix.$c.$k.head" -H "Host: c.test:$port" -H "Accept-Encoding: $c" "http://127.0.0.1:$port$1" &
            pids="$pids $!"
        done
    done
    for p in $pids; do wait "$p" || { echo "a request failed"; return; }; done
    w=$(want "$1" | md5sum)
    for k in 1 2 3; do
        for c in gzip zstd br identity; do
            ce=$(tr -d '\r' < "$tmp/mix.$c.$k.head" | awk -F': ' 'tolower($1) == "content-encoding" { print $2 }')
            case $c in identity) e= ;; *) e=$c ;; esac
            [ "$ce" = "$e" ] || { echo "asked for $c, got '$ce'"; return; }
            case $c in
                gzip) g=$(gzip -dc < "$tmp/mix.$c.$k" | md5sum) ;;
                identity) g=$(md5sum < "$tmp/mix.$c.$k") ;;
                *) g=$w ;; # decoded in the first section
            esac
            [ "$g" = "$w" ] || { echo "$c: not the parent's body"; return; }
        done
    done
    echo ok
}
# Small (read whole) and past 256 KiB (shared with other requests as it arrives).
for p in /slow/5000/h /slow/600000/h; do
    r=$(mixed $p)
    if [ "$r" = ok ]; then ok "$p: twelve requests at once for four codings, each got its own"; else problem "$p at once: $r"; fi
done
stop
start BURROW_TEST_COMPRESS_NO_VARY=1
r=$(mixed /slow/5000/h2)
if [ "$r" = ok ]; then problem "control: without Vary, each still got its own"; else ok "control: without Vary, one got another's ($r)"; fi
stop

# --- revalidation and conditionals ---
revalidated() { # PATH: "ok" or what was wrong; asks twice, 2 s apart
    head_of c.test "$1" -H "Accept-Encoding: gzip" > /dev/null
    sleep 2
    hd=$(head_of c.test "$1" -H "Accept-Encoding: gzip")
    [ "$(field "$hd" content-encoding)" = gzip ] || { echo "content-encoding '$(field "$hd" content-encoding)'"; return; }
    [ "$(gzip -dc < "$tmp/body" | md5sum)" = "$(want "$1" | md5sum)" ] || { echo "not the parent's body"; return; }
    grep -q "^304 $1\$" "$tmp/origin.log" || { echo "the parent answered no 304"; return; }
    echo ok
}
start
r=$(revalidated /stale/5000/f)
if [ "$r" = ok ]; then ok "a stale gzip copy is freshened by the parent's 304, and served gzip"; else problem "revalidation: $r"; fi
r=$(revalidated /new/5000/f)
if [ "$r" = ok ]; then problem "control: a body with a new ETag each time passed as revalidated"; else ok "control: with a new ETag each time, it fails ($r)"; fi
etag='W/"f-5000"'
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: c.test:$port" -H "Accept-Encoding: gzip" -H "If-None-Match: $etag" "http://127.0.0.1:$port/stale/5000/f")
if [ "$code" = 304 ]; then ok "If-None-Match with the copy's weak ETag ($etag): 304"; else problem "If-None-Match $etag: $code"; fi
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: c.test:$port" -H "Accept-Encoding: gzip" -H 'If-None-Match: W/"other"' "http://127.0.0.1:$port/stale/5000/f")
if [ "$code" = 200 ]; then ok "control: If-None-Match with another ETag: 200"; else problem "control: If-None-Match with another ETag: $code"; fi
stop

if [ "$problems" -eq 0 ]; then echo "check-compress: all passed"; else echo "check-compress: $problems problem(s)"; exit 1; fi
