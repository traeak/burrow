#!/bin/bash
# Checks conf/systemd's units under a real systemd. It installs burrow and
# the units and stops and starts them, so: as root, on a machine to throw
# away (tools/vm-systemd.sh runs it in a virtual machine, and reboots it
# between the two parts).
#
#   systemd-checks.sh DIR uring|threaded [DEVICE]
#                                 everything but the reboot; DIR has burrow,
#                                 conf/ and tools/. The store is a file, or
#                                 DEVICE, formatted over
#   systemd-checks.sh DIR rebooted
#                                 after a reboot
#
# Throughout, over HTTP and HTTPS both (a port each in burrow.socket).
#
#  1. start: `systemctl start` returns once burrow serves, and fails for a
#     config it refuses or a key it may not read; a connection to either
#     socket starts burrow. On a device: the store opens. Control: without
#     the disk group burrow does not start.
#  2. SIGHUP: the config again, in the same process, and a renewed
#     certificate; reload (SIGUSR2): no request fails, systemd's main process is the new
#     burrow, running a binary replaced meanwhile, and a crash of it later
#     is noticed and restarted.
#  3. restart: no new connection fails; and kill -9: only what it was
#     answering, at most a request for each client. Control: without
#     burrow.socket, connections are refused at both.
#  4. a reload to a config or a binary that cannot start: the reload fails,
#     the log says why, the old burrow goes on, and no request fails.
#     Control: without the unit's -check the reload is said to succeed (and
#     the old burrow goes on all the same).
#  5. a successor that dies while the old burrow drains: the old one takes
#     over again, and systemd follows. Control: with NotifyAccess=main it
#     does not, and starts another.
#  6. a save through the management port: with the drop-in docs/operations.md gives,
#     written. Control: without it, refused.
#  7. stop: a response in progress is sent whole, also after a reload, and
#     at a restart after one. Control: without the unit's ExecStop, a stop
#     after a reload cuts it off. When burrow has ended by itself
#     ExecStop has nothing to stop, and does not fail; control: one that
#     does not look does.
#  8. after a reboot: burrow is up, and serves what it had on disk.
set -u
dir=$1 what=$2 device=${3:-}
T=/var/tmp/burrow-checks
mkdir -p $T
problems=0
ok() { echo "ok: $*"; }
problem() {
  echo "PROBLEM: $*"
  problems=$((problems + 1))
  journalctl -u burrow.service -n 12 --no-pager -o short-precise | sed 's/^/    /'
}
expect() { if [ "$2" = "$3" ]; then ok "$1"; else problem "$1: got '$2', want '$3'"; fi; }
prop() { systemctl show -p "$1" --value "${2:-burrow.service}"; }
main() { prop MainPID; }
status() { curl -s -m 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1$1"; }
tls_status() { curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://127.0.0.1$1"; }
subject() { echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -subject | sed 's/.*= *//'; }
origin_count() { curl -s -m 5 http://127.0.0.1:18001/count; }
disk() { # FIELD of the disk tier
  curl -s -m 5 http://127.0.0.1/_stats | python3 -I -c '
import json, sys
print(json.load(sys.stdin)["caches"][0]["disk"][sys.argv[1]])' "$1" 2>/dev/null
}
await() { # SECONDS COMMAND...: until it succeeds
  local n=$(($1 * 20)); shift
  for _ in $(seq $n); do "$@" && return 0; sleep 0.05; done
  return 1
}
gone() { ! kill -0 "$1" 2>/dev/null; }
new_main() { local m; m=$(main); [ "$m" != "$1" ] && [ "$m" != 0 ] && [ "$(prop ActiveState)" = active ]; }
tier_open() { [ -n "$(disk objects)" ]; }
clients=4
# After a kill -9: whether no more than each client's one request failed.
in_progress() { if [ "$fresh" -le $clients ] && [ "$tls" -le $clients ]; then echo "at most $clients"; else echo "$fresh, $tls"; fi; }
load() { # NAME: requests on kept-alive connections, one on each connection, and those over HTTPS, until unload
  rm -f $T/stop
  python3 -u "$dir/tools/restart-load.py" 80 4096 500 0.9 4 $T/stop > "$T/$1.kept" 2>&1 &
  load_pids=$!
  python3 -u "$dir/tools/restart-load.py" 80 4096 500 0.9 $clients $T/stop fresh > "$T/$1.fresh" 2>&1 &
  load_pids="$load_pids $!"
  python3 -u "$dir/tools/restart-load.py" 443 4096 500 0.9 $clients $T/stop tls > "$T/$1.tls" 2>&1 &
  load_pids="$load_pids $!"
  sleep 2
}
unload() { # NAME: sets kept, fresh and tls (failures), and answered
  sleep 2
  touch $T/stop
  wait $load_pids
  kept=$(awk '{ s += $3 } END { print s + 0 }' "$T/$1.kept")
  fresh=$(awk '{ s += $3 } END { print s + 0 }' "$T/$1.fresh")
  tls=$(awk '{ s += $3 } END { print s + 0 }' "$T/$1.tls")
  answered=$(cat "$T/$1.kept" "$T/$1.fresh" | awk '{ s += $2 } END { print s + 0 }')
  tls_answered=$(awk '{ s += $2 } END { print s + 0 }' "$T/$1.tls")
  [ 1000 -lt "$answered" ] && [ 200 -lt "$tls_answered" ] || problem "$1: only $answered and $tls_answered requests answered: no load"
  answered="$answered answered, $tls_answered over HTTPS"
}
slow() { # a 30 MB response, taken over about 6 s
  curl -s -m 60 --limit-rate 5M -o $T/slow -w '%{http_code} %{size_download}' http://127.0.0.1/obj/30000000/slow > $T/slow.out &
  slow_pid=$!
  sleep 1
}

if [ "$what" = rebooted ]; then
  await 30 tier_open || problem "after a reboot: the disk tier did not open"
  expect "after a reboot: burrow is up" "$(prop ActiveState)" active
  before=$(origin_count)
  for i in $(seq 50); do status /obj/4096/r$i; echo; done | sort | uniq -c > $T/after
  expect "after a reboot: 50 objects answered" "$(awk '{ print $1, $2 }' $T/after)" "50 200"
  expect "after a reboot: all from disk, none from the origin" "$(($(origin_count) - before))" 0
  expect "after a reboot: over HTTPS too" "$(tls_status /obj/4096/r1)" 200
  exit $((0 < problems))
fi

# --- set up ---
systemctl stop burrow.service burrow.socket burrow-nosocket.service 2>/dev/null
install -m 755 "$dir/burrow" /usr/local/bin/burrow
install -m 644 "$dir/conf/systemd/burrow.sysusers" /etc/sysusers.d/burrow.conf 2>/dev/null ||
  install -D -m 644 "$dir/conf/systemd/burrow.sysusers" /etc/sysusers.d/burrow.conf
systemd-sysusers
install -m 644 "$dir"/conf/systemd/burrow.{service,socket} /etc/systemd/system/
# As the comments in the units say, for HTTPS and for a device.
sed -i 's/^# ListenStream=443/ListenStream=443/' /etc/systemd/system/burrow.socket
rm -rf /etc/systemd/system/burrow.service.d /etc/systemd/system/burrow-nosocket.service.d
mkdir -p /etc/burrow /etc/systemd/system/burrow.service.d
printf '[Service]\nEnvironment=BURROW_IO=%s\n' "$what" > /etc/systemd/system/burrow.service.d/io.conf
store=${device:-/var/cache/burrow/store}
group=/etc/systemd/system/burrow.service.d/group.conf
[ -z "$device" ] || printf '[Service]\nSupplementaryGroups=disk\n' > $group
cert() { # NAME: a certificate for it; the key for burrow's group only
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/burrow/key.pem -out /etc/burrow/cert.pem -days 2 -subj "/CN=$1" 2> /dev/null
  chown root:burrow /etc/burrow/key.pem
  chmod 640 /etc/burrow/key.pem
}
cert first.test
cat > /etc/burrow/burrow.zon <<ZON
.{ .port = 80, .https_port = 443, .management_port = 0, .stats_path = "/_stats",
   .cert_file = "cert.pem", .key_file = "key.pem",
   .remap_rules_file = "remap.zon", .cache_size_bytes = 67108864,
   .disk = .{ .path = "$store", .state = "/var/lib/burrow/store.state", .checkpoint_interval_s = 1 } }
ZON
cp /etc/burrow/burrow.zon $T/good.zon
cat > /etc/burrow/remap.zon <<'ZON'
.{ .parent_selection = .round_robin, .retry_num = 0, .retry_codes = .{}, .timeout_ms = 10000,
   .stats = .{ .allow = .{"127.0.0.1/32"} },
   .rules = .{ .{ .name = "o", .from = "http://127.0.0.1", .to = .{.{ .url = "http://127.0.0.1:18001" }} },
               .{ .name = "tls", .from = "https://127.0.0.1", .to = .{.{ .url = "http://127.0.0.1:18001" }} } } }
ZON
cat > /etc/systemd/system/check-origin.service <<UNIT
[Service]
ExecStart=/usr/bin/python3 -I $dir/tools/bench-origin.py 18001
[Install]
WantedBy=multi-user.target
UNIT
# The control: the same with no socket passed.
sed -e '/^Requires=burrow.socket/d' -e 's/^After=burrow.socket /After=/' -e '/^Also=/d' \
  /etc/systemd/system/burrow.service > /etc/systemd/system/burrow-nosocket.service
mkdir -p /etc/systemd/system/burrow-nosocket.service.d
printf '[Service]\nEnvironment=BURROW_IO=%s\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n' "$what" > /etc/systemd/system/burrow-nosocket.service.d/io.conf
[ -z "$device" ] || cp $group /etc/systemd/system/burrow-nosocket.service.d/
systemctl daemon-reload
expect "systemd-analyze verify has nothing to say of the units" \
  "$(systemd-analyze verify /etc/systemd/system/burrow.service /etc/systemd/system/burrow.socket 2>&1 | grep -i burrow)" ""
systemctl enable -q --now check-origin.service
await 10 origin_count > /dev/null
install -d -o burrow -g burrow /var/cache/burrow
rm -f /var/cache/burrow/* /var/lib/burrow/*
if [ -n "$device" ]; then /usr/local/bin/burrow -format-disk "$store" -avg-object 16K -force > /dev/null 2>&1
else runuser -u burrow -- /usr/local/bin/burrow -format-disk "$store" 512M -avg-object 16K > /dev/null 2>&1; fi || problem "the store was not formatted"

# --- 1. start ---
echo ".{ .port = 80, .no_such_key = 1 }" > /etc/burrow/burrow.zon
timeout 5 systemctl start burrow.service 2> /dev/null
expect "start: fails, and says so, for a config burrow refuses" "$? $([ "$(prop ActiveState)" = active ] && echo up || echo "not up")" "1 not up"
systemctl stop burrow.service burrow.socket
cp $T/good.zon /etc/burrow/burrow.zon
chmod 600 /etc/burrow/key.pem
timeout 5 systemctl start burrow.service 2> /dev/null
expect "start: fails for a key burrow may not read" "$?" 1
systemctl stop burrow.service burrow.socket
chmod 640 /etc/burrow/key.pem
if [ -n "$device" ]; then
  rm $group
  systemctl daemon-reload
  timeout 5 systemctl start burrow.service 2> /dev/null
  expect "control: without the disk group, burrow does not start" "$? $(journalctl _SYSTEMD_INVOCATION_ID="$(prop InvocationID)" --no-pager -o cat | grep -c "$device' (AccessDenied)")" "1 1"
  systemctl stop burrow.service burrow.socket
  printf '[Service]\nSupplementaryGroups=disk\n' > $group
  systemctl daemon-reload
fi
systemctl reset-failed
systemctl start burrow.service
expect "start: serving once systemctl returns" "$(status /obj/100/s)" 200
expect "start: runs as burrow" "$(ps -o user= -p "$(main)")" burrow
systemctl stop burrow.service 2> /dev/null
expect "start: by a connection to the socket" "$(status /obj/100/s)" 200
systemctl stop burrow.service 2> /dev/null
expect "start: by one to the HTTPS socket" "$(tls_status /obj/100/s)" 200
expect "start: with both ports from systemd" "$(journalctl _SYSTEMD_INVOCATION_ID="$(prop InvocationID)" --no-pager -o cat | grep -cE 'port (80|443): the listening socket passed in')" 2
expect "the store opens" "$(await 10 tier_open && echo open)" open

# --- 2. reload ---
await 10 tier_open
a=$(main)
sed -i 's/"o", .from/"renamed", .from/' /etc/burrow/remap.zon
systemctl kill -s HUP --kill-whom=main burrow
renamed() { curl -s -m 5 http://127.0.0.1/_stats | grep -q '"renamed"'; }
await 5 renamed
expect "SIGHUP: the rules read again, in the same process" "$(renamed && echo yes) $(main)" "yes $a"
was=$(subject)
cert second.test
systemctl kill -s HUP --kill-whom=main burrow
second() { [ "$(subject)" = second.test ]; }
await 5 second
expect "SIGHUP: a renewed certificate" "$was $(subject) $(main)" "first.test second.test $a"
cp /usr/local/bin/burrow $T/new && mv $T/new /usr/local/bin/burrow.new && mv /usr/local/bin/burrow.new /usr/local/bin/burrow
inode=$(stat -c %i /usr/local/bin/burrow)
restarts=$(prop NRestarts)
load reload
a=$(main)
systemctl reload burrow.service
await 10 new_main "$a" || problem "reload: the main process did not change"
b=$(main)
await 20 gone "$a" || problem "reload: the old burrow did not end"
await 10 tier_open
systemctl reload burrow.service
await 10 new_main "$b" || problem "reload: nor at the second"
c=$(main)
await 20 gone "$b"
unload reload
expect "reload, twice: no request failed ($answered)" "$kept $fresh $tls" "0 0 0"
expect "reload: systemd's main process is the new burrow" "$(cat /proc/"$c"/comm) $(prop ActiveState)" "burrow active"
expect "reload: it runs the new binary" "$(stat -L -c %i /proc/"$c"/exe)" "$inode"
expect "reload: not counted as a restart" "$(prop NRestarts)" "$restarts"
await 10 tier_open
load crash
kill -9 "$c"
await 10 new_main "$c" || problem "a crash after a reload was not noticed"
unload crash
expect "kill -9 after a reload: restarted; only requests in progress failed ($fresh, $tls; $answered)" "$(prop ActiveState), $(in_progress)" "active, at most $clients"
expect "kill -9: counted as a restart" "$(prop NRestarts)" "$((restarts + 1))"

# --- 3. restart ---
load restart
systemctl restart burrow.service
unload restart
expect "restart: no new connection failed ($answered)" "$fresh $tls" "0 0"
systemctl stop burrow.service burrow.socket 2> /dev/null
systemctl start burrow-nosocket.service
load control
systemctl restart burrow-nosocket.service
unload control
expect "control: without burrow.socket, new connections fail across a restart ($fresh, $tls)" "$([ 0 -lt "$fresh" ] && [ 0 -lt "$tls" ] && echo yes || echo no)" yes
load control
kill -9 "$(prop MainPID burrow-nosocket.service)"
unload control
expect "control: and at a kill -9, more than those in progress ($fresh, $tls)" "$([ $clients -lt "$fresh" ] && [ $clients -lt "$tls" ] && echo yes || echo no)" yes
systemctl stop burrow-nosocket.service
systemctl start burrow.service
await 10 tier_open

# --- 4. a reload that cannot be ---
a=$(main)
for how in config state binary unchecked; do
  load "bad-$how"
  if [ $how = state ]; then sed 's|/var/lib/burrow/store.state|store.state|' $T/good.zon > /etc/burrow/burrow.zon
  elif [ $how != binary ]; then echo ".{ .port = 80, .no_such_key = 1 }" > /etc/burrow/burrow.zon
  else mv /usr/local/bin/burrow $T/kept; printf '#!/bin/false\n' > /usr/local/bin/burrow; chmod 755 /usr/local/bin/burrow; fi
  if [ $how = unchecked ]; then
    printf '[Service]\nExecReload=\nExecReload=/bin/kill -USR2 $MAINPID\n' > /etc/systemd/system/burrow.service.d/reload.conf
    systemctl daemon-reload
  fi
  since=$(date +%s)
  systemctl reload burrow.service 2> /dev/null
  said=$?
  sleep 2
  unload "bad-$how"
  if [ $how = unchecked ]; then expect "control: without -check, a reload to a bad config is said to succeed" "$said" 0
  else expect "reload, bad $how: systemctl says it failed" "$([ "$said" != 0 ] && echo failed)" failed; fi
  if [ $how = config ]; then
    expect "reload, bad config: the log says why" "$(journalctl -u burrow.service --since "@$since" --no-pager -o cat | grep -c "unexpected field 'no_such_key'")" 1
  fi
  if [ $how = state ]; then
    expect "reload, a state file where burrow may not write: the log says why" "$(journalctl -u burrow.service --since "@$since" --no-pager -o cat | grep -c "writing the set's state file 'store.state'")" 1
  fi
  expect "reload, bad $how: the old burrow goes on, no request failed ($answered)" "$(main) $(prop ActiveState) $kept $fresh $tls" "$a active 0 0 0"
  if [ $how != binary ]; then cp $T/good.zon /etc/burrow/burrow.zon; else mv $T/kept /usr/local/bin/burrow; fi
done
rm /etc/systemd/system/burrow.service.d/reload.conf
systemctl daemon-reload
systemctl reload burrow.service
await 10 new_main "$a"
expect "and once mended, it hands over" "$([ "$(main)" != "$a" ] && echo yes)" yes
await 20 gone "$a"
await 10 tier_open

# --- 5. a successor that dies early ---
a=$(main)
restarts=$(prop NRestarts)
slow
systemctl reload burrow.service
await 10 new_main "$a" || problem "successor: no hand-over"
b=$(main)
load died
kill -9 "$b"
sleep 1
unload died
wait "$slow_pid"
expect "the successor killed: the old burrow is the main process again" "$(main) $(prop ActiveState)" "$a active"
expect "the successor killed: only requests in progress failed ($fresh, $tls; $answered)" "$(in_progress)" "at most $clients"
expect "the successor killed: the old one's response is whole" "$(cat $T/slow.out)" "200 30000000"
expect "the successor killed: not restarted" "$(prop NRestarts)" "$restarts"
printf '[Service]\nNotifyAccess=main\n' > /etc/systemd/system/burrow.service.d/access.conf
systemctl daemon-reload
systemctl restart burrow.service
await 10 tier_open
a=$(main)
slow
systemctl reload burrow.service
await 10 new_main "$a" || problem "control, NotifyAccess=main: no hand-over"
b=$(main)
[ "$b" = "$a" ] || kill -9 "$b"
sleep 2
expect "control: with NotifyAccess=main, the old burrow is not the main process again" "$([ "$(main)" = "$a" ] && echo yes || echo no)" no
wait "$slow_pid"
rm /etc/systemd/system/burrow.service.d/access.conf
systemctl daemon-reload
systemctl restart burrow.service
await 10 tier_open

# --- 6. saves through the management port ---
save() { curl -s -m 10 -o $T/save.out -w '%{http_code}' -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"client_idle_timeout_ms": 61000}' http://127.0.0.1:9900/config; }
saved() { grep -c 'client_idle_timeout_ms = 61000' /etc/burrow/burrow.zon; }
sed -i 's/.management_port = 0/.management_port = 9900/' /etc/burrow/burrow.zon
systemctl restart burrow.service
await 10 tier_open
expect "control: a save, /etc/burrow read-only to burrow: refused, and the file is as it was ($(save) $(cat $T/save.out))" "$(save) $(saved)" "500 0"
# As docs/operations.md says.
printf '[Service]\nReadWritePaths=/etc/burrow\n' > /etc/systemd/system/burrow.service.d/save.conf
chown burrow: /etc/burrow
systemctl daemon-reload
systemctl restart burrow.service
await 10 tier_open
expect "a save, with ReadWritePaths and the directory burrow's: written" "$(save) $(saved)" "200 1"
systemctl restart burrow.service
await 10 tier_open
expect "and burrow starts from it" "$(status /obj/100/s)" 200
rm /etc/systemd/system/burrow.service.d/save.conf /etc/burrow/burrow.zon.prev
chown root: /etc/burrow
cp $T/good.zon /etc/burrow/burrow.zon
systemctl daemon-reload
systemctl restart burrow.service
await 10 tier_open

# --- 7. stop ---
for i in $(seq 50); do status /obj/4096/r$i > /dev/null; done
slow
systemctl stop burrow.socket burrow.service
wait "$slow_pid"
expect "stop: the response in progress is sent whole" "$(cat $T/slow.out)" "200 30000000"
expect "stop: a clean end" "$(prop Result) $(prop ActiveState)" "success inactive"
expect "stop: the ports are closed" "$(status /obj/100/s) $(tls_status /obj/100/s)" "000 000"
stop_reloaded() { # stop|restart: a reload, then that during a response; what came of the response
  systemctl start burrow.service
  await 10 tier_open
  local before; before=$(main)
  systemctl reload burrow.service
  await 10 new_main "$before" && await 10 gone "$before" && await 10 tier_open || problem "$1 after a reload: the reload did not end"
  slow
  if [ "$1" = stop ]; then systemctl stop burrow.socket burrow.service; else systemctl restart burrow.service; fi
  wait "$slow_pid"
}
stop_reloaded stop
expect "stop after a reload: the response in progress is sent whole" "$(cat $T/slow.out)" "200 30000000"
expect "stop after a reload: a clean end" "$(prop Result) $(prop ActiveState)" "success inactive"
stop_reloaded restart
expect "restart after a reload: the response in progress is sent whole" "$(cat $T/slow.out)" "200 30000000"
printf '[Service]\nExecStop=\n' > /etc/systemd/system/burrow.service.d/stop.conf
systemctl daemon-reload
stop_reloaded stop
expect "control: without ExecStop, it is cut off ($(cat $T/slow.out))" "$([ "$(awk '{ print $2 }' $T/slow.out)" -lt 30000000 ] && echo yes || echo no)" yes
rm /etc/systemd/system/burrow.service.d/stop.conf
systemctl daemon-reload
systemctl reset-failed burrow.service 2> /dev/null
ended() { case $(prop ActiveState) in inactive | failed) return 0 ;; esac; return 1; }
end_itself() { # a SIGTERM that is not systemd's; what the unit's end is then
  systemctl start burrow.service
  await 10 tier_open
  kill -TERM "$(main)"
  await 10 ended
}
end_itself
expect "burrow ends by itself: ExecStop, with nothing to stop, does not fail" "$(prop Result) $(prop ActiveState)" "success inactive"
printf '[Service]\nRestart=no\nExecStop=\nExecStop=/bin/sh -c '"'"'kill -TERM "$MAINPID"'"'"'\n' > /etc/systemd/system/burrow.service.d/stop.conf
systemctl daemon-reload
end_itself
expect "control: one that does not look for MAINPID does" "$(prop Result) $(prop ActiveState)" "exit-code failed"
systemctl reset-failed burrow.service
rm /etc/systemd/system/burrow.service.d/stop.conf
systemctl daemon-reload
systemctl enable -q burrow.service
systemctl start burrow.service
await 10 tier_open
expect "enabled: the service and the socket" "$(systemctl is-enabled burrow.service burrow.socket | tr '\n' ' ')" "enabled enabled "
journalctl -u burrow.service --no-pager | grep -iE 'panic|reached unreachable|Segmentation' && problem "a crash in the log"

echo
if [ $problems = 0 ]; then echo "systemd-checks, $what, store $store: all passed"; else echo "systemd-checks, $what, store $store: $problems problem(s)"; exit 1; fi
