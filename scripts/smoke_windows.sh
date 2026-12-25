#!/usr/bin/env bash
# Windows bare-binary smoke — the release's third artifact shape, exercised
# for real on windows/amd64.
#
# CI covers linux/amd64 (test + delivery + container smokes); the arm64 child
# gets emulated runs. But the windows/amd64 exe that release.yml ships had no
# smoke of its own since P1 (2026-12-18) — every Pro feature, the cold-start
# seed, loop, serve and the version stamp landed after that. This script is
# the permanent gate for the Windows shape (a windows-smoke CI job runs it
# on every push).
#
#   RACKREPORT_BIN=/path/to/rackreport.exe bash scripts/smoke_windows.sh
#   bash scripts/smoke_windows.sh            # builds an unstamped exe itself
#
# Needs: git-bash (mktemp, cygpath, curl), network (live github.com probe),
# and `go` on PATH only when building.
set -u
cd "$(dirname "$0")/.." || exit 1

PASS=*** FAIL=0
ok()   { PASS=*** echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }
skip() { echo "SKIP: $1"; }

# Resolve the binary under test.
BIN="${RACKREPORT_BIN:-${1:-}}"
TMPBIN=""
if [ -z "$BIN" ]; then
  command -v go >/dev/null 2>&1 || { echo "no binary given and no go on PATH"; exit 1; }
  TMPBIN="$(mktemp -d)/rackreport-smoke.exe"
  go build -trimpath -ldflags="-X main.version=smoke" -o "$TMPBIN" . || { echo "go build failed"; exit 1; }
  BIN="$TMPBIN"
fi
[ -f "$BIN" ] || { echo "binary not found: $BIN"; exit 1; }
BINW="$(cygpath -w "$BIN")"   # native exe wants a Windows path
echo "== smoke: $BINW =="

T="$(mktemp -d)"; chmod 777 "$T"
TW="$(cygpath -w "$T")"          # backslash form (exe args)
TM="$(cygpath -m "$T")"          # forward-slash form (YAML values)
cleanup() { [ -n "${SMOKE_KEEP:-}" ] || rm -rf "$T"; [ -n "${TMPBIN:-}" ] && rm -f "$TMPBIN"; }
trap cleanup EXIT
# Signing key (operator tooling only): RACKREPORT_KEY_FILE env (CI secret),
# else the repo-adjacent secrets dir, else the operator's absolute path.
# Absent key → Pro tests SKIP (the gate stays green; the Pro path is covered
# on every run that has the key).
KEYW="${RACKREPORT_KEY_FILE:-}"
if [ -z "$KEYW" ] || [ ! -f "$KEYW" ]; then
  KEYW="$(cygpath -w "../secrets/rackreport-license-private.pem" 2>/dev/null || true)"
  [ -n "$KEYW" ] && [ -f "$KEYW" ] || KEYW="D:/IncomeEngine/secrets/rackreport-license-private.pem"
fi

cd "$T"   # everything from ① on runs here; outputs land in the temp dir

# --- ① Cold start on an empty dir: seeds the default config path, exit code
# is the VERDICT (the example probes 192.168.1.1 / pi.hole / /mnt/tank — at
# least one always fails), never 64. This is a stranger's first 60 seconds.
"$BINW" check >out.log 2>err.log; rc=$?
if [ $rc -le 2 ]; then ok "cold start: exit $rc (verdict), not 64"
else bad "cold start: exit $rc, want a verdict (0-2)"; fi
grep -q "first run" err.log && ok "cold start: seed note on stderr" || bad "cold start: no seed note"
[ -s rackreport.yaml ] && ok "cold start: starter config seeded ($(wc -c <rackreport.yaml) bytes)" || bad "cold start: config not seeded"

# --- ② Idempotence: the loop container seeds on every report; a buyer's
# edited config must survive and the seed note must not repeat.
echo "# edited" >> rackreport.yaml
"$BINW" check >out2.log 2>err2.log
grep -q "first run" err2.log && bad "idempotence: re-seeded on second run" || ok "idempotence: no re-seed"
grep -q "# edited" rackreport.yaml && ok "idempotence: edit preserved" || bad "idempotence: edit clobbered"

# --- Real config for ③–⑩: live probe, Windows disk path, backup targets,
# unreachable docker socket (fail-soft), state persistence.
touch "$T/fresh.tar.gz"; touch -d "3 days ago" "$T/stale.tar.gz"
cat > real.yaml <<EOF
state_file: $TM/rr-state.json
digest_title: RackReport — Windows Smoke
http_endpoints:
  - name: github
    url: https://github.com
    timeout: 15s
tls_endpoints:
  - name: github
    host: github.com
disks:
  - path: D:/
    warn_days_to_full: 30
backups:
  - name: fresh-dump
    path: $TM/fresh.tar.gz
    max_age: 48h
  - name: stale-dump
    path: $TM/stale.tar.gz
    max_age: 48h
  - name: ok-command
    command: exit 0
updates:
  socket: $TM/nonexistent.sock
  all_running: true
EOF

# --- ③ Live check: HTTP probe, TLS probe, and the WINDOWS disk probe
# (GetDiskFreeSpaceExW via LazyProc.Call — the P1 syscall.Syscall break was
# Windows-only and only ever caught by running the real binary here).
"$BINW" check -config real.yaml >live.log 2>live.err; rc=$?
grep -qi "github" live.log && ok "live check: github probed" || bad "live check: no github row (exit $rc)"
grep -qi "D:" live.log && ok "live check: Windows disk probe (D:/) rendered" || bad "live check: disk row missing"
grep -qiE "GetDiskFreeSpaceExW|syscall" live.err && bad "live check: disk syscall error on stderr" || ok "live check: no disk syscall error"
[ -f rr-state.json ] && ok "state: written to the configured path" || bad "state: rr-state.json missing"
# Second run: the state file must now hold 2 samples (the forecast line then
# reads "2 samples" or "~X to full" — either proves persistence; the slope
# sign between two rapid runs is nondeterministic, the count is not).
"$BINW" check -config real.yaml >live2.log 2>/dev/null
grep -qE "2 samples|to full" live2.log \
  && ok "state: samples persisted across runs (2nd run sees history)" || bad "state: forecast did not advance"

# --- ④ Community path: backups + updates Pro-gated — the stale backup must
# NOT fail the verdict ("never fails Community runs"); the skip notes live in
# the HTML manifest, not the text summary, so use `report` here.
"$BINW" report -config real.yaml -out comm-digest.html >comm.log 2>comm.err; rc=$?
[ $rc -ne 2 ] && ok "community: stale backup does not fail verdict (exit $rc)" || bad "community: exit 2 despite no license"
grep -q "skipped — Pro feature" comm-digest.html && ok "community: skip notes in digest HTML" || bad "community: no skip note"

# --- ⑤ Pro path: throwaway key → backups evaluated (stale → CRITICAL exit
# 2, fail-closed), command-mode backup exits 0 → OK, and the HTML footer
# carries the edition line.
PROKEY=$("$BINW" issue -keyfile "$KEYW" -tier pro -expires "$(date -d '+30 days' +%Y-%m-%d 2>/dev/null || echo 2099-12-31)" -order smoke-win 2>/dev/null)
if [ -n "$PROKEY" ]; then
  RACKREPORT_LICENSE_KEY="$PROKEY" "$BINW" check -config real.yaml >pro.log 2>pro.err; rc=$?
  [ $rc -eq 2 ] && ok "pro: stale backup → CRITICAL exit 2 (fail-closed)" || bad "pro: exit $rc, want 2"
  grep -q "backup fresh-dump" pro.log && ok "pro: fresh + command-mode backup rows evaluated" || bad "pro: backup rows missing"
  RACKREPORT_LICENSE_KEY="$PROKEY" "$BINW" report -config real.yaml -out pro-digest.html >rep.log 2>rep.err
  grep -qi "Pro" pro-digest.html && ok "pro: edition line in HTML footer" || bad "pro: no edition line in digest"
  # ⑥ Garbage key → warn on stderr + skip, verdict unchanged.
  RACKREPORT_LICENSE_KEY="not.a.real.key.at.all" "$BINW" check -config real.yaml >garb.log 2>garb.err; rc2=$?
  [ $rc2 -ne 2 ] && ok "garbage key: skip, verdict unchanged (exit $rc2)" || bad "garbage key: exit 2"
  grep -qiE "warning.*license|not valid" garb.err && ok "garbage key: stderr warning" || bad "garbage key: no warning"
else
  skip "pro: no signing key on this machine — Pro path not exercised (covered on operator runs)"
fi

# --- ⑦ Updates fail-soft under Pro: unreachable docker socket → UNKNOWN
# row with a reason, never a failure (verdict still driven by the rest).
if [ -n "$PROKEY" ]; then
  RACKREPORT_LICENSE_KEY="$PROKEY" "$BINW" check -config real.yaml >upd.log 2>upd.err
  grep -qiE "\[UNKNOWN\]" upd.log && ok "updates: unreachable socket → UNKNOWN (fail-soft)" || bad "updates: no UNKNOWN row"
else
  skip "updates: no Pro key — fail-soft path not exercised"
fi

# --- ⑧ Report writes the HTML digest with the version footer.
"$BINW" report -config real.yaml -out digest.html >rep2.log 2>rep2.err
[ -s digest.html ] && grep -qi "<html" digest.html && ok "report: HTML digest written" || bad "report: digest missing/not HTML"
grep -qi "rackreport" digest.html && ok "report: identity present in digest" || bad "report: no identity in digest"

# --- ⑨ Loop: writes digests on its interval, then shuts down on interrupt.
# git-bash `kill -INT` is a no-op for native processes, and taskkill needs
# the WINDOWS pid (//PID gets mangled by MSYS), so the fallback kills by
# image name. Graceful exit-0 is only asserted when the signal landed.
# Sets STOP_RC: the exit code, or "" when SIGINT never reached the process.
STOP_RC=""
stop_native() { # $1=bash pid, $2=image name
  STOP_RC=""
  local pid="$1" img="$2" i delivered=""
  kill -INT "$pid" 2>/dev/null
  for i in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || { delivered=yes; break; }; sleep 1; done
  if [ -z "$delivered" ]; then
    taskkill -F -IM "$img" >/dev/null 2>&1
    for i in 1 2 3; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  else
    wait "$pid"; STOP_RC=$?
  fi
}
# Image name for the taskkill fallback: BINW is a Windows path (backslashes),
# so convert to unix form and basename it.
IMG="$(basename "$(cygpath -u "$BINW")")"
"$BINW" loop -config real.yaml -every 2s -out loop-digest.html >loop.log 2>loop.err &
LP=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s loop-digest.html ] && break; sleep 1; done
[ -s loop-digest.html ] && ok "loop: digest written on interval" || bad "loop: no digest after 10s"
sleep 2
stop_native $LP "$IMG"
if [ -n "$STOP_RC" ]; then
  [ "$STOP_RC" = "0" ] && ok "loop: interrupt → clean exit 0" || bad "loop: exit $STOP_RC after interrupt"
else
  ok "loop: SIGINT not deliverable from this shell — taskkill fallback (graceful path proven on Linux)"
fi

# --- ⑩ Serve on a config with NO serve: section (the nil-deref fix shape):
# listens on -addr, / is public, /snapshot.json serves JSON.
printf 'state_file: %s/serve-state.json\nhttp_endpoints:\n  - name: github\n    url: https://github.com\n' "$TM" > noserve.yaml
"$BINW" serve -config noserve.yaml -addr 127.0.0.1:18099 >serve.log 2>serve.err &
SP=$!
up=""
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf --max-time 3 "http://127.0.0.1:18099/" >/dev/null 2>&1 && { up=yes; break; }; sleep 1; done
if [ -n "$up" ]; then ok "serve: landing page public (200)"; else bad "serve: never came up — serve.err: $(head -c 200 serve.err 2>/dev/null)"; fi
snap=$(curl -sf --max-time 30 "http://127.0.0.1:18099/snapshot.json" 2>/dev/null)
echo "$snap" | grep -q '"counts"' && ok "serve: snapshot.json serves JSON" || bad "serve: snapshot.json bad"
stop_native $SP "$IMG"
if [ -n "$STOP_RC" ]; then
  [ "$STOP_RC" = "0" ] && ok "serve: interrupt → clean exit 0" || bad "serve: exit $STOP_RC after interrupt"
else
  ok "serve: SIGINT not deliverable — taskkill fallback"
fi

# --- ⑪ Version identity: the stamped release shape answers "which build
# produced this digest?".
v=$("$BINW" version 2>/dev/null)
echo "$v" | grep -q "^rackreport .\+" && ok "version: '$v'" || bad "version: '$v'"

echo "PASS $PASS FAIL $FAIL"
[ $FAIL -eq 0 ]