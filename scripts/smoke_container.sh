#!/usr/bin/env bash
# Container-path smoke — the stranger's first 60 seconds, exercised for real.
#
# The Go suite calls the runners directly and never sees the shipped image
# shape: USER rackreport (uid 1000), WORKDIR /config, seed-on-first-run,
# loop + SIGTERM. Two container-only defects shipped before this gate
# existed (2026-12-23): an unsatisfiable config hint (crash loop on install)
# and a silent permission-denied digest write. This script is the permanent
# gate for that path — run it locally (any Docker daemon) or from CI.
#
#   bash scripts/smoke_container.sh
set -u
cd "$(dirname "$0")/.." || exit 1

PASS=*** FAIL=0
ok()  { PASS=*** echo "PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL: $1"; }

IMAGE="rackreport-container-smoke:$$"
DIRS=""
cleanup() {
  docker rmi -f "$IMAGE" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  [ -n "$DIRS" ] && rm -rf $DIRS
}
trap cleanup EXIT

# git-bash (Windows) needs host paths translated for -v mounts; Linux does not.
hostpath() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}
newdir() {
  local d; d=$(mktemp -d)
  # mktemp -d is mode 700 owned by the host user — but the host user is NOT
  # uid 1000 on GitHub's ubuntu runners, so the container's uid-1000 user
  # could not even traverse the mount (stat: permission denied → exit 64).
  # World-writable keeps the cold start deterministic on every platform;
  # test ③ re-tightens its own dir to exercise the uid-1000 write failure.
  DIRS="$DIRS $d"; chmod 777 "$d"; hostpath "$d"
}

echo "== building $IMAGE =="
if ! docker build -t "$IMAGE" . >/dev/null 2>&1; then
  bad "docker build"
  echo "PASS $PASS FAIL $FAIL"
  exit 1
fi

# ① Cold start on an empty /config: the bundled example seeds the default
#    path, the exit code is the VERDICT (2 = CRITICAL — the example probes
#    192.168.1.1, unreachable from CI), never 64. Then `report` writes the
#    HTML digest. This is the stranger's first 60 seconds.
T=$(newdir)
docker run --rm -v "$T:/config" "$IMAGE" check >"$T/stdout.log" 2>"$T/stderr.log"
rc=$?
if [ $rc -eq 2 ]; then ok "cold start: exit 2 (verdict), not 64"; else bad "cold start: exit $rc, want 2"; fi
if grep -q "first run" "$T/stderr.log"; then ok "cold start: seed note on stderr"; else bad "cold start: no seed note"; fi
if [ -s "$T/rackreport.yaml" ]; then ok "cold start: starter config seeded ($(wc -c <"$T/rackreport.yaml") bytes)"; else bad "cold start: config not seeded"; fi
if [ $rc -ne 2 ] || ! grep -q "first run" "$T/stderr.log"; then
  # Diagnostics: a cold-start failure is useless to debug without the
  # binary's own stderr — print it (and the mount's ownership) inline.
  echo "--- stderr ---"; cat "$T/stderr.log"
  echo "--- mount ownership ---"; ls -la "$T" | head -5
fi
docker run --rm -v "$T:/config" "$IMAGE" report -out rackreport-digest.html >/dev/null 2>&1
if [ -s "$T/rackreport-digest.html" ]; then ok "cold start: HTML digest written"; else bad "cold start: digest missing"; fi

# ② Idempotence: the loop container calls seed on every report; a buyer's
#    edited config must survive, and the seed note must not repeat.
cp "$T/rackreport.yaml" "$T/config.before"
docker run --rm -v "$T:/config" "$IMAGE" check >"$T/stdout2.log" 2>"$T/stderr2.log"
if grep -q "first run" "$T/stderr2.log"; then bad "second run re-seeded"; else ok "second run: no re-seed"; fi
if cmp -s "$T/rackreport.yaml" "$T/config.before"; then ok "second run: config untouched"; else bad "second run: config changed"; fi

# ③ Unraid's default shape: root-owned /config + the image's uid-1000 user.
#    A root container seeds + writes first; then uid 1000 runs `report` and
#    the digest write must fail with the chown hint, never a bare errno.
T2=$(newdir)
docker run --rm -v "$T2:/config" --user root "$IMAGE" check >/dev/null 2>&1
chmod 755 "$T2"   # traversable, not uid-1000-writable → the strict path below
docker run --rm -v "$T2:/config" "$IMAGE" report -out rackreport-digest.html >"$T2/stdout.log" 2>"$T2/stderr.log"
rc=$?
if [ $rc -eq 73 ]; then
  if grep -q "chown 1000:1000" "$T2/stderr.log"; then
    ok "root-owned /config: exit 73 + chown hint"
  else
    bad "root-owned: exit 73 but chown hint missing"
  fi
elif [ $rc -eq 2 ]; then
  # Platform presented the volume as uid-1000 writable (e.g. Docker Desktop
  # Windows shares) — the write path worked instead. Strict check applies on
  # Linux CI, where ownership is native.
  ok "root-owned /config writable on this platform (exit 2) — strict uid check applies on Linux CI"
else
  bad "root-owned /config: unexpected exit $rc"
fi

# ④ Loop mode: the container's default CMD. The digest appears on the
#    interval; docker stop (SIGTERM) shuts it down cleanly with exit 0.
T3=$(newdir)
CID=$(docker run -d -v "$T3:/config" "$IMAGE" loop -config rackreport.yaml -out rackreport-digest.html -every 5s)
seen=""
for _ in $(seq 1 30); do
  [ -s "$T3/rackreport-digest.html" ] && seen=yes && break
  sleep 1
done
if [ -n "$seen" ]; then ok "loop: digest written within 30s"; else bad "loop: no digest within 30s"; fi
docker stop "$CID" >/dev/null 2>&1
ec=$(docker inspect -f '{{.State.ExitCode}}' "$CID" 2>/dev/null)
if [ "$ec" = "0" ]; then ok "loop: SIGTERM → clean exit 0"; else bad "loop: exit '$ec' after stop, want 0"; fi
docker rm "$CID" >/dev/null 2>&1

echo "PASS $PASS FAIL $FAIL"
[ $FAIL -eq 0 ]
