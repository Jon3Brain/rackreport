# Changelog

All notable changes to this project are documented in this file.
Versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Added
- **`insecure: true` for self-signed LAN services:** HTTP probes, TLS cert
  checks, and multi-site fetches all verify certificates by default — and a
  homelab staple (`CN=*.local`, no CA chain) would report CRITICAL "unknown
  authority" against them. The flag skips certificate *trust* on that entry
  only: probes still record status + latency, cert checks still track expiry
  (warn/critical windows intact), site fetches still fail closed. Found by
  the 2026-12-26 trade-nas01 dogfood, where justin-portal's self-signed cert
  made its probe look "broken" from every vantage point. Covered by
  hermetic tests on all three paths (self-signed cert servers).
- **Windows named-pipe Docker endpoint:** the `updates` check's Docker
  endpoint now resolves config > `$DOCKER_HOST` > platform default — and on
  Windows the default is Docker Desktop's named pipe
  (`npipe:////./pipe/docker_engine`), so update aggregation works out of the
  box on Windows instead of demanding `tcp://localhost:2375`. The pipe dial
  uses overlapped I/O (a blocking pipe fd jams `http.Transport`'s concurrent
  write+read loops) and the npipe transport disables keep-alives (Docker
  Desktop's pipe proxy desyncs on a reused connection — live smoke
  2026-12-25). Covered by an end-to-end pipe round-trip test and
  endpoint-precedence tests.
- **First-run config seeding:** with no `rackreport.yaml` present, the
  default path is now seeded from the commented example — which is
  `go:embed`-ed into the binary, so it ships in the container image and the
  Windows/bare-metal binary too, not just the git repo. Closes the defect
  the 2026-12-23 Unraid dogfood found: an empty `/config` exited 64 with
  the hint "copy rackreport.example.yaml to rackreport.yaml", but the
  example was not in the image, so the stranger following the hint had
  nothing to copy and the container crash-looped. Seeding is deliberately
  narrow — only the default path (an explicit `-config` stays an honest
  error rather than hiding a typo), never clobbers an existing config (so
  the loop container can call it every report), and a write failure warns
  instead of panicking. Covered by 7 tests including an end-to-end
  empty-directory first run.
- **Build version identity:** `rackreport version` subcommand. Release
  binaries are stamped with their tag and the CI `:edge` image with
  `edge-<short-sha>` (`-X main.version` / the Dockerfile's `VERSION`
  build-arg), and the digest footer now carries the version that produced
  it — every support report has an answer. Local unbumped builds honestly
  report `dev`. Covered by tests (default, injected, footer).
- **Multi-site reporting (Pro):** `sites` config section — polls remote
  RackReport instances' snapshot JSON endpoints concurrently and folds each
  into this digest as one row (HTML, text summary, webhook payload). The
  snapshot contract is the webhook payload shape, so any producer works;
  the spoke-side `rackreport serve` command publishes the snapshot (below).
  Fail-closed status mapping: unreachable / non-200 / unparseable ⇒
  CRITICAL; otherwise the snapshot's counts decide; a snapshot older than
  `max_age` (default 26h) degrades to at least WARN ("stale" — broken
  reporting channel, not a confirmed-broken site). Per-site custom headers
  and timeouts. Gated behind a valid Pro license like backups/updates:
  Community Edition skips configured sites with a digest note. 13 hermetic
  tests (httptest snapshot servers, gating, verdict, rendering, webhook).
- **Snapshot server (`serve`):** spoke-side HTTP endpoint publishing THIS
  instance's snapshot JSON (`GET /snapshot.json`, webhook-payload shape), so
  multi-site works out of the box — no third-party producer needed. Every poll
  runs the checks live (never cached); concurrent polls serialize behind one
  check run instead of stampeding it. Optional Bearer-token auth via
  `serve.token_env` (the `/` landing page stays public — it carries no data).
  NOT license-gated: multi-site is gated on the hub's license, where
  aggregation happens. Graceful SIGINT/SIGTERM shutdown. 5 hermetic tests +
  real-binary smoke (spoke + Pro hub round-trip over HTTP).
- **Container update aggregation (Pro):** `updates` config section — for each
  watched running container (explicit list or `all_running`), compares the
  manifest digest of the image it runs against the latest digest the registry
  serves for its tag (Docker socket + registry HEAD, Bearer-token auth
  supported; Docker Hub / ghcr.io / local registries). Stale → WARN with the
  digest change; unreachable daemon, locally-built or digest-pinned images
  degrade to UNKNOWN with a reason — never a run failure. Gated behind a
  valid Pro license like backup checks. Results in the HTML digest, text
  summary and webhook payload.
- **Backup freshness checks (Pro):** `backups` config section — path mode
  (file/dir mtime within `max_age`, default 48h) or command mode (exit 0 =
  fresh, default timeout 5m). Missing targets, stale backups, failing
  commands and timeouts are all CRITICAL. Gated behind a valid Pro license:
  Community Edition skips configured checks with a digest note, verdict
  unaffected. Backups appear in the HTML digest, text summary and webhook
  payload.
- **License foundation (P3):** offline-signed ed25519 license keys
  (`RR1.<payload>.<signature>`), `rackreport license` status command,
  `license_key_file` config option + `RACKREPORT_LICENSE_KEY` env var,
  edition line in the digest footer. Operator tools: `rackreport keygen`
  (new signing keypair) and `rackreport issue` (mint one key). Verification
  is fully offline — no network, no Gumroad API at runtime.

### Fixed
- **State-save failures now name the fix:** the `could not save state` and
  `serve could not save state` warnings printed a bare "permission denied"
  — the last write paths without the `chown 1000:1000` hint the digest and
  config paths gained in the 2026-12-23 dogfood. Found re-running the
  2026-12-24 on-box SIGTERM test on a root-owned folder; regression-tested
  portably (a read-only `.tmp` trips the warning on both platforms).
- **Loop container shutdown is no longer a race with slow checks:** SIGTERM
  during an in-flight check now unwinds the probes (HTTP/TLS/registry/socket
  calls carry the caller's context) and exits 0 with a shutdown note — instead
  of the loop only reacting *between* reports, so a check slower than
  Docker's 10s stop grace ended in SIGKILL (exit 137, no message, digest
  possibly half-written). Found in the 2026-12-24 Unraid dogfood; covered by
  3 regression tests plus a new container smoke gate (`scripts/smoke_container.sh`,
  now wired into CI) that exercises the shipped image shape end to end.
- **`loop -every` / `serve -addr` are reachable from the CLI, and a denied
  Docker socket names the fix:** main()'s shared flagset pre-parse rejected
  the subcommands' own flags before runLoop/runServe saw them, so every
  `rackreport loop -every 6h` invocation died with usage + exit 64 — the
  2026-12-23 Unraid dogfood hit it (hermetic tests missed it because they
  call the runners directly). dispatch() now extracts the subcommand before
  the shared parse (3 stderr-asserted regression tests). The updates check's
  EACCES on docker.sock now names the `--group-add <gid>` fix instead of a
  bare errno. (`loop` shipped in 0.2.0, so the flag fix is user-facing;
  `serve` is new in 0.3.0.) (e6a0fa4)
- **Multi-site freshness tests no longer depend on the calendar:** the shared
  `okSnapshot` fixture hardcoded `generated_at: 2026-12-19T12:00:00Z`, so once
  wall-clock passed 26h past that literal the snapshot went stale and degraded
  OK→WARN — failing three tests (`TestRunAllSitesGating`,
  `TestFetchSiteHeaders`, `TestRunSiteChecksPreservesOrder`) on 2026-12-20 with
  no code change. The fixture is now `okSnapshotBody(now, age)`, deriving the
  timestamp from the test's own clock. Same class of bug as the platform-skipped
  timeout test: a test that passes for the wrong reason, or stops passing for no
  visible reason.
- **Backup command timeout is actually enforced:** `CheckBackup` blocked on
  `CombinedOutput()` until the whole command tree exited — `sh -c` forks a
  grandchild that keeps holding the stdout pipe open after the direct child
  is killed, so a 200ms timeout took 5s on Linux (CI red on four consecutive
  pushes). The command now runs on its own goroutine with the deadline
  enforced by `select`, and the kill takes the whole process group down
  (POSIX). The timeout test also runs on Windows now (portable `ping`-based
  slow command instead of a skip).
- **Data race in the backup timeout path** (found by the first `go test -race`
  pass, run in a container): the command goroutine's `CombinedOutput()` wrote
  `cmd.Process` while the timeout branch's `killProc` read it — a deadline
  firing mid-`Start` saw `Process == nil` and skipped the group kill. `Start`
  now runs on the caller's goroutine (happens-before the goroutine spawn);
  `Wait` stays on it. Race-clean ×3 on linux/amd64.
- **Stranger first-run break, found by running the README verbatim from a
  fresh clone:** the quick start said `mkdir rackreport-config` while
  `docker-compose.yml` mounts `./config` — Docker auto-created the empty dir,
  the binary never found its config, and the container crash-looped on first
  impression (shipped in 0.2.0). README now uses `config/` (matching compose
  and the Dockerfile's own example); a missing config names the fix instead of
  the raw syscall ("hint: copy rackreport.example.yaml to \<path\>, or mount a
  folder holding rackreport.yaml at /config"), regression-tested;
  `.gitignore` covers the quick-start `config/`; compose's stale `YOUR_ORG`
  placeholder now names the published image. (9333847, e1006ba)
- **Detail cells no longer hardcode red:** every detail cell rendered red
  regardless of row status — "up to date" printed red on OK rows. Detail text
  now follows the row's status (muted on OK), regression-tested. Found by
  rendering the refreshed screenshot. Never shipped tagged — introduced and
  fixed within the 0.3.0 cycle. (374e739)

## [0.2.0] - 2026-12-18

### Added
- Delivery channels, independent and fail-safe: **ntfy** push (verdict-derived
  priority/tags), **JSON webhook** (verdict, counts, per-check results), **SMTP
  email** (multipart text + HTML; STARTTLS / implicit TLS / local relay).
  Delivery failures warn on stderr and never change the exit code.
- `loop` subcommand for scheduled container operation: runs a report every
  interval (`-every` / `RACKREPORT_EVERY`, default 24h), graceful
  SIGTERM/SIGINT shutdown, bails immediately on persistent config errors.
- Docker packaging: multi-stage Dockerfile (static binary, alpine, non-root),
  docker-compose.yml, and an unRAID Community Apps template.

### Fixed
- Linux disk probe: `statfs` used a `Fragsize` field that does not exist in
  `x/sys/unix` on linux/amd64 — now uses `Bsize`. (P1 had only been compiled
  on Windows; caught by the first real Linux image build.)

## [0.1.0] - 2026-12-18

### Added
- Initial release: HTTP endpoint probes (up/down, latency, expected status),
  disk usage + linear fill forecast, TLS certificate expiry with
  configurable warn thresholds.
- Single-file HTML digest (inline CSS, no JavaScript, no external assets).
- `check` and `report` subcommands with cron-friendly exit codes
  (0 OK / 1 warning / 2 critical; 64/65/73 for usage and I/O errors).
- YAML configuration; disk free-space history persisted between runs for
  fill forecasting.
