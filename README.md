# RackReport

**Zero-config daily health digest for your homelab.** HTTP endpoint probes, disk fill forecasts, and TLS certificate expiry — written as a single readable HTML file and delivered by ntfy, webhook, or email.

[![ci](https://github.com/Jon3Brain/rackreport/actions/workflows/ci.yml/badge.svg)](https://github.com/Jon3Brain/rackreport/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/github/license/Jon3Brain/rackreport)](LICENSE)

![RackReport digest](docs/screenshot.png)

No database. No agent. No JavaScript in the report. One static Go binary or one small container, pointed at a YAML file, that tells you — every day, in plain language — whether your rack is healthy.

## What it checks

| Check | What you get |
|---|---|
| **HTTP endpoints** | Up/down, latency, optional expected status code |
| **Disk fill forecast** | Usage per mount + linear projection: "at this rate, /mnt/tank is full in 23 days" |
| **TLS cert expiry** | Remote probe, warns at 30/14/7 days out (≤7 days is always critical) |
| **Backup freshness** *(Pro)* | File/dir mtime within `max_age`, or a custom command that must exit 0 |
| **Container updates** *(Pro)* | Running containers' image digests vs. the registry's latest for their tag |
| **Multi-site** *(Pro)* | Remote RackReport instances polled concurrently; each folds into your digest as one row — unreachable site is critical, stale snapshot is a warning |

Output is a **single-file HTML digest** (inline CSS, zero external assets — email it, archive it, open it from a USB stick) plus cron-friendly exit codes for Healthchecks.io-style dead-man switching.

## How this differs from the alternatives

Great tools exist in this space; they just answer different questions.

- **Uptime Kuma / Gatus / Statping-ng** — polling: *is service X up?* You go look at a dashboard. RackReport writes the answer down for you, daily, in one readable file.
- **Beszel / Netdata / Komodo** — metrics and dashboards you open. RackReport is the thing that comes to you.
- **Overlook / NextDash** — a fixed one-page overview that reads tools you *already* run (Gatus, Uptime Kuma, Prometheus, Beszel, Proxmox). Useful when that stack exists. RackReport needs nothing pre-installed: one YAML file, and it runs the checks itself.
- **Healthchecks.io** — dead-man switching for cron jobs. RackReport speaks that language via exit codes, and covers the rest.

**backup freshness** (fail-closed: a backup you cannot verify is a backup you do not have) and **disk fill forecasts** (*"at this rate, /mnt/tank is full in 23 days"*) are the two checks this digest owns outright. Dashboards like Overlook or Beszel *show* some of this content — if you go look at them. RackReport's difference is the shape: a zero-config written report that arrives to you, daily, and reports an unverifiable backup CRITICAL rather than rendering it as a row. If you already run the full monitoring stack and only want the daily written report, that's the gap.

## Roadmap

The core is MIT and stays that way. Paid Pro features in the works:

- ~~Backup freshness verification~~ — **shipped** (path or command targets, Pro-gated)
- ~~Container update aggregation~~ — **shipped** (Docker socket + registry digest comparison, Pro-gated)
- ~~Multi-site reporting~~ — **shipped end-to-end**: hub-side aggregation of
  remote snapshot endpoints (Pro-gated) + spoke-side `serve` publishing the
  snapshot, so it works out of the box

## Quick start

### Docker (recommended)

```bash
mkdir config
docker compose up -d          # uses docker-compose.yml in this repo (mounts ./config)
```

On first run the container finds no `rackreport.yaml` in `/config` and **writes the commented example there for you**, then produces a real digest instead of failing. Edit `config/rackreport.yaml` (services, mounts, backups) and the next report picks it up. Seeding never overwrites a config you have already edited.

The container runs as **uid 1000**, so the mounted folder must be writable by that uid. If the digest never appears:

```bash
chown 1000:1000 ./config
```

One-shot run instead of the scheduled loop:

```bash
docker run --rm -v ./config:/config \
  ghcr.io/jon3brain/rackreport check -config rackreport.yaml
```

Bare binary, no container: `rackreport check` seeds `rackreport.yaml` in the working directory the same way, or copy [`rackreport.example.yaml`](rackreport.example.yaml) yourself.

The container runs `rackreport loop` by default: a fresh digest every 24h (set `RACKREPORT_EVERY=6h` or pass `-every 6h`), graceful shutdown on `docker stop`, state persisted on the `/config` volume.

Image tags: `latest` = most recent release; **`edge`** = latest `main` build (rebuilt on every push that passes CI). Use `ghcr.io/jon3brain/rackreport:edge` to dogfood unreleased features.

### Serving a snapshot (spoke)

`rackreport serve` publishes THIS instance's snapshot JSON over HTTP, so a hub's `sites` section can poll it directly — multi-site works out of the box, no third-party producer needed:

```bash
./rackreport serve -config rackreport.yaml    # listens on :8090
curl http://localhost:8090/snapshot.json      # the snapshot, computed live
```

Every poll runs the checks fresh (never cached); concurrent polls queue behind one check run instead of stampeding it. Set `serve.token_env` to require `Authorization: Bearer <token>` on `/snapshot.json` (the landing page at `/` stays public — it carries no data). serve is NOT license-gated: a Community spoke publishes its smaller snapshot honestly; the multi-site feature is gated on the hub's license, where aggregation happens. Graceful shutdown on SIGINT/SIGTERM (Ctrl-C / `docker stop`).

### Bare binary

Download from [releases](https://github.com/Jon3Brain/rackreport/releases) (Linux amd64/arm64, Windows amd64), or build from source:

```bash
go build -o rackreport .
./rackreport report -config rackreport.yaml -out digest.html
```

### unRAID

Install from Community Apps once the template is approved, or add `unraid-template.xml` from this repo as a custom template in the meantime. Point the Appdata path at a folder containing your `rackreport.yaml`.

## Configuration

Everything lives in one YAML file — see [`rackreport.example.yaml`](rackreport.example.yaml) for a fully commented reference. Summary:

```yaml
state_file: rackreport-state.json   # disk-history persistence (auto-created)
digest_title: My Rack               # HTML header title

http_endpoints:                     # name, url, timeout, expected_status, insecure
tls_endpoints:                      # name, host[:port], warn_days, insecure
disks:                              # path, warn_days_to_full, warn_used_pct
backups:                            # Pro: name + path (max_age) or command
updates:                            # Pro: socket, all_running, containers
sites:                              # Pro: name + url of a remote snapshot endpoint
serve:                              # spoke mode: publish snapshot JSON (see Serving a snapshot)
  addr: :8090
  token_env: RR_SERVE_TOKEN         # optional Bearer token for /snapshot.json

notify:                             # all optional, all independent
  ntfy:   [{topic: my-topic, token_env: NTFY_TOKEN}]
  webhook: [{url: https://example.com/hook, headers: {X-Auth: "..."}}]
  email:  {smtp_host: ..., password_env: RR_SMTP_PASSWORD, to: [you@...]}
```

**Secrets never live in the YAML.** Tokens and passwords are referenced by env-var *name* (`token_env`, `password_env`) and read at delivery time. The container runs as a non-root user.

**Docker endpoint (updates check):** `socket:` config > `$DOCKER_HOST` > platform default — `/var/run/docker.sock` on Linux/Unraid, Docker Desktop's named pipe (`npipe:////./pipe/docker_engine`) on Windows, so update aggregation works out of the box on both.

**Self-signed TLS (`insecure: true`):** homelab services love self-signed certs (`CN=*.local`, no CA chain), and strict verification would call them CRITICAL "unknown authority". Add `insecure: true` to that `http_endpoints` / `tls_endpoints` / `sites` entry and RackReport skips certificate *trust* — probes still record status + latency, cert checks still track expiry (warn/critical windows intact), site fetches still fail closed.

## Delivery

`rackreport report` sends the digest through every configured channel. Channels are **independent** — a dead ntfy server never blocks the webhook — and delivery failures print a warning on stderr but **never change the exit code**, so your verdict stays clean for cron and monitoring integrations.

- **ntfy** — priority and tags auto-derive from the verdict (critical → urgent 🚨)
- **Webhook** — JSON payload: verdict, exit code, counts, per-check results
- **Email** — multipart text + HTML; STARTTLS / implicit TLS / local relay

## Licensing

RackReport is open core: the checks above stay free and open forever. A **Pro
license** unlocks backup freshness verification, container update aggregation,
and multi-site reporting. It is an offline-signed key — verification
is a local ed25519 signature check, no network call, no account required at
runtime. Without a valid Pro license, configured Pro checks are skipped
with a note in the digest (they never fail Community Edition runs).

```yaml
# rackreport.yaml
license_key_file: /mnt/user/appdata/rackreport/license.key
```

or the `RACKREPORT_LICENSE_KEY` environment variable (the file takes
precedence). Check status with `rackreport license` (exit 0 = valid or none
configured; exit 2 = configured but invalid/expired). The digest footer shows
the active edition.

Every release binary and `:edge` image also carries its build version —
`rackreport version` prints it and the digest footer shows it, so "which
build produced this digest?" always has an answer. Local unbumped builds
honestly report `dev`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All checks OK |
| 1 | Warnings or unknowns |
| 2 | Critical |
| 64 | Usage error (bad flags/config) |
| 65 | I/O error (state directory) |
| 73 | Could not write digest, or listen failed (`serve`) |

Pair with a cron scheduler or [Healthchecks.io](https://healthchecks.io) to get alerted when the reporter itself stops reporting.

## Development

```bash
go vet ./...
go test -count=1 ./...
go build -o rackreport .
bash scripts/smoke_container.sh   # needs a Docker daemon
```

Tests are hermetic — no network access required (delivery channels are tested against local fakes). The container smoke exercises the shipped image shape end to end: cold start on an empty `/config`, seed idempotence, the uid-1000 permission hint, and `loop` + SIGTERM shutdown.

For the full delivery path — the real binary posting to live ntfy/webhook/SMTP sinks (36 checks: verdict-derived ntfy priority/tags, custom webhook headers, all three TLS modes, channel isolation):

```bash
go build -o rackreport . && python scripts/smoke_delivery.py   # Windows: rackreport.exe
```

CI runs it on every push, so a delivery regression never reaches `main`.

## License

MIT — see [LICENSE](LICENSE). Pro features (backup verification, update aggregation, multi-site) will ship under a separate paid license once they exist; the core checks above stay free and open forever.
