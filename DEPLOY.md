# Deploying the Ice Skating backend

How the backend runs on the VPS, as deployed on **2026-11-08**, and how to update it. Every command
below was run during that deployment.

| Tag | Where |
| --- | --- |
| `[local]` | Your PC, in **Git Bash**, from the root of this repository |
| `[vps]` | On the server: `ssh iceskating-vps` (user `deploy`, in the `docker` group) |

## What runs where

```
Internet ── 443 ──► Caddy (host, systemd) ── /etc/caddy/sites/iceskating.caddy
                     │  https://iceskating.luigipennisi.dev/*    ─► 127.0.0.1:8090 ─► api:3000  (public listener)
                     │  wss://iceskating.luigipennisi.dev/ws     ─► 127.0.0.1:8091 ─► game_server:7001
                     ▼
   /opt/iceskating (compose project "iceskating", network "backend")
     db           postgres:17-alpine   no host port            256 MB limit
     api          Node 22              3000 public, 3001 internal (never published)   256 MB
     game_server  Godot 4.5.1 headless ─► http://internal-api:3001/api/v1/ + X-Internal-Token   512 MB
```

- The VPS is shared with the Game Launcher stack, the ServiceRegistry and other sites: only touch
  the `iceskating` containers, `/opt/iceskating` and `/etc/caddy/sites/iceskating.caddy`.
- Real footprint after start: ~95 MB RAM for the three containers.
- Clients find the backend through the ServiceRegistry record `ice-skating-api` / `production`,
  `baseUrl = https://iceskating.luigipennisi.dev/api/v1/` (trailing slash mandatory). Moving the
  backend to another host = update that record in the registry panel (`http://localhost:9091`
  through an SSH tunnel), no new game build.

## First deployment

### 1. Copy the stack `[local]`

The VPS gets the committed `docker/` tree (no git checkout there). `core.autocrlf=false` matters:
without it `git archive` writes Windows line endings and the shell script and `.env` break.

```bash
git -c core.autocrlf=false archive --format=tar HEAD:docker | ssh iceskating-vps 'tar -x -C /opt/iceskating'
```

The game server is not in git: build it and send it too.

```bash
./build_server.sh
tar -c -C docker/game_server/build IceSkating.x86_64 VERSION | ssh iceskating-vps 'mkdir -p /opt/iceskating/game_server/build && tar -x -C /opt/iceskating/game_server/build'
```

### 2. Secrets `[vps]`

Generated on the server, never printed (hex: no `$` for compose to interpolate):

```bash
cd /opt/iceskating && umask 077 && sed -e "s|^NODE_ENV=.*|NODE_ENV=production|" -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 32)|" -e "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 48)|" -e "s|^INTERNAL_API_SECRET=.*|INTERNAL_API_SECRET=$(openssl rand -hex 48)|" .env.example > .env
```

The SMTP password is written by the mailbox owner only, from their own terminal (it asks without
echoing and stores it single-quoted, so compose takes it literally; it must not contain `'`):

```bash
ssh -t iceskating-vps 'read -rsp "SMTP password: " p; echo; sed -i "/^SMTP_PASSWORD=/d" /opt/iceskating/.env && printf "SMTP_PASSWORD=\x27%s\x27\n" "$p" >> /opt/iceskating/.env && echo OK; unset p'
```

Check without showing secrets:

```bash
awk -F= '/^(POSTGRES_PASSWORD|JWT_SECRET|INTERNAL_API_SECRET|SMTP_PASSWORD)=/{print $1, length($2)}' /opt/iceskating/.env
```

**Expected:** 64, 96, 96 and the password length + 2 (quotes).

### 3. Test the mail relay `[vps]`

Port 465 outbound and the credentials, as the API will use them, without sending anything:

```bash
cd /opt/iceskating && python3 -c "
import smtplib
env = dict(l.strip().split('=', 1) for l in open('.env') if '=' in l and not l.startswith('#'))
s = smtplib.SMTP_SSL(env['SMTP_HOST'], int(env['SMTP_PORT']), timeout=20)
s.login(env['SMTP_USERNAME'], env['SMTP_PASSWORD'].strip(\"'\")); s.quit(); print('SMTP login OK')"
```

### 4. Build and start `[vps]`

Always name the compose file: `docker-compose.dev.yml` (Mailpit, relaxed limits, published DB) must
never be used here. `make up` does the same.

```bash
cd /opt/iceskating && docker compose -f docker-compose.yml up -d --build
docker compose -f docker-compose.yml ps
curl -s 127.0.0.1:8090/api/v1/health
```

**Expected:** `db` and `api` healthy, `game_server` up, `{"status":"ok",...}`. The API applies
pending SQL migrations (`api/migrations/NNNN_*.sql`) at start. If the configuration is unsafe or
incomplete (short secrets, `http` link base in production, missing SMTP settings, `MAIL_TRANSPORT=log`
in production) the API refuses to start and its log names the variable.

### 5. Caddy `[vps]`

The main `/etc/caddy/Caddyfile` ends with `import sites/*`. The sudo rights of `deploy` cover
exactly these three commands:

```bash
sudo tee /etc/caddy/sites/iceskating.caddy >/dev/null <<'EOF'
# Ice Skating backend (stack in /opt/iceskating). TLS by this host Caddy.
iceskating.luigipennisi.dev {
	# Game server WebSocket: wss://iceskating.luigipennisi.dev/ws
	handle /ws {
		reverse_proxy 127.0.0.1:8091
	}

	# API (https://iceskating.luigipennisi.dev/api/v1/), the email-link pages, /privacy and /eula
	handle {
		encode zstd gzip
		reverse_proxy 127.0.0.1:8090
	}
}
EOF
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

Caddy obtains the Let's Encrypt certificate on the first request. The API trusts
`X-Forwarded-For` only from `TRUSTED_PROXIES` (loopback and the Docker ranges, which is where the
host's Caddy reaches the published port from), so rate limits see the real client address.

### 6. Verify `[local]`

```bash
curl -s https://iceskating.luigipennisi.dev/api/v1/health
curl -s -o /dev/null -w "%{http_code}\n" https://iceskating.luigipennisi.dev/privacy   # 200, and the same for /eula
curl -s -o /dev/null -w "%{http_code}\n" -X POST https://iceskating.luigipennisi.dev/api/v1/maps/new   # 404: internal routes are not public
```

End to end with the real game client (headless, from the IceSkating repo, with a verified account):

```bash
ICE_TEST_LOGIN=<user> ICE_TEST_PASSWORD=<password> "C:\Program Files\Godot_v4.5.1\Godot_v4.5.1-stable_win64_console.exe" --headless --path srcs --script res://tests/integration/run_account_flow.gd -- --api=registry
```

**Expected:** `ACCOUNT FLOW PASSED` (registry lookup, login, refresh, auto-login, game server
authentication over `wss://…/ws`, a solo Career match started on the game server). Add
`--delete-account` only for a throwaway account: it is deleted at the end.

If online matches hang on "Connecting…" while authentication works, the game server was built from
other sources than the clients: its log shows "The rpc node checksum failed". Export the server from
the clients' commit and redeploy (below).

## Updating

One command, from Git Bash in this repository, for changes to the API, the compose file or the game server:

```bash
./deploy.sh
```

It builds the game server from the commit checked out in `../IceSkating` (another checkout can be given as argument),
backs up the database, sends the committed `docker/` tree and the build, restarts what changed and checks API and
game server from outside. It stops before touching anything if there are uncommitted changes or somebody is playing
(`--now` goes on anyway: the players are disconnected). Check first that no heavy Unreal/Godot job runs on the PC.

- The built server (`docker/game_server/build/`) is **not in git**: `build_server.sh` makes it, on the development PC,
  where Godot and its export templates already are. `/opt/iceskating/game_server/build/VERSION` on the VPS tells which
  commit of the game is running.
- Redeploy with every client release that changes the RPCs.
- `tar -x` overwrites files but never deletes: remove files dropped from the repo by hand. `.env` is not sent and is
  never touched. Schema changes = a new migration file; never edit one that is already applied.

The privacy policy describes this setup: Caddy without an access log, how long logs and backups last, the providers
used. Check it before changing any of them, and set the date of a new version to the day it goes online.

**Going back** to the version before the last deploy (its images are kept as `:previous`):

```bash
ssh iceskating-vps 'cd /opt/iceskating && for i in iceskating-api iceskating-game-server; do docker tag $i:previous $i:local; done && docker compose -f docker-compose.yml up -d --no-build'
```

If the deploy applied a migration, check that the old API works with the new schema, or restore the backup too.

If the new server changes its command-line arguments, update `game_server/start_server.sh`
(arguments are currently read by position: `--server --websocket-port=N --max-players=N`).

## Operations `[vps]`, in `/opt/iceskating`

`make` is not installed on the VPS: run the command behind each target (see `Makefile`), for example
`docker compose -f docker-compose.yml ps` for the status and, for a backup:

```bash
docker compose -f docker-compose.yml exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > backups/iceskating_$(date +%Y%m%d_%H%M%S).dump
```

The first build after a base image update can take several minutes in `apt-get`: do not interrupt it, the old
containers keep running until the new ones are ready.

| Task | Command |
| --- | --- |
| Status / logs | `make status`, `make logs-api`, `make logs-server` |
| SQL shell | `make db-shell` |
| Backup (custom-format dump in `backups/`) | `make backup` |
| Restore | `make restore BACKUP_FILE=backups/<file>.dump` |
| Restart everything | `make restart` |

Generated maps are in the database (column `maps.grid`), so its backup is complete. The `iceskating_game_data`
volume only holds settings and the map files from before migration 0002. **Once**, right after the deploy
that applies that migration, run `bash import_map_files.sh` to copy those files into the database: until then
the old maps are not handed out (new ones are generated).

### Backup retention

Backups are kept for **30 days at most**, as the privacy policy states. `prune_backups.sh` deletes the older
`backups/*.dump` and `backups/*.tgz` (archives of the game server's volume) and nothing else; the cron of `deploy` runs it every day, also when no new backup is made.
**Once**, after the deploy that brings the script to `/opt/iceskating` (it can be repeated: the entry is replaced):

```bash
bash /opt/iceskating/prune_backups.sh && (crontab -l 2>/dev/null | grep -v prune_backups.sh; echo '17 4 * * * bash /opt/iceskating/prune_backups.sh 2>&1 | logger -t iceskating-backups') | crontab - && crontab -l
```

**Expected:** the names of the backups deleted now, if any, then the `17 4 * * *` line. Later runs are in
`journalctl -t iceskating-backups`. Backups copied elsewhere (another folder, a PC) must be deleted by hand within the same term.

### Logs

Container logs are rotated by Docker (3 × 10 MB per container): a limit by size, not by days. The game server writes no
other log. The system logs of the host, where Caddy writes its errors with the visitor's IP address, last 30 days at
most, as the privacy policy states: `/etc/systemd/journald.conf.d/retention.conf` (`MaxRetentionSec=29day`,
`MaxFileSec=1day`) and `/etc/logrotate.d/rsyslog` (3 weekly rotations). They are shared with the other sites of the VPS.

### Mailbox

The privacy policy promises to delete the messages of the users within 12 months of the last reply: by hand, in the
mailbox iceskating@luigipennisi.dev.

## Development

```bash
cd docker && cp .env.example .env    # set NODE_ENV=development, PUBLIC_BASE_URL=http://localhost:8090, any 32+ char secrets
../build_server.sh                   # once, and after changes to the game: the server is not in git
make dev-up                          # API :8090, game server :8091, Mailpit UI :8025, internal API :8092, DB :5432 (loopback)
make test                            # API tests: register -> Mailpit -> verify -> login -> refresh -> reset, internal routes
```

From Godot use `127.0.0.1` rather than `localhost` (Godot may resolve `localhost` to IPv6, the
ports are published on IPv4 loopback only).
