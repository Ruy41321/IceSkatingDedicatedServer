# Ice Skating — backend

Docker stack for Ice Skating's online modes: accounts, leaderboards and the authoritative game
server. Live at `https://iceskating.luigipennisi.dev` (clients find it through the ServiceRegistry
record `ice-skating-api`). Deployment and operations: **[DEPLOY.md](DEPLOY.md)**.

```
docker/
├── docker-compose.yml       production: db, api, game_server (TLS by the host's Caddy)
├── docker-compose.dev.yml   development overlay: Mailpit, relaxed limits, published DB/internal API
├── .env.example             configuration (copy to .env)
├── Makefile                 up/down/logs/backup/restore, dev-up, test
├── prune_backups.sh         daily cron on the VPS: database backups last 30 days at most
├── api/                     Node 22 API (Express 5, pg, argon2, nodemailer)
│   ├── src/                 server.js (two listeners), auth.js, game.js, mailer.js, config.js, db.js
│   ├── migrations/          versioned SQL migrations, applied at start
│   ├── public/              landing pages of the email links, privacy policy and EULA
│   └── test/                end-to-end API tests (node --test) against the dev stack
└── game_server/             headless Godot 4.5.1 server image (built by build_server.sh, not in git)
```

## Services

| Service | Image | Host port | Role |
|---|---|---|---|
| `db` | `postgres:17-alpine` | none | Accounts, sessions, maps, completions |
| `api` | `iceskating-api:local` | `127.0.0.1:8090` → 3000 | Public listener (behind Caddy): accounts, leaderboards, link pages. Internal listener 3001, Docker network only, requires `X-Internal-Token` |
| `game_server` | `iceskating-game-server:local` | `127.0.0.1:8091` → 7001 | WebSocket game server (`wss://…/ws` through Caddy); talks to `http://internal-api:3001/api/v1/` |

## Accounts

Username + email + password; the email must be confirmed through an emailed link before the first
login; password reset by email; Argon2id hashes; 15-minute access tokens (JWT) and rotating refresh
tokens with reuse detection; only SHA-256 of tokens stored. Details of every route and rule are in
the game repository, `Documentation/06_Backend.md`.

## Privacy policy and EULA

`/privacy` and `/eula`, in Italian (prevailing) and English: `docker/api/public/privacy.html` and `eula.html`. Every
account needs their acceptance; its version and time are stored in `users`. When a text changes, update version and date
in both languages, `data-version` in both pages and `TERMS_VERSION` in `docker/api/src/auth.js`.

## Development

```bash
cd docker && cp .env.example .env   # NODE_ENV=development, PUBLIC_BASE_URL=http://localhost:8090, 32+ char secrets
make dev-up                         # Mailpit UI on http://localhost:8025
make test
```
