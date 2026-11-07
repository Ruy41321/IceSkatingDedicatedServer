# 🐳 Docker Environment - Ice Skating Server

This directory contains the complete Docker environment for running the Ice Skating game's multiplayer infrastructure. The setup includes the dedicated game server, database, and API services required for online gameplay.

## 📋 Prerequisites

- Docker and Docker Compose installed
- **Important**: A compatible dedicated server build of the game exported to `docker/game_server/build/`

## 🏗️ Architecture Overview

The Docker environment consists of:

- **🎮 Game Server**: Headless Godot instance running the dedicated server
- **🗄️ MariaDB Database**: Stores user data, leaderboards, and game statistics  
- **🌐 Public API**: Handles client authentication and public game data
- **🔒 Private API**: Internal API for server-to-database communication
- **🔐 TLS proxy (Caddy)**: The only public entry point: HTTPS for the public API, WSS for the game server
- **📊 PHPMyAdmin**: Database management interface (development only, not started by default)

## ⚙️ Setup Instructions

### 1. Export Dedicated Server Build (If you did any changes)

**Critical Step**: Before running the Docker environment, you must export a dedicated server build from Godot:

1. Open the project in Godot 4.5
2. Go to `Project > Export`
3. Select the "Dedicated Server" export preset
4. Export the build to: `docker/game_server/build/`
5. Ensure the executable is named appropriately for your platform

```bash
# Expected structure after export:
docker/
└── game_server/
    └── build/
        └── game_server.x86_64  # Linux build
        # or
        └── game_server.exe     # Windows build
```

### 2. Environment Configuration

Copy and configure the environment file:

```bash
cp .env.example .env  # If available
# Edit .env with your specific configurations
```

Set `PUBLIC_DOMAIN` to the server domain (see [TLS](#-tls-https--wss)).

### 3. Start the Environment

```bash
# Start all services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

## 🔧 Service Details

### TLS proxy (Caddy)
- **Ports**: 80 (ACME challenge, redirect) and 443 (public)
- **Routes**: `wss://<PUBLIC_DOMAIN>/ws` → game server, `https://<PUBLIC_DOMAIN>/...` → public API
- **Config**: `docker/proxy/Caddyfile`

### Game Server
- **Port**: 7001, published on `127.0.0.1` only (clients connect through the proxy)
- **Type**: Headless Godot dedicated server
- **Function**: Authoritative multiplayer game logic

### MariaDB Database
- **Port**: 3306 (internal)
- **Database**: gamedb
- **Function**: Persistent storage for users and leaderboards

### Public API
- **Port**: 3000, published on `127.0.0.1` only (clients connect through the proxy)
- **Function**: Client authentication and public data access
- **Rate limits** (per client IP): 100 requests / 15 min overall, 10 failed logins / 15 min, 5 registrations / hour

### Private API  
- **Port**: 3001 (internal Docker network only, no rate limit: every request comes from the game server)
- **Function**: Server-side database operations

### PHPMyAdmin (Development)
- **Port**: 8080, bound to `127.0.0.1` only; started only with `make dev-tools` (compose profile `dev`)
- **Login**: with the DB credentials (no automatic login)
- **Remote server**: use an SSH tunnel: `ssh -L 8080:127.0.0.1:8080 <user>@<host>`, then open http://localhost:8080
- **Function**: Database administration interface

## 🛠️ Development Commands

```bash
# Build services
make build

# Start development environment
make dev

# View service logs
make logs

# Reset database
make reset-db

# Clean everything
make clean
```

## 🔒 TLS (https / wss)

All client traffic goes through Caddy, which terminates TLS and gets its certificate automatically:

1. Point the domain to the server with a DNS `A` record (production:
   `iceskating.luigipennisi.dev`). Let's Encrypt does not issue certificates for `*.amazonaws.com`
   EC2 hostnames.
2. Open ports **80** and **443** (TCP, plus 443/UDP for HTTP/3) in the firewall / AWS security
   group, and close the old public ports 3000, 7001 and 8080.
3. Set `PUBLIC_DOMAIN=<your domain>` in `.env` and run `make up`. Caddy obtains and renews a
   Let's Encrypt certificate (check with `make logs-proxy`).
4. Clients do not hard-code the domain: they read the API base URL from the service registry
   (`https://registry.luigipennisi.dev`, record `ice-skating-api`, currently
   `https://iceskating.luigipennisi.dev/api/v1/`) and connect to `wss://<same host>/ws`. To move the
   backend, update that record: no new client build is needed.

All API endpoints are versioned under `/api/v1/` (e.g. `/api/v1/auth/login`, `/api/v1/health`).

With `PUBLIC_DOMAIN=localhost` Caddy uses its own local CA (development only: game clients do not
trust it). For local development without the backend use `LevelManager.use_local_server`
(`ws://localhost:7001`, no TLS).

## 🚀 Production Deployment

For production deployment:

1. Ensure proper environment variables are set (passwords, `JWT_SECRET`, `PUBLIC_DOMAIN`)
2. Do not start the `dev` profile (phpMyAdmin)
3. Configure TLS as described above
4. Set up monitoring and logging
5. Configure firewall rules (only 80 and 443 public)

## 🔍 Troubleshooting

### Game Server Won't Start

- If you encounter an error relative the start_server.sh file you probably have to change the EOF of the file
- Verify the dedicated server build exists in `docker/game_server/build/`
- Check the executable has proper permissions
- Review game server logs: `docker-compose logs game_server`

### Database Connection Issues
- Ensure MariaDB is fully initialized: `docker-compose logs mariadb`
- Check network connectivity between services
- Verify environment variables are correctly set

### API Services Not Responding
- Check if all services are running: `docker-compose ps`
- Verify port configurations match your setup
- Review API logs for specific error messages

## 📁 Directory Structure

```
docker/
├── README.md                    # This file
├── docker-compose.yml           # Main orchestration file
├── proxy/Caddyfile              # TLS reverse proxy configuration
├── Makefile                     # Development commands
├── .env                         # Environment variables
├── game_server/
│   ├── build/                   # ⚠️  Export dedicated server here
│   ├── Dockerfile.gameserver    # Game server container
│   └── start_server.sh          # Server startup script
├── api_public/
│   ├── Dockerfile               # Public API container
│   ├── package.json             # Node.js dependencies
│   └── server.js                # Public API implementation
├── api_private/
│   ├── Dockerfile               # Private API container  
│   ├── package.json             # Node.js dependencies
│   └── server.js                # Private API implementation
└── sql/
    └── init.sql                 # Database initialization
```

## 🔐 Security Notes

- Change default passwords in production
- Use environment variables for sensitive data
- Restrict network access to internal APIs
- Regular security updates for all components

---

*This Docker environment provides a complete multiplayer infrastructure for Ice Skating, enabling global online gameplay with proper authentication and leaderboard functionality.*