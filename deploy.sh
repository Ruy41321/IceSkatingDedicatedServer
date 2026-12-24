#!/bin/bash
# Updates production: builds the game server, backs up, sends the committed docker/ tree and the build, restarts
# what changed and checks the result. Git Bash on the development PC; see DEPLOY.md, "Updating".
#   ./deploy.sh [--now] [game checkout]    --now: also while somebody is playing (they are disconnected)
set -euo pipefail
cd "$(dirname "$0")"
host=iceskating-vps
url=https://iceskating.luigipennisi.dev
now=false
if [ "${1:-}" = "--now" ]; then now=true; shift; fi
vps() { ssh -o BatchMode=yes -o ServerAliveInterval=15 "$host" "set -euo pipefail; cd /opt/iceskating; $1"; }

if [ -n "$(git status --porcelain -- docker)" ]; then
  echo "docker/ has changes that are not committed: commit them first." >&2
  exit 1
fi
players="$(vps "ss -Htn state established '( sport = :8091 )' | wc -l")"
if [ "$players" -gt 0 ] && ! $now; then
  echo "$players connections to the game server: somebody is playing. Try later, or use --now." >&2
  exit 1
fi

./build_server.sh "$@"

echo "Backup and images of the running version ..."
vps '
  umask 077
  stamp=$(date +%Y%m%d_%H%M%S)
  docker compose -f docker-compose.yml exec -T db sh -c "pg_dump -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -Fc" > backups/iceskating_$stamp.dump
  docker compose -f docker-compose.yml exec -T db pg_restore -l < backups/iceskating_$stamp.dump > /dev/null
  for image in iceskating-api iceskating-game-server; do docker tag $image:local $image:previous; done
  echo "backups/iceskating_$stamp.dump"'

echo "Sending and starting ..."
git -c core.autocrlf=false archive --format=tar HEAD:docker | ssh -o BatchMode=yes "$host" 'tar -x -C /opt/iceskating'
tar -c -C docker/game_server/build IceSkating.x86_64 VERSION | ssh -o BatchMode=yes "$host" 'mkdir -p /opt/iceskating/game_server/build && tar -x -C /opt/iceskating/game_server/build'
vps 'docker compose -f docker-compose.yml up -d --build --wait 2>&1 | tail -5'

echo "Checking ..."
sleep 5
vps 'docker compose -f docker-compose.yml ps --format "{{.Name}} {{.Status}}"
  docker compose -f docker-compose.yml logs --tail 200 game_server | grep "server started on port" > /dev/null || { echo "The game server did not start" >&2; exit 1; }'
curl -fsS "$url/api/v1/health"; echo
code="$(curl -s -o /dev/null -w '%{http_code}' --http1.1 --max-time 5 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: MTIzNDU2Nzg5MDEyMzQ1Ng==' "$url/ws" || true)"
if [ "$code" != 101 ]; then
  echo "The game server does not answer on $url/ws ($code)" >&2
  exit 1
fi
echo "Deployed: backend $(git rev-parse --short HEAD), game $(cat docker/game_server/build/VERSION)"
