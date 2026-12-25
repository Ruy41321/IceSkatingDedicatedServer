#!/bin/bash
# Deletes the backups (database dumps and archives of the game server's volume, which hold its old logs) before
# they are older than 30 days: the limit stated in the privacy policy (public/privacy.html, point 6). Run every day
# by cron (DEPLOY.md, "Backup retention"), so that old backups go even when no new one is made. Nothing but
# backups/*.dump and backups/*.tgz is touched.
set -euo pipefail
cd "$(dirname "$0")/backups"
# +28 = at least 29 whole days old: a backup that just misses one daily run is still under 30 at the next
find . -maxdepth 1 -type f \( -name '*.dump' -o -name '*.tgz' \) -mtime +28 -print -delete
