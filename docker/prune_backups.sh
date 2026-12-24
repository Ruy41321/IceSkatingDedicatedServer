#!/bin/bash
# Deletes the database dumps in backups/ before they are older than 30 days: the limit stated in the privacy
# policy (public/privacy.html, point 6). Run every day by cron (DEPLOY.md, "Backup retention"), so that old
# dumps go even when no new one is made. Nothing but backups/*.dump is touched.
set -euo pipefail
cd "$(dirname "$0")/backups"
# +28 = at least 29 whole days old: a dump that just misses one daily run is still under 30 at the next
find . -maxdepth 1 -type f -name '*.dump' -mtime +28 -print -delete
