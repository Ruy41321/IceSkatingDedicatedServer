#!/bin/bash
# One-off after migration 0002: stores in the database the maps that are still only .map files in the
# game server's volume. Safe to repeat: maps that already have their grid are left alone.
#   ./import_map_files.sh        (extra "docker compose" options can follow, e.g. -f docker-compose.dev.yml)
set -euo pipefail
cd "$(dirname "$0")"
compose=(docker compose -f docker-compose.yml "$@")

"${compose[@]}" exec -T game_server sh -c '
  cd "$HOME/.local/share/godot/app_userdata/Ice Skating/maps"
  for file in *.map; do
    [ -f "$file" ] || continue
    awk -v name="${file%.map}" -v q="\047" "
      /^min_moves=/ { moves = substr(\$0, 11) + 0 }
      /^[MGTIEDB1-4]+\r?\$/ { sub(/\r\$/, \"\"); grid = grid (grid == \"\" ? \"\" : \"\\\\n\") \$0 }
      END { if (name ~ /^[a-z0-9_]+\$/ && moves > 0 && grid != \"\")
        printf \"UPDATE maps SET grid = E%s%s%s, min_moves = %d WHERE map_name = %s%s%s AND grid IS NULL;\n\", q, grid, q, moves, q, name, q }" "$file"
  done' |
"${compose[@]}" exec -T db sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
"${compose[@]}" exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT count(*) AS maps, count(grid) AS with_grid FROM maps"'
