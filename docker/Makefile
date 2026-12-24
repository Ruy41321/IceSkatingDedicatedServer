# Ice Skating backend. Production targets always name the compose file explicitly, so the
# development overlay (docker-compose.dev.yml: Mailpit, relaxed limits) can never slip in.
.PHONY: help up down build restart status logs logs-api logs-server db-shell backup restore \
        dev-up dev-down dev-logs test

PROD = docker compose -f docker-compose.yml
DEV  = docker compose -f docker-compose.yml -f docker-compose.dev.yml
DB_USER ?= iceskating
DB_NAME ?= iceskating

help:
	@echo "Production: up down build restart status logs logs-api logs-server db-shell backup restore"
	@echo "Development: dev-up dev-down dev-logs test (API tests against the dev stack + Mailpit)"

up:
	$(PROD) up -d --build

down:
	$(PROD) down

build:
	$(PROD) build

restart:
	$(PROD) up -d --build --force-recreate

status:
	$(PROD) ps

logs:
	$(PROD) logs -f --tail=200

logs-api:
	$(PROD) logs -f --tail=200 api

logs-server:
	$(PROD) logs -f --tail=200 game_server

db-shell:
	$(PROD) exec db psql -U $(DB_USER) -d $(DB_NAME)

# Compressed logical backup in ./backups (custom format, restorable with "make restore").
backup:
	mkdir -p backups
	$(PROD) exec -T db pg_dump -U $(DB_USER) -d $(DB_NAME) -Fc > backups/iceskating_$$(date +%Y%m%d_%H%M%S).dump
	@ls -lh backups | tail -1

# Usage: make restore BACKUP_FILE=backups/iceskating_YYYYmmdd_HHMMSS.dump
restore:
	@test -n "$(BACKUP_FILE)" || (echo "Set BACKUP_FILE=backups/<file>.dump" && exit 1)
	$(PROD) exec -T db pg_restore -U $(DB_USER) -d $(DB_NAME) --clean --if-exists < $(BACKUP_FILE)

dev-up:
	$(DEV) up -d --build

dev-down:
	$(DEV) down

dev-logs:
	$(DEV) logs -f --tail=200

# Needs the dev stack running ("make dev-up") and Node 22+ on the host.
test:
	cd api && npm ci --no-audit --no-fund && \
	INTERNAL_API_SECRET=$$(grep '^INTERNAL_API_SECRET=' ../.env | cut -d= -f2-) \
	POSTGRES_PASSWORD=$$(grep '^POSTGRES_PASSWORD=' ../.env | cut -d= -f2-) npm test
