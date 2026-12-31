.PHONY: install run worker test lint typecheck check migrate seed-demo lab-up lab-down \
	postgres-up postgres-down test-postgres

TEST_POSTGRES_URL ?= postgresql+psycopg://broski:broski@127.0.0.1:55432/broski_test

install:
	uv sync --extra dev

run:
	uv run broski

worker:
	uv run broski --worker

test:
	uv run pytest

lint:
	uv run ruff check .

typecheck:
	uv run mypy

check: lint typecheck test

migrate:
	uv run alembic upgrade head

seed-demo:
	uv run python scripts/seed_demo.py

lab-up:
	docker compose -f compose.lab.yml up -d

lab-down:
	docker compose -f compose.lab.yml down

postgres-up:
	docker compose -f compose.postgres.yml up -d --wait

postgres-down:
	docker compose -f compose.postgres.yml down

test-postgres:
	BROSKI_TEST_POSTGRES_URL="$(TEST_POSTGRES_URL)" uv run pytest -m postgres

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f api worker
