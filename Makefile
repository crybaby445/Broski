.PHONY: install run worker test lint typecheck check migrate seed-demo lab-up lab-down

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
