.PHONY: install lint format test build check

install:
	uv sync --locked

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .
	uv run --locked mypy

format:
	uv run ruff format .
	uv run ruff check --fix .

test:
	uv run --locked pytest

build:
	uv build

check: lint test build
