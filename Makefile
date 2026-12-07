.PHONY: install test lint check serve docs docker

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check .
	ruff format --check .
	mypy qorgan

check:
	qorgan check -v

serve:
	qorgan serve --port 8000

docs:
	python scripts/gen_docs.py

docker:
	docker compose up --build
