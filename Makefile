.PHONY: install frontend test run demo docs docker up down
install:        ## Python dependencies
	pip install -r requirements.txt
frontend:       ## Build the dashboard bundle into tip/static (needs node + esbuild)
	cd frontend && npm install --no-audit --no-fund && ESBUILD=./node_modules/.bin/esbuild ./build.sh
test:
	PYTHONPATH=. python3 -m pytest -q
run:            ## Single node on SQLite, http://127.0.0.1:8000
	PYTHONPATH=. python3 -m tip serve
demo:           ## Sample data in ./data-demo (never for production)
	TIP_DATA_DIR=./data-demo PYTHONPATH=. python3 scripts/seed_demo.py && TIP_DATA_DIR=./data-demo PYTHONPATH=. python3 -m tip serve --no-collectors
docs:
	PYTHONPATH=. python3 scripts/gen_docs.py
docker:
	docker build -t tip:1.0.0 .
up:
	docker compose up -d --build
down:
	docker compose down
