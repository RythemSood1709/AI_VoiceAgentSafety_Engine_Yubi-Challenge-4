.PHONY: install test run run-sample docker-build docker-run clean

install:
	python -m pip install --upgrade pip==24.2
	pip install -r requirements.txt
	pip install --no-deps -e .

test:
	PYTHONPATH=src pytest

run:
	PYTHONPATH=src pytest && PYTHONPATH=src python -m aegis_voice.cli --calls 100000 --seed 42 --output-dir reports

run-sample:
	PYTHONPATH=src python -m aegis_voice.cli --input sample_data/sample_calls.jsonl --output-dir reports

docker-build:
	docker build -t yubi-aegis-voice:latest .

docker-run: docker-build
	docker run --rm -v "$$(pwd)/reports:/app/reports" yubi-aegis-voice:latest

clean:
	rm -rf reports .pytest_cache src/*.egg-info