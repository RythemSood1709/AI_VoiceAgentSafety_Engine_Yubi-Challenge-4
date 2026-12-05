FROM python:3.12.7-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

# Install strictly pinned dependencies
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy source, tests, and sample data
COPY src/ ./src/
COPY tests/ ./tests/
COPY sample_data/ ./sample_data/

# Non-root security hardening
RUN useradd --create-home --shell /bin/bash aegis && \
    mkdir -p /app/reports && \
    chown -R aegis:aegis /app

USER aegis

# Default one-command verification: run full invariant test suite + 100K daily call audit benchmark
CMD ["sh", "-c", "pytest && python -m aegis_voice.cli --calls 100000 --seed 42 --output-dir /app/reports"]