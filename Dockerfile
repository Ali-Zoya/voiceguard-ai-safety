FROM python:3.12.16-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install minimal system dependencies for psycopg/build & healthchecks
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy and install pinned Python dependencies first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir pip==26.3 && pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY pyproject.toml alembic.ini ./
COPY src ./src
COPY tests ./tests

# Create non-root user for production hygiene
RUN useradd --create-home --shell /bin/bash voiceguard && \
    chown -R voiceguard:voiceguard /app
USER voiceguard

EXPOSE 8000

CMD ["uvicorn", "voiceguard.main:app", "--host", "0.0.0.0", "--port", "8000"]
