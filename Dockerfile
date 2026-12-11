# syntax=docker/dockerfile:1.4
# ==============================================================================
# Stage 1: Build Native Rust Core (schemasense-core PyO3 ABI3 Wheel)
# ==============================================================================
FROM rust:1-slim-bookworm AS rust-builder
WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY constraints.txt ./
RUN python3 -m venv /opt/maturin && \
    /opt/maturin/bin/pip install --no-cache-dir --only-binary :all: -c constraints.txt maturin

COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

RUN /opt/maturin/bin/maturin build --release --manifest-path crates/schemasense_core/Cargo.toml --interpreter /opt/maturin/bin/python3 --out dist

# ==============================================================================
# Stage 2: Build Root Python Wheel (schemasense + packaged migrations)
# ==============================================================================
FROM python:3.15.3-slim-bookworm AS python-builder
WORKDIR /build

COPY constraints.txt ./
RUN pip install --no-cache-dir --only-binary :all: -c constraints.txt pip setuptools wheel

COPY pyproject.toml README.md ./
COPY schemasense ./schemasense

RUN pip wheel --no-cache-dir --no-deps --wheel-dir /build/dist .

# ==============================================================================
# Stage 3: Production Hardened Multi-Role Runtime Container
# ==============================================================================
FROM python:3.15.3-slim-bookworm AS runtime

LABEL maintainer="Katkam Koushik <koushikkatkam@gmail.com>" \
      org.opencontainers.image.title="SchemaSense 3.0" \
      org.opencontainers.image.description="AI-native database intelligence and schema governance platform" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/schemasense/.local/bin:${PATH}" \
    SCHEMASENSE_MODE="advanced"

# Install minimal runtime libraries (curl for container health probes, libpq for PostgreSQL)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged system user and group (UID/GID 10001) for container security hardening
RUN groupadd -g 10001 schemasense && \
    useradd -u 10001 -g schemasense -m -s /bin/bash schemasense

WORKDIR /app

# Copy constraints and built wheels from builder stages
COPY requirements.txt constraints.txt ./
COPY --from=rust-builder /build/dist/*.whl /tmp/rust-wheels/
COPY --from=python-builder /build/dist/*.whl /tmp/app-wheels/

# Install locked runtime + platform dependencies and prebuilt wheels cleanly
RUN pip install --no-cache-dir --only-binary :all: -c constraints.txt pip && \
    pip install --no-cache-dir --only-binary :all: -c constraints.txt -r requirements.txt && \
    pip install --no-cache-dir --only-binary :all: --no-deps /tmp/rust-wheels/*.whl && \
    APP_WHL=$(ls /tmp/app-wheels/schemasense-*.whl | head -n 1) && \
    pip install --no-cache-dir --only-binary :all: -c constraints.txt "${APP_WHL}[platform]" && \
    rm -rf /tmp/rust-wheels /tmp/app-wheels

# Copy required runtime entrypoint scripts/configurations as read-only root-owned assets
COPY --chmod=0444 app.py alembic.ini ./

# Switch to unprivileged runtime user
USER schemasense

# Expose FastAPI Gateway (8000) and Streamlit Console (8501)
EXPOSE 8000 8501

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health/live || curl -f http://localhost:8501/_stcore/health || exit 1

# Default entrypoint runs the FastAPI Gateway
CMD ["uvicorn", "schemasense.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
