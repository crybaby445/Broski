# syntax=docker/dockerfile:1
FROM kalilinux/kali-rolling AS exploitdb
RUN apt-get update \
    && apt-get install -y --no-install-recommends exploitdb \
    && rm -rf /var/lib/apt/lists/*

FROM python:3.13-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    VIRTUAL_ENV=/opt/venv
RUN python -m venv "$VIRTUAL_ENV"
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

WORKDIR /build
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN pip install --upgrade pip \
    && pip install ".[postgres]"

FROM python:3.13-slim-bookworm AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends perl iptables iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=exploitdb /usr/share/exploitdb /usr/share/exploitdb
COPY --from=exploitdb /usr/bin/searchsploit /usr/bin/searchsploit
COPY --from=exploitdb /etc/searchsploit_rc /etc/searchsploit_rc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 broski \
    && useradd --uid 10001 --gid broski --create-home --home-dir /home/broski --shell /usr/sbin/nologin broski

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY config ./config
COPY skills ./skills
COPY wordlists ./wordlists
COPY alembic.ini ./
COPY alembic ./alembic
COPY scripts ./scripts
RUN mkdir -p /app/data && chown -R broski:broski /app

USER broski
EXPOSE 8000
CMD ["broski"]
