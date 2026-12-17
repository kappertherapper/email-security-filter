## Docker container for SafeMail (email security filter) - CS&AI
#
# Build:
#   docker build -t safemail .
#
# Run (Ollama in its own container on the ollama-net network):
#   docker run -it --network ollama-net -p 127.0.0.1:5000:5000 \
#     -e OLLAMA_URL=http://ollama:11434 --name safemail safemail
#   Leave SAFEMAIL_ACCESS_KEY unset and the app prints a random key at start-up,
#   or pass your own with -e SAFEMAIL_ACCESS_KEY=...
#
# The final image has no shell and no Linux tools (no sh, bash, rm, cat, ls, apt, ...):
# only Python and the app. Debugging with "docker exec ... sh" is therefore not possible.
#
# TODO: pin the base image by digest
#   docker inspect --format "{{index .RepoDigests 0}}" python:3.12-slim-bookworm


# --- 1. builder: install the locked, hashed dependencies in a venv ----------------------------
FROM python:3.12-slim-bookworm AS builder

WORKDIR /app

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .

RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --upgrade pip && \
    pip install --require-hashes -r requirements.txt


# --- 2. stripper: remove shells, package managers and file tools ------------------------------
FROM python:3.12-slim-bookworm AS stripper

RUN groupadd --gid 1000 appgroup && \
    useradd --uid 1000 --gid appgroup --shell /bin/false --create-home appuser && \
    mkdir -p /tmp/safemail && chown 1000:1000 /tmp/safemail

RUN rm -rf \
    /var/lib/apt/lists/* \
    /var/cache/apt/* \
    /usr/share/doc/* \
    /usr/share/man/* \
    /usr/bin/apt* \
    /usr/bin/dpkg* \
    /usr/sbin/user* \
    /usr/sbin/group* \
    /bin/sh \
    /bin/bash \
    /bin/dash \
    /usr/bin/sh \
    /usr/bin/bash \
    /usr/bin/dash \
    /bin/rm \
    /bin/cp \
    /bin/mv \
    /bin/chmod \
    /bin/chown \
    /bin/ln \
    /bin/mkdir \
    /bin/rmdir \
    /bin/tar \
    /bin/gzip \
    /bin/cat \
    /bin/ls \
    /bin/ps \
    /bin/kill \
    /usr/bin/find \
    /usr/bin/xargs \
    /usr/bin/env \
    /usr/bin/perl*


# --- 3. runtime: an empty image with only the stripped file system + venv + app ---------------
FROM scratch AS runtime

COPY --from=stripper / /

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SAFEMAIL_HOST=0.0.0.0 \
    SAFEMAIL_STATE_DIR=/tmp/safemail

WORKDIR /app

COPY --from=builder --chown=1000:1000 /opt/venv /opt/venv

# Only what the app needs at runtime (no tests, no .env, no experiments).
COPY --chown=1000:1000 app/ app/
COPY --chown=1000:1000 frontend/web.py frontend/web.py
COPY --chown=1000:1000 frontend/static/ frontend/static/
COPY --chown=1000:1000 data/test_emails/ data/test_emails/

USER 1000:1000

EXPOSE 5000

CMD ["python", "/app/frontend/web.py"]
