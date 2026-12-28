# TeleScope (controllocked/TeleScope, Apache-2.0) ships no Dockerfile or image.
# This builds it from the pinned git submodule using its documented install:
#   pip install -r requirements.txt && pip install -e .
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY vendor/TeleScope/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

COPY vendor/TeleScope/ ./
RUN pip install -e .

# Upstream hardcodes the SQLite audit db at src/telescope.db. Point it at the
# /data volume so matches survive rebuilds. Session file: SESSION_NAME in .env.
RUN ln -s /data/telescope.db /app/src/telescope.db

# config.json is read from PROJECT_ROOT (/app); .env is loaded from the cwd.
CMD ["telescope", "run"]
