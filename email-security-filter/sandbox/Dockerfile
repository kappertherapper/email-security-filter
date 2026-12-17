# Isolated container (no network) for exiftool, binwalk, zsteg, Pillow.
# It runs untrusted attachments through steganalysis tools; docker-compose.yml starts it on a private
# network with no internet (internal: true), read_only, no capabilities and memory/process limits.
#
# Base image pinned by digest (same as ../Dockerfile).
# TODO: pin the tool versions below once they are chosen (apt package versions, the zsteg gem version, and
# Pillow through a hashed requirements file).
# runner.py is a small HTTP server: the app POSTs one attachment to /scan and gets a short JSON report.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

RUN apt-get update \
 && apt-get install -y --no-install-recommends libimage-exiftool-perl binwalk ruby file \
 && gem install zsteg \
 && pip install --no-cache-dir Pillow \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /sandbox
COPY runner.py .

RUN useradd --system --no-create-home --uid 10002 sandbox
USER sandbox

EXPOSE 8080
CMD ["python", "runner.py"]
