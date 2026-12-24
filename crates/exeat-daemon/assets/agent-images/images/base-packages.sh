#!/bin/sh
# The tools every exeat sandbox image has, in one place so the images can't drift apart:
# Python 3 (as `python` too) with pip, venv and pytest, and the basics quick jobs reach for
# (reading a PDF or a photo, a small database, JSON, search, archives). Coding agents' own
# CLIs are not added here.
set -eu
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl git \
  python3 python3-pip python3-venv python3-pil python3-pytest python-is-python3 \
  jq ripgrep sqlite3 poppler-utils \
  zip unzip xz-utils
# Debian marks its Python as managed by apt; inside a throwaway sandbox, `pip install`
# should just work.
mkdir -p /etc
printf '[global]\nbreak-system-packages = true\n' > /etc/pip.conf
rm -rf /var/lib/apt/lists/*
