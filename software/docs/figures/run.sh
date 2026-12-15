#!/bin/sh
# Installs matplotlib and regenerates the three generated figures.
#
#     docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/figures/run.sh
#
# Pinned, because a figure that changes shape when a plotting library updates is
# not a reproducible figure.
set -eu

pip install --quiet --no-cache-dir "matplotlib==3.9.2" >/dev/null 2>&1

exec python docs/figures/make_figures.py
