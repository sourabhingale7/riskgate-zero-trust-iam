#!/bin/sh
# Installs openpyxl and builds the figure workbook.
#
#     docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/figures/run-workbook.sh
#
# Pinned for the same reason the figure renderer is: a workbook whose charts change
# shape when a library updates is not a reproducible workbook.
set -eu

pip install --quiet --no-cache-dir "openpyxl==3.1.5" >/dev/null 2>&1

exec python docs/figures/make_workbook.py
