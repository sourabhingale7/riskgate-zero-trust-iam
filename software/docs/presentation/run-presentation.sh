#!/bin/sh
# Installs python-pptx and builds the thesis-presentation deck.
#
#     docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/presentation/run-presentation.sh
#
# Pinned for the same reason the figure and workbook renderers are: a deck whose
# layout shifts when a library updates is not a reproducible deck.
set -eu

pip install --quiet --no-cache-dir "python-pptx==1.0.2" "Pillow==10.4.0" >/dev/null 2>&1

exec python docs/presentation/make_presentation.py "$@"
