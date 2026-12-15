#!/bin/sh
# Installs openpyxl and builds the test-results workbook.
#
#     docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/testing/run-test-workbook.sh
#
# Pinned to the same openpyxl the figure workbook uses. Two workbooks built by two
# different versions of the same library is the kind of difference that shows up
# months later as a formatting change nobody can account for.
set -eu

pip install --quiet --no-cache-dir "openpyxl==3.1.5" >/dev/null 2>&1

exec python docs/testing/make_test_workbook.py "$@"
