#!/bin/sh
# Render the rebuilt HTML with the same engine that produced v10: wkhtmltopdf.
#   docker run --rm -v "$PWD:/w" -w /w debian:12-slim sh render.sh
#
# Kalam is the handwriting face the original used. It is not in Debian, so it is
# fetched from the upstream Google Fonts repository and installed into the font
# path before rendering; without it wkhtmltopdf would silently fall back to a
# serif face and the document would not look like itself.
set -eu
export DEBIAN_FRONTEND=noninteractive

if ! command -v wkhtmltopdf >/dev/null 2>&1; then
    echo "installing wkhtmltopdf, fonts and CA roots ..."
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends \
        wkhtmltopdf xvfb xauth ca-certificates wget fontconfig \
        fonts-dejavu-core fonts-liberation >/dev/null
fi

mkdir -p /usr/local/share/fonts/kalam
BASE="https://github.com/google/fonts/raw/main/ofl/kalam"
for f in Kalam-Regular.ttf Kalam-Bold.ttf Kalam-Light.ttf; do
    if [ ! -f "/usr/local/share/fonts/kalam/$f" ]; then
        wget -q "$BASE/$f" -O "/usr/local/share/fonts/kalam/$f" || echo "  (skipped $f)"
    fi
done
fc-cache -f >/dev/null 2>&1
echo "Kalam faces available:"
fc-list | grep -i kalam | sed 's/^/  /' || echo "  NONE -- render would fall back"

echo ""
wkhtmltopdf --version | head -1

# xvfb-run because wkhtmltopdf without the patched Qt still wants an X display.
# wkhtmltopdf lays CSS out at 96 dpi and writes PDF units at 72, so a document
# specified in points comes out at exactly 0.75 scale. Zooming by 4/3 restores the
# sizes the original was set in -- without this the rebuild renders a quarter
# smaller than v10 and does not look like the same document.
xvfb-run -a wkhtmltopdf \
    --encoding utf-8 \
    --zoom 1.33333 \
    --page-size A4 \
    --margin-top 18mm --margin-bottom 16mm \
    --margin-left 16mm --margin-right 16mm \
    --enable-local-file-access \
    --footer-center "??? [page] ???" \
    --footer-font-name "Kalam" \
    --footer-font-size 7 \
    --quiet \
    papertrail.html papertrail.pdf

ls -la /w/papertrail.pdf
