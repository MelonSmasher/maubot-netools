#!/bin/sh
# Vendor pure-Python plugin deps into the project root, then zip a .mbp.
# The vendored dirs are .gitignore'd; they only exist long enough to get
# zipped into the bundle. Re-run when bumping DNSPYTHON_VERSION.
#
# We zip the .mbp directly instead of using `mbc build` because mbc only
# includes files listed in maubot.yaml's `modules:` and `extra_files:`,
# and listing every dnspython submodule would be tedious. Bare `zip`
# gives full control; the .mbp format is just a zip with maubot.yaml +
# the plugin files + the vendored package at the root.
#
# --no-deps skips dnspython's optional extras (httpx for DoH, cryptography
# for DNSSEC, aioquic for DoQ). We only need plain UDP/TCP DNS, which the
# core package handles without any of those.
#
# tzdata is vendored too so `!cert watch` can render expiry timestamps in a
# configurable timezone via `zoneinfo` even on images (e.g. Alpine) that ship
# no system tz database -- zoneinfo automatically falls back to the tzdata
# package when the system db is missing.
set -eu

DNSPYTHON_VERSION=2.7.0
PLUGIN_VERSION=$(awk '/^version:/ {print $2}' maubot.yaml)
OUTPUT="com.melonsmasher.netools-v${PLUGIN_VERSION}.mbp"

rm -rf dns dnspython-*.dist-info tzdata tzdata-*.dist-info "${OUTPUT}"

pip install \
    --quiet \
    --target=. \
    --no-deps \
    "dnspython==${DNSPYTHON_VERSION}" \
    tzdata

# .dist-info isn't needed at runtime, and __pycache__ holds .pyc files
# compiled for the LOCAL Python version (which probably differs from the
# Maubot container's Python). Both would just bloat the .mbp.
rm -rf dnspython-*.dist-info tzdata-*.dist-info
find dns tzdata -name __pycache__ -type d -exec rm -rf {} +

zip -qr "${OUTPUT}" \
    maubot.yaml \
    netools.py \
    base-config.yaml \
    dns/ \
    tzdata/

echo "Built: ${OUTPUT}"
