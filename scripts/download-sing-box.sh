#!/usr/bin/env bash
set -euo pipefail

version=$1
directory=$2
asset="sing-box-${version}-linux-amd64-glibc"
archive="$directory/sing-box.tar.gz"

mkdir -p "$directory"
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/SagerNet/sing-box/releases/download/v${version}/${asset}.tar.gz" \
  --output "$archive"
tar -xzf "$archive" -C "$directory" --strip-components=1 --wildcards '*/sing-box'
