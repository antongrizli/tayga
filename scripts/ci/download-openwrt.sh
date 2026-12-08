#!/bin/sh
# Only for release files whose SHA256 is checked by the calling workflow.
set -eu
path=${1#https://downloads.openwrt.org/}
out=$2
trap 'rm -f "$out.part"' EXIT
# Switch servers on stalled or truncated transfers, including curl errors
# that --retry alone does not handle. Never publish a partial download.
for host in downloads.openwrt.org mirror-03.infra.openwrt.org downloads.openwrt.org; do
    echo "Downloading $path from $host"
    if curl -fsSL --http1.1 --proto '=https' --connect-timeout 15 --max-time 300 \
        --speed-limit 32768 --speed-time 30 -o "$out.part" "https://$host/$path"; then
        mv "$out.part" "$out"
        exit 0
    fi
done
exit 1
