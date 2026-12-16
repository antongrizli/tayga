#!/bin/sh
# Pass a pinned SHA256 or verify the downloaded file in the calling workflow.
set -eu
path=${1#https://downloads.openwrt.org/}
out=$2
sha256=${3:-}
trap 'rm -f "$out.part"' EXIT
rm -f "$out.part"
# Keep downloaded bytes across stalls. The SDK archives exceed 200 MiB.
for round in 1 2; do
    for host in downloads.openwrt.org mirrors.tuna.tsinghua.edu.cn/openwrt \
        mirror-03.infra.openwrt.org mirrors.ustc.edu.cn/openwrt; do
        echo "Downloading $path from $host (round $round)"
        if curl -fsSL --http1.1 --proto '=https' --connect-timeout 15 --max-time 180 \
            --speed-limit 32768 --speed-time 30 --continue-at - \
            -o "$out.part" "https://$host/$path"; then
            if [ -n "$sha256" ] && ! printf '%s  %s\n' "$sha256" "$out.part" | sha256sum -c -; then
                rm -f "$out.part"
                continue
            fi
            mv "$out.part" "$out"
            exit 0
        fi
    done
done
exit 1
