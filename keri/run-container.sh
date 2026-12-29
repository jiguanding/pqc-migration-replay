#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
image=gleif/keri@sha256:a0828c0f056a4abedfb9b475e95fe35fd16fceee2afb7f5f8dffc87a0a776ff2
exec docker run --rm --network none --read-only --cpus=1 --memory=512m --pids-limit=96 \
  --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,size=96m \
  -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp --workdir /tmp \
  --mount "type=bind,src=$here,dst=/case,readonly" --entrypoint python3 \
  "$image" /case/replay.py "$@"
