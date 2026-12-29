#!/bin/sh
# From the current checkout, after bench-linux.sh has built the pinned image.
set -eu
if [ "$#" -ne 2 ]; then
  echo "usage: sh tests/bench-extra.sh TARGET_CHECKOUT OUTPUT_JSON" >&2
  exit 2
fi
target=$(cd "$1" && pwd)
test -f "$target/waf/waf.lua"
mkdir -p build
python3 -B tests/bench_extra.py --client-source > build/bench_extra.go
CGO_ENABLED=0 GOOS=linux go build -trimpath -o build/bench_extra build/bench_extra.go

# Only the WAF source varies. Both runs use the same read-only fixtures and client.
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/tests:/src/tests:ro" -v "$PWD/deploy:/src/deploy:ro" \
  -v "$PWD/nginx.conf:/src/nginx.conf:ro" -v "$target/waf:/src/waf:ro" \
  -v "$PWD/build/bench_extra:/src/build/bench_extra:ro" \
  -w /src --entrypoint python3 inrowaf-bench:local \
  -B tests/bench_extra.py --client build/bench_extra > "$2"
python3 -B tests/bench_extra.py --summary "$2"
