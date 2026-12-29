#!/bin/sh
# Run from a clean Linux checkout. Only the image build needs network access.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
go version >&2
CGO_ENABLED=0 GOOS=linux go build -trimpath -o build/bench_client tests/bench_client.go
docker build -t inrowaf-bench:local - >&2 <<'EOF'
FROM openresty/openresty:1.25.3.2-alpine@sha256:1373cf686cc27371476c3879e2e1fa089f2171887ed0e9d4bf3dc72e3d18bb93
RUN apk add --no-cache python3 openssl
USER nobody
EOF
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD:/src:ro" -w /src --entrypoint python3 inrowaf-bench:local \
  -B tests/bench_compare.py --client build/bench_client > build/benchmark.json
python3 -B tests/bench_compare.py --summary build/benchmark.json
