#!/usr/bin/env bash
set -euo pipefail
check=$1
image_dir=$2
evidence=$3
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$evidence"
(cd "$image_dir" && sha256sum --strict -c SHA256SUMS)
test "$(cat "$image_dir/revision")" = "$(git rev-parse HEAD)"
image=$(cat "$image_dir/id")
docker load -i "$image_dir/image.tar.gz"
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$image"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$(git rev-parse HEAD)"
cp "$image_dir"/{id,revision,gitlinks} "$evidence/"
bin=
if [[ $check == rebinding ]]; then
    bin="$RUNNER_TEMP/quic-cid-http3"
    (cd "$here" && go build -mod=readonly -o "$bin" http3.go)
    go version -m "$bin" | tee "$evidence/sdk.txt"
    awk '$1=="dep" && $2=="github.com/quic-go/quic-go" && $3=="v0.53.0" {found=1} END {exit !found}' "$evidence/sdk.txt"
fi
python3 -B "$here/forwarding.py" "$check" "$image" "$evidence" "$bin"
