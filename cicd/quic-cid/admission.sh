#!/usr/bin/env bash
set -euo pipefail
image_dir=$1
evidence=$2
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$image_dir" "$evidence"
work=$(mktemp -d)
owner=$(basename "$work" | tr '[:upper:]' '[:lower:]')
default_tag="quic-cid:$owner-default"
off_tag="quic-cid:$owner-off"
holder=
cleanup() {
    if [[ -n $holder ]]; then docker rm -f "$holder" >/dev/null; fi
    docker image rm "$off_tag" "$default_tag" >/dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap cleanup EXIT

git rev-parse HEAD > "$image_dir/revision"
git submodule status --recursive > "$image_dir/gitlinks"
if [[ ! -s $image_dir/gitlinks ]] || grep -q '^[+-U]' "$image_dir/gitlinks"; then
    echo "Recursive submodule checkout is incomplete or mismatched" >&2
    exit 1
fi
cp "$image_dir"/{revision,gitlinks} "$evidence/"
sha256sum Dockerfile > "$evidence/product-dockerfile.sha256"
cli=a8e4983c785aa8c66c88cded34bfd298596638f7
printf "%s\n" "$cli" > "$evidence/loxicmd-revision"
# Use separate CI recipes for the two builds. The checked-in product recipe
# stays unchanged. Each final image carries its own actual compiler receipts.
receipt_dir=/usr/share/loxilb/quic-cid-compiler
for flavor in default compile-off; do
    if [[ $flavor == default ]]; then
        quic_cid=1
        tag=$default_tag
    else
        quic_cid=0
        tag=$off_tag
    fi
    recipe="$evidence/$flavor.Dockerfile"
    python3 -B "$here/admission_dockerfile.py" Dockerfile "$recipe" "$quic_cid"
    docker build --progress=plain --build-context "quic_cid_harness=$here" --build-arg "TAG=$cli" \
        --label "org.opencontainers.image.revision=$(cat "$image_dir/revision")" \
        -f "$recipe" -t "$tag" . 2>&1 | tee "$evidence/$flavor-build.log"
    docker image inspect --format '{{.Id}}' "$tag" > "$evidence/$flavor-image.txt"
    holder=$(docker create --pull=never "$tag")
    mkdir "$evidence/$flavor-compiler"
    docker cp "$holder:$receipt_dir/." "$evidence/$flavor-compiler"
    if [[ $flavor == default ]]; then
        cp "$evidence/$flavor-image.txt" "$image_dir/id"
        mkdir "$work/default"
        docker cp "$holder:/opt/loxilb/." "$work/default"
    fi
    docker rm "$holder" >/dev/null
    holder=
done

# The off image provides the native test entry point, compile-off objects
# and runner tools. Admission runs both the default and compile-off objects.
# The test log goes through stdout. Raw BTF, syscall traces and hook readback
# go into a separate mount so they survive a failed verdict.
mkdir "$evidence/runtime"
cc -Wall -Wextra -Werror -shared -fPIC -o "$work/admission-program-id.so" \
    "$here/admission-program-id.c" -ldl
docker run --rm --pull=never --network none --privileged --ulimit memlock=-1:-1 \
    --mount "type=bind,src=$work/default,dst=/default,readonly" \
    --mount "type=bind,src=$here,dst=/harness,readonly" \
    --mount "type=bind,src=$work/admission-program-id.so,dst=/admission-program-id.so,readonly" \
    --mount "type=bind,src=$evidence/runtime,dst=/admission-evidence" \
    --entrypoint bash "$off_tag" /harness/admission-container.sh | tee "$evidence/admission.log"
python3 -B "$here/verdict.py" admission "$evidence"

# Both forwarding jobs load this exact artifact and check its ID and commit.
docker save "$default_tag" | gzip -1 > "$image_dir/image.tar.gz"
(cd "$image_dir" && sha256sum image.tar.gz revision gitlinks id > SHA256SUMS)
