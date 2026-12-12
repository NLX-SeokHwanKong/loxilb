#!/usr/bin/env bash
# Model upstream release refs in runner-local Git repositories.
set -euo pipefail

[[ $# == 1 && $GITHUB_REPOSITORY == NLX-SeokHwanKong/loxilb ]]
mode=$1
scratch=$(mktemp -d "$RUNNER_TEMP/r1-local-refs.XXXXXXXX")
config="$scratch/gitconfig"
touch "$config"

mirror_tag() {
    local name=$1 origin=$2 commit=$3 tag=$4
    local repo="$scratch/$name.git"
    git init --quiet --bare "$repo"
    git -C "$repo" remote add source "$origin"
    git -C "$repo" config remote.source.pushurl DISABLED
    git -C "$repo" fetch --quiet --no-tags --update-shallow source "$commit"
    git -C "$repo" update-ref refs/heads/main "$commit"
    git -C "$repo" symbolic-ref HEAD refs/heads/main
    if [[ -n $tag ]]; then git -C "$repo" update-ref "refs/tags/$tag" "$commit"; fi
}

redirect_lookup() {
    git config --file "$config" "url.file://$scratch/$1.git.insteadOf" "https://github.com/loxilb-io/$1.git"
}

case "$mode" in
    build)
        mirror_tag loxilb "$GITHUB_WORKSPACE/source" "$R1_LOXILB" "$RELEASE_TAG"
        mirror_tag loxilb-ebpf "$GITHUB_WORKSPACE/source/loxilb-ebpf" "$R1_EBPF" "$RELEASE_TAG"
        mirror_tag loxicmd https://github.com/loxilb-io/loxicmd.git "$LOXICMD_COMMIT" "$RELEASE_TAG"
        redirect_lookup loxilb-ebpf
        redirect_lookup loxicmd
        ;;
    match|changed-deb|tag-moved|tag-deleted)
        target=$R1_LOXILB
        tag=$RELEASE_TAG
        case "$mode" in
            tag-moved) target=953a0a5c56cf411f844613e9ede8001890c3739f ;;
            tag-deleted) tag= ;;
        esac
        mirror_tag loxilb "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" "$target" "$tag"
        ;;
    tag-lookup-failed)
        test ! -e "$scratch/loxilb.git"
        ;;
    *) exit 2 ;;
esac

redirect_lookup loxilb
printf 'GIT_CONFIG_GLOBAL=%s\n' "$config" >> "$GITHUB_ENV"
