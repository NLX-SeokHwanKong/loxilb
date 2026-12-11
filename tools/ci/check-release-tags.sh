#!/usr/bin/env bash
#
# Verify a release tag is usable by the packaging build, before that build
# spends time on anything.
#
# usage: check-release-tags.sh <tag> [<resolved-loxilb> <pinned-ebpf>]
#        check-release-tags.sh --verify-publish-target <v-tag> <resolved-loxilb>
#
# The original packaging script checks out the *same tag name* in three
# repos -- loxilb, loxilb-ebpf and loxicmd -- and it ignores the submodule
# pointer recorded in the loxilb tag, checking out the ebpf tag instead. Two
# things therefore have to hold:
#
#   A. All three repos carry the tag. A missing one does abort make.sh under
#      set -e, but only after the openssl source build, and with a raw git
#      pathspec error rather than a message naming the repo at fault.
#
#   B. The eBPF release tag agrees with the parent gitlink. The versioned
#      builder consumes the gitlink, and the tag check protects releases used
#      by callers of the original packaging script.
#
# A tag of "latest"/"" is a rolling build with no fixed version and is skipped.

set -euo pipefail

# Resolve a remote tag to the commit it names. Annotated tags need the peeled
# ref, lightweight tags only have the plain one, so ask for both and prefer the
# peeled value.
peel_remote_tag() {
  local url="$1" ref="refs/tags/$2"
  git ls-remote "$url" "$ref" "$ref^{}" 2>/dev/null |
    awk -v peeled="$ref^{}" -v plain="$ref" '
      $2 == peeled { p = $1 }
      $2 == plain  { l = $1 }
      END { print (p != "" ? p : l) }'
}

if [[ ${1:-} == --verify-publish-target ]]; then
  if [[ $# != 3 || ! "$2" =~ ^v[0-9][0-9A-Za-z.+~-]*$ || ! "$3" =~ ^[0-9a-f]{40}$ ]]; then
    echo "usage: $0 --verify-publish-target <v-tag> <resolved-loxilb>" >&2
    exit 1
  fi
  if ! actual="$(peel_remote_tag https://github.com/loxilb-io/loxilb.git "$2")"; then
    echo "check-release-tags: could not look up publish tag $2" >&2
    exit 1
  fi
  if [[ -z "$actual" ]]; then
    echo "check-release-tags: publish tag $2 is missing" >&2
    exit 1
  fi
  if [[ "$actual" != "$3" ]]; then
    echo "check-release-tags: publish tag $2 points to $actual, expected $3" >&2
    exit 1
  fi
  echo "check-release-tags: publish tag $2 matches the tested commit $3"
  exit 0
fi

if [[ $# != 1 && $# != 3 ]]; then
  echo "usage: $0 <tag> [<resolved-loxilb> <pinned-ebpf>]" >&2
  exit 1
fi

raw_tag="$1"
tag="${raw_tag#refs/tags/}"
tag="${tag#v}"

if [[ -z "$tag" || "$tag" == "latest" ]]; then
  echo "check-release-tags: rolling build (tag='$raw_tag'), nothing to verify"
  exit 0
fi

if [[ ! "$tag" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]]; then
  echo "check-release-tags: invalid release version '$raw_tag'" >&2
  exit 1
fi
tag="v${tag}"
repos=(loxilb loxilb-ebpf loxicmd)

# --- A. the tag exists in all three repos ------------------------------------
missing=()
declare -A tag_commit=()
for repo in "${repos[@]}"; do
  if [[ $repo == loxilb && $# == 3 ]]; then
    # Admission already resolved the parent tag.
    commit=$2
  else
    commit="$(peel_remote_tag "https://github.com/loxilb-io/${repo}.git" "$tag")"
  fi
  if [[ ! $commit =~ ^[0-9a-f]{40}$ ]]; then
    missing+=("$repo")
    echo "check-release-tags: $repo has NO tag $tag"
  else
    tag_commit["$repo"]="$commit"
    echo "check-release-tags: $repo $tag -> ${commit:0:12}"
  fi
done

if (( ${#missing[@]} > 0 )); then
  cat >&2 <<EOF

check-release-tags: MISSING TAG in ${missing[*]}

A versioned OS release requires all three tags. Create $tag in the repos
above. The eBPF tag must name the commit pinned by the LoxiLB tag.
EOF
  exit 1
fi

# --- B. the ebpf tag matches the submodule pointer ---------------------------
source=${tag_commit[loxilb]}
if [[ $# == 1 ]] && ! git cat-file -e "$source^{commit}" 2>/dev/null; then
  git fetch --no-tags --depth 1 origin "$source"
fi

if ! pinned="$(git ls-tree "$source" loxilb-ebpf 2>/dev/null | awk '{print $3}')" ||
   [[ ! $pinned =~ ^[0-9a-f]{40}$ || ( $# == 3 && $pinned != "$3" ) ]]; then
  echo "check-release-tags: could not read the loxilb-ebpf submodule pointer at $tag" >&2
  exit 1
fi

built="${tag_commit[loxilb-ebpf]}"
if [[ "$pinned" == "$built" ]]; then
  echo "check-release-tags: OK -- loxilb-ebpf $tag matches the submodule pointer (${pinned:0:12})"
  if [[ $# == 3 ]]; then
    printf 'loxicmd=%s\n' "${tag_commit[loxicmd]}" >> "${GITHUB_OUTPUT:?}"
  fi
  exit 0
fi

cat >&2 <<EOF

check-release-tags: SUBMODULE POINTER MISMATCH
  loxilb $tag pins loxilb-ebpf : $pinned
  loxilb-ebpf tag $tag names   : $built

The eBPF release tag must match the LoxiLB gitlink before packaging can proceed.
EOF
exit 1
