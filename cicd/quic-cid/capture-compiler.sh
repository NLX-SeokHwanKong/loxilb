#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --resolve-product-clang ]]; then
    # Read the unmodified kernel Makefile's selection in this build environment.
    # No command-line CLANG override is supplied during this lookup.
    driver=$(make -s --no-print-directory -C loxilb-ebpf/kernel -f Makefile -f - quic-cid-print-clang <<'MAKE'
.PHONY: quic-cid-print-clang
quic-cid-print-clang:
	@printf '%s\n' '$(CLANG)'
MAKE
    )
    command -v -- "$driver"
    exit
fi

# Make supplies its real Clang argv here. Record only successful compilations
# of the three datapath objects whose packaged hashes admission checks.
compiler=${QUIC_CID_REAL_CLANG:?resolve the product compiler before running Make}
[[ $compiler == /* && -x $compiler ]]
output=
previous=
for arg in "$@"; do
    if [[ $previous == -o ]]; then output=$arg; fi
    previous=$arg
done
case "${output##*/}" in
    llb_xdp_main.o|llb_ebpf_main.o|llb_ebpf_emain.o) ;;
    *) exec "$compiler" "$@" ;;
esac

"$compiler" "$@"
digest=$(sha256sum -- "$output")
version=$("$compiler" --version)
[[ -n $version ]]
directory=${QUIC_CID_EVIDENCE:?compiler evidence directory is required}
mkdir -p "$directory"
receipt=$(mktemp -d "$directory/.receipt.XXXXXXXX")
trap 'rm -rf -- "$receipt"' EXIT
object=${output##*/}
# NUL delimiters preserve exact argument boundaries and whitespace.
# This label identifies the receipt set. The compiler argv proves the effective flag.
printf '%s\0' "${QUIC_CID_RECEIPT_FLAVOR:?compiler receipt flavor is required}" "${digest%% *}" \
    "$compiler" "$@" > "$receipt/argv"
printf 'compiler=%s\nobject_sha256=%s\n%s\n' "$compiler" "${digest%% *}" "$version" > "$receipt/version"
mv -- "$receipt/version" "$directory/$object.version"
mv -- "$receipt/argv" "$directory/$object.argv"
