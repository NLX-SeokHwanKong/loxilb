#!/usr/bin/env bash
set -euo pipefail

fail() {
    echo "R1: $*" >&2
    exit 1
}

check_source_clean() {
    local status
    status=$(git status --porcelain=v1 --untracked-files=all --ignored=matching --ignore-submodules=none) ||
        fail 'could not read LoxiLB source checkout status'
    [[ -z $status ]] || fail 'LoxiLB source checkout is dirty'
    git submodule foreach --quiet --recursive '
        status=$(git status --porcelain=v1 --untracked-files=all --ignored=matching --ignore-submodules=none) &&
        test -z "$status"
    ' || fail 'recursive source checkout is dirty or unreadable'
}

submodule_digest() {
    awk '{print $1, $2}' | LC_ALL=C sort | sha256sum | cut -d ' ' -f 1
}

source_identity() {
    local status
    loxilb=$(git rev-parse --verify HEAD^{commit})
    ebpf=$(git rev-parse --verify HEAD:loxilb-ebpf)
    [[ $ebpf == "$(git -C loxilb-ebpf rev-parse --verify HEAD^{commit})" ]] ||
        fail 'checked-out eBPF does not match the LoxiLB gitlink'
    status=$(git submodule status --recursive)
    [[ -n $status ]] && ! grep -q '^[+-U]' <<< "$status" ||
        fail 'incomplete or mismatched recursive submodules'
    # The optional ref description depends on checkout depth. Hash the pins and
    # paths, which are the same in both a shallow checkout and a full clone.
    gitlinks=$(submodule_digest <<< "$status")
}

check_gate() {
    [[ ${R1_GATE_RESULT:-} == success ]] || fail 'admission job did not succeed'
    python3 - "$R1_LOXILB" "$R1_EBPF" "$R1_GITLINKS" "$R1_RECEIPT" <<'PY'
import json
import re
import sys

loxilb, ebpf, gitlinks, receipt = sys.argv[1:]
if not all(re.fullmatch("[0-9a-f]{40}", sha) for sha in (loxilb, ebpf)):
    sys.exit("R1: missing or invalid source commit")
if not re.fullmatch("[0-9a-f]{64}", gitlinks):
    sys.exit("R1: missing or invalid submodule digest")

cases = {
    f"{flavor}_egress_{egress}": "PASS"
    for flavor in ("default", "compile_off")
    for egress in ("on", "off")
}
expected = dict(loxilb=loxilb, ebpf=ebpf, gitlinks=gitlinks, cases=cases)
if receipt != json.dumps(expected, separators=(",", ":"), sort_keys=True):
    sys.exit("R1: missing, failed, skipped, or mismatched admission receipt")
PY
}

case "${1:-}" in
    run)
        [[ $# == 3 ]] || fail 'usage: check-r1-admission.sh run IMAGE_DIR EVIDENCE_DIR'
        [[ $(uname -sm) == "Linux x86_64" ]] || fail "qualification requires native Linux amd64"
        source_identity
        check_source_clean
        bash cicd/quic-cid/admission.sh "$2" "$3"
        [[ $(cat "$3/revision") == "$loxilb" ]] || fail 'fixture LoxiLB revision mismatch'
        [[ $(submodule_digest < "$3/gitlinks") == "$gitlinks" ]] || fail 'fixture submodule identity mismatch'
        receipt=$(python3 - "$3/verdict.json" "$loxilb" "$ebpf" "$gitlinks" <<'PY'
import json
from pathlib import Path
import sys

verdict_path, loxilb, ebpf, gitlinks = sys.argv[1:]
verdict = json.loads(Path(verdict_path).read_text())
cases = {
    f"{flavor}_egress_{egress}": "PASS"
    for flavor in ("default", "compile_off")
    for egress in ("on", "off")
}
if verdict.get("verdict") != "PASS" or verdict["evidence"].get("parser") != "PASS":
    sys.exit("R1: fixture verdict did not pass")
if verdict["evidence"]["cases"].keys() != cases.keys():
    sys.exit("R1: fixture did not score all four combinations")
print(json.dumps(dict(loxilb=loxilb, ebpf=ebpf, gitlinks=gitlinks, cases=cases),
                 separators=(",", ":"), sort_keys=True))
PY
)
        printf '%s\n' "$receipt" > "$3/r1-admission.json"
        printf 'loxilb=%s\nebpf=%s\ngitlinks=%s\nreceipt=%s\n' \
            "$loxilb" "$ebpf" "$gitlinks" "$receipt" >> "${GITHUB_OUTPUT:-/dev/stdout}"
        ;;
    check)
        check_gate
        ;;
    verify-source)
        check_gate
        source_identity
        [[ $loxilb == "$R1_LOXILB" && $ebpf == "$R1_EBPF" && $gitlinks == "$R1_GITLINKS" ]] ||
            fail 'builder source differs from the tested checkout'
        check_source_clean
        ;;
    package-receipt)
        [[ $# == 3 ]] || fail 'usage: check-r1-admission.sh package-receipt DIR BUILD_VM'
        check_gate
        cd "$2"
        shopt -s nullglob
        packages=(*.deb)
        images=(*.qcow2)
        checksums=(*.qcow2.sha256)
        [[ ${#packages[@]} == 1 ]] || fail 'expected exactly one Debian package'
        case "$3" in
            true)
                [[ ${#images[@]} == 1 && ${#checksums[@]} == 1 &&
                    ${checksums[0]} == "${images[0]}.sha256" ]] ||
                    fail 'expected exactly one qcow2 and matching checksum'
                ;;
            false)
                [[ ${#images[@]} == 0 && ${#checksums[@]} == 0 ]] ||
                    fail 'unexpected qcow2 in the package build'
                ;;
            *) fail 'missing VM build decision' ;;
        esac
        printf '%s\n' "$R1_RECEIPT"
        sha256sum -- "${packages[@]}" "${images[@]}" "${checksums[@]}"
        ;;
    *) fail 'expected run, check, verify-source, or package-receipt' ;;
esac
