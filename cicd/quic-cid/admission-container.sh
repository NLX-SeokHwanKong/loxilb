#!/usr/bin/env bash
set -euo pipefail
objects=(llb_xdp_main.o llb_ebpf_main.o llb_ebpf_emain.o)
pin=/opt/loxilb/dp/bpf/quic_cid_stats
work=$(mktemp -d)
umask 022
mkdir -p /opt/loxilb/dp
mount -t bpf bpf /opt/loxilb/dp
mkdir -p "$work/off"
cp /opt/loxilb/"${objects[0]}" /opt/loxilb/"${objects[1]}" /opt/loxilb/"${objects[2]}" "$work/off/"
/opt/loxilb/test_llb_quic_cid
echo PARSER_OK

run_case() {
    local before=$3 case_name="${1}_egress_${2}" obj path digest pin_after
    local capture="/admission-evidence/$case_name"
    mkdir "$capture"
    for obj in "${objects[@]}"; do
        path="/opt/loxilb/$obj"
        digest=$(sha256sum "$path" | cut -d' ' -f1)
        bpftool btf dump file "$path" format raw > "$capture/$obj.$digest.btf"
        printf 'OBJECT %s %s %s\n' "$case_name" "$obj" "$digest"
    done
    # The shell keeps this case's network namespace alive for hook readback
    # and expands its own $1.
    # shellcheck disable=SC2016
    LOXILB_TEST_QUIC_CID_RETAINED_PIN="$case_name" unshare --net bash -euc '
        strace -ff -v -s 256 -E LD_PRELOAD=/admission-program-id.so \
            -e trace=open,openat,close,bpf,socket,sendto,sendmsg,recvmsg,write \
            -o "$1/trace" /opt/loxilb/loxinet-quic.test \
            -test.v -test.count=1 -test.run "^TestQuicCIDAdmission$"
        bpftool -j net show dev llb0 > "$1/attachments.json"
    ' bash "$capture"
    pin_after=$(bpftool -j map show pinned "$pin" | sed -n 's/.*"id":[[:space:]]*\([0-9][0-9]*\).*/\1/p')
    [[ $pin_after =~ ^[0-9]+$ ]]
    printf 'CASE %s %s %s\n' "$case_name" "$before" "$pin_after"
}

for egress in on off; do
    install -m 0644 "/default/${objects[0]}" "/default/${objects[1]}" "/default/${objects[2]}" /opt/loxilb/
    run_case default "$egress" -
done
before=$(bpftool -j map show pinned "$pin" | sed -n 's/.*"id":[[:space:]]*\([0-9][0-9]*\).*/\1/p')
[[ $before =~ ^[0-9]+$ ]]
install -m 0644 "$work/off/${objects[0]}" "$work/off/${objects[1]}" "$work/off/${objects[2]}" /opt/loxilb/
for egress in on off; do run_case compile_off "$egress" "$before"; done
