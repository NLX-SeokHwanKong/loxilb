#!/usr/bin/env bash
set -euo pipefail
objects=(llb_xdp_main.o llb_ebpf_main.o llb_ebpf_emain.o)
pin=/opt/loxilb/dp/bpf/quic_cid_stats
work=$(mktemp -d)
mkdir -p /opt/loxilb/dp
mount -t bpf bpf /opt/loxilb/dp
mkdir -p "$work/off"
cp /opt/loxilb/"${objects[0]}" /opt/loxilb/"${objects[1]}" /opt/loxilb/"${objects[2]}" "$work/off/"
/opt/loxilb/test_llb_quic_cid
echo PARSER_OK

run_case() {
    local egress=$2 before=$3 case_name="${1}_egress_${2}" obj marker trace pin_after
    for obj in "${objects[@]}"; do
        marker=$(bpftool btf dump file "/opt/loxilb/$obj" format raw | awk "/VAR 'quic_cid_stats'/ {hits++} END {print hits+0}")
        printf 'OBJECT %s %s %s %s\n' "$case_name" "$obj" "$(sha256sum "/opt/loxilb/$obj" | cut -d' ' -f1)" "$marker"
    done
    trace="$work/$case_name.strace"
    LOXILB_TEST_QUIC_CID_RETAINED_PIN="$case_name" unshare --net \
        strace -ff -s 256 -e trace=open,openat,bpf -o "$trace" /opt/loxilb/loxinet-quic.test \
        -test.v -test.count=1 -test.run '^TestQuicCIDAdmission$'
    for obj in "${objects[@]}"; do
        if [[ $egress == off && $obj == llb_ebpf_emain.o ]]; then continue; fi
        # Emit the open, then a successful load by the same libbpf thread
        # before it starts another of the three datapath objects.
        awk -v target="$obj" -v id="$case_name" '
            FNR == 1 {seen=0}
            /open(at)?\(/ && /\/opt\/loxilb\/llb_(xdp_main|ebpf_main|ebpf_emain)\.o/ && / = [0-9]+$/ {
                seen = index($0, "/opt/loxilb/" target "\"") > 0
                if (seen) receipt = $0
            }
            seen && /bpf\(BPF_PROG_LOAD,/ && / = [0-9]+$/ {
                print "LOAD " id " " target " " receipt
                print "LOAD " id " " target " " $0
                found=1
                exit
            }
            END {if (!found) exit 1}
        ' "$trace".*
    done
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
