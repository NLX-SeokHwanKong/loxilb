package loxinet

import (
	"net"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func TestNewQuicLBCtFlushTuples(t *testing.T) {
	tests := []struct {
		name    string
		mode    cmn.LBMode
		proto   uint8
		maxPort uint16
		quic    bool
		want    []string
	}{
		{"fullnat", cmn.LBModeFullNAT, 17, 443, true, []string{"192.0.2.10"}},
		{"onearm", cmn.LBModeOneArm, 17, 443, true, []string{"192.0.2.10"}},
		{"hostonearm", cmn.LBModeHostOneArm, 17, 443, true, []string{"192.0.2.11", "192.0.2.12"}},
		{"plain UDP", cmn.LBModeFullNAT, 17, 443, false, nil},
		{"TCP", cmn.LBModeFullNAT, 6, 443, true, nil},
		{"range", cmn.LBModeFullNAT, 17, 444, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &ruleEnt{
				zone: &Zone{ZoneNum: 7}, ruleNum: 42,
				locIPs: map[string]struct{}{"192.0.2.11": {}, "192.0.2.12": {}, "0.0.0.0": {}, "127.0.0.1": {}, "2001:db8::1": {}},
			}
			rule.tuples.l3Dst.addr = net.IPNet{IP: net.ParseIP("192.0.2.10").To4(), Mask: net.CIDRMask(32, 32)}
			if tt.mode == cmn.LBModeHostOneArm {
				rule.tuples.l3Dst.addr.IP = net.IPv4zero.To4()
			}
			rule.tuples.l4Dst.valMin, rule.tuples.l4Dst.valMax = 443, tt.maxPort
			rule.tuples.l4Prot.val = tt.proto
			action := &ruleLBActs{mode: tt.mode}
			if tt.quic {
				action.sel = cmn.LbSelQuicCID
			}
			flush := newQuicLBCtFlush(rule, action)
			if len(tt.want) == 0 {
				if flush != nil {
					t.Fatalf("unexpected flush: %+v", flush)
				}
				return
			}
			if flush == nil || flush.ZoneNum != 7 || flush.L4Port != 443 || flush.Proto != 17 ||
				flush.RuleID != 42 || flush.FlushMode != CtFlushRidZeroNoNAT {
				t.Fatalf("unexpected tuple or flush mode: %+v", flush)
			}
			got := make(map[string]bool)
			if tt.mode == cmn.LBModeHostOneArm {
				if flush.ServiceIP != nil || len(flush.ServiceIPv4s) != len(tt.want) {
					t.Fatalf("hostonearm must send a single address set: %+v", flush)
				}
				for _, ip := range flush.ServiceIPv4s {
					got[ip.String()] = true
				}
			} else {
				if len(flush.ServiceIPv4s) != 0 {
					t.Fatalf("unexpected address set in scalar mode: %+v", flush)
				}
				got[flush.ServiceIP.String()] = true
			}
			for _, addr := range tt.want {
				if !got[addr] {
					t.Errorf("missing tuple for %s", addr)
				}
			}
		})
	}
}

type quicCtFlushRecorder struct {
	DpHookInterface
	work []*LBCtDpWorkQ
}

func (r *quicCtFlushRecorder) DpLBCtFlush(work *LBCtDpWorkQ) int {
	r.work = append(r.work, work)
	return 0
}

func TestQuicLBCtFlushOnEndpointReset(t *testing.T) {
	old := mh.dp
	t.Cleanup(func() { mh.dp = old })
	recorder := &quicCtFlushRecorder{}
	mh.dp = &DpH{DpHooks: recorder}
	action := &ruleLBActs{sel: cmn.LbSelQuicCID, mode: cmn.LBModeOneArm}
	rule := &ruleEnt{zone: &Zone{ZoneNum: 7}, act: ruleAct{action: action}}
	rule.tuples.l3Dst.addr = net.IPNet{IP: net.ParseIP("192.0.2.10").To4(), Mask: net.CIDRMask(32, 32)}
	rule.tuples.l4Dst.valMin, rule.tuples.l4Dst.valMax = 443, 443
	rule.tuples.l4Prot.val = 17
	rules := &RuleH{}
	rules.flushQuicLBCtAfterEndpointUpdate(rule, false)
	if len(recorder.work) != 0 {
		t.Fatal("normal endpoint update scheduled CT cleanup")
	}
	rules.flushQuicLBCtAfterEndpointUpdate(rule, true)
	if len(recorder.work) != 1 || recorder.work[0].FlushMode != CtFlushRidZeroNoNAT {
		t.Fatalf("QUIC UDP reset did not schedule one targeted cleanup: %v", recorder.work)
	}
	rule.tuples.l4Prot.val = 6
	rules.flushQuicLBCtAfterEndpointUpdate(rule, true)
	rule.tuples.l4Prot.val = 17
	action.sel = 0
	rules.flushQuicLBCtAfterEndpointUpdate(rule, true)
	if len(recorder.work) != 1 {
		t.Fatal("non-QUIC reset scheduled CT cleanup")
	}
}

func TestQuicCTFlushAfterDeferredInstall(t *testing.T) {
	old := mh.dp
	t.Cleanup(func() { mh.dp = old })
	recorder := &quicCtFlushRecorder{}
	mh.dp = &DpH{DpHooks: recorder}
	action := &ruleLBActs{sel: cmn.LbSelQuicCID, mode: cmn.LBModeOneArm}
	rule := &ruleEnt{zone: &Zone{ZoneNum: 7}, act: ruleAct{action: action}}
	rule.tuples.l3Dst.addr = net.IPNet{IP: net.ParseIP("192.0.2.10").To4(), Mask: net.CIDRMask(32, 32)}
	rule.tuples.l4Dst.valMin, rule.tuples.l4Dst.valMax = 443, 443
	rule.tuples.l4Prot.val = 17
	rules := &RuleH{}

	if rules.flushQuicLBCtAfterDeferredInstall(rule) {
		t.Fatal("ordinary rule sync flushed conntrack")
	}
	rule.quicCTFlushDeferred = true
	rule.addrRslv = true
	if rules.flushQuicLBCtAfterDeferredInstall(rule) {
		t.Fatal("unresolved rule flushed conntrack")
	}
	rule.addrRslv = false
	rule.sync = DpCreateErr
	if rules.flushQuicLBCtAfterDeferredInstall(rule) || !rule.quicCTFlushDeferred {
		t.Fatal("failed datapath install consumed the pending cleanup")
	}
	rule.sync = 0
	rule.tuples.l4Prot.val = 6
	if rules.flushQuicLBCtAfterDeferredInstall(rule) {
		t.Fatal("TCP rule flushed conntrack")
	}
	rule.tuples.l4Prot.val = 17
	action.sel = 0
	rule.quicCTFlushDeferred = true
	if rules.flushQuicLBCtAfterDeferredInstall(rule) {
		t.Fatal("plain UDP rule flushed conntrack")
	}
	action.sel = cmn.LbSelQuicCID
	rule.quicCTFlushDeferred = true
	if !rules.flushQuicLBCtAfterDeferredInstall(rule) || rule.quicCTFlushDeferred {
		t.Fatal("successful first install did not complete the pending cleanup")
	}
	if rules.flushQuicLBCtAfterDeferredInstall(rule) {
		t.Fatal("subsequent rule sync repeated cleanup")
	}
	if len(recorder.work) != 1 || recorder.work[0].FlushMode != CtFlushRidZeroNoNAT ||
		!recorder.work[0].ServiceIP.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("unexpected deferred cleanup: %v", recorder.work)
	}
}

func TestDeferredQuicCTFlushClearsMissingTarget(t *testing.T) {
	old := mh.dp
	t.Cleanup(func() { mh.dp = old })
	recorder := &quicCtFlushRecorder{}
	mh.dp = &DpH{DpHooks: recorder}
	action := &ruleLBActs{sel: cmn.LbSelQuicCID, mode: cmn.LBModeHostOneArm}
	rule := &ruleEnt{zone: &Zone{ZoneNum: 7}, act: ruleAct{action: action},
		quicCTFlushDeferred: true, addrRslv: true}
	rule.tuples.l4Prot.val = 17
	rule.tuples.l4Dst.valMin, rule.tuples.l4Dst.valMax = 443, 443
	rules := &RuleH{}

	if rules.flushQuicLBCtAfterDeferredInstall(rule) || !rule.quicCTFlushDeferred {
		t.Fatal("an unresolved rule must retain its deferred flush")
	}
	rule.addrRslv = false
	if rules.flushQuicLBCtAfterDeferredInstall(rule) || rule.quicCTFlushDeferred {
		t.Fatal("a resolved rule with no local IPv4 target must clear its pending flush")
	}
	rule.locIPs = map[string]struct{}{"192.0.2.10": {}}
	if rules.flushQuicLBCtAfterDeferredInstall(rule) || len(recorder.work) != 0 {
		t.Fatal("an ordinary later sync must not flush conntrack")
	}
}
