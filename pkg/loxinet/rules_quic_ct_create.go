package loxinet

import (
	"net"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilib"
)

func quicLBCtFlushSupported(r *ruleEnt, action *ruleLBActs) bool {
	return action.sel == cmn.LbSelQuicCID && r.tuples.l4Prot.val == 17 &&
		r.tuples.l4Dst.valMin == r.tuples.l4Dst.valMax && !r.egress
}

// newQuicLBCtFlush uses the same concrete service IPs as LB2DP.
// A hostonearm wildcard is only a template for explicit local IPv4 addresses.
func newQuicLBCtFlush(r *ruleEnt, action *ruleLBActs) *LBCtDpWorkQ {
	if !quicLBCtFlushSupported(r, action) || r.addrRslv {
		return nil
	}
	work := LBCtDpWorkQ{
		ZoneNum:   r.zone.ZoneNum,
		L4Port:    r.tuples.l4Dst.valMin,
		Proto:     r.tuples.l4Prot.val,
		RuleID:    uint32(r.ruleNum),
		FlushMode: CtFlushRidZeroNoNAT,
	}
	if action.mode != cmn.LBModeHostOneArm {
		work.ServiceIP = r.RuleVIP2PrivIP()
		if work.ServiceIP == nil || work.ServiceIP.IsUnspecified() {
			return nil
		}
		return &work
	}
	work.ServiceIPv4s = make([]net.IP, 0, len(r.locIPs))
	for address := range r.locIPs {
		ip := net.ParseIP(address).To4()
		if ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			work.ServiceIPv4s = append(work.ServiceIPv4s, ip)
		}
	}
	if len(work.ServiceIPv4s) == 0 {
		return nil
	}
	return &work
}

// flushQuicLBCtEntries runs after the datapath barrier on create or reset.
func (R *RuleH) flushQuicLBCtEntries(r *ruleEnt, action *ruleLBActs) bool {
	return R.flushQuicLBCtWork(r, newQuicLBCtFlush(r, action))
}

func (R *RuleH) flushQuicLBCtWork(r *ruleEnt, work *LBCtDpWorkQ) bool {
	if work == nil || mh.dp == nil || mh.dp.DpHooks == nil {
		return false
	}
	if rc := mh.dp.DpHooks.DpLBCtFlush(work); rc != 0 {
		tk.LogIt(tk.LogError, "QUIC rule CT flush failed - %s:%d zone=%d error=%d\n",
			r.tuples.l3Dst.addr.IP.String(), work.L4Port, work.ZoneNum, rc)
		return false
	}
	return true
}

// flushQuicLBCtAfterDeferredInstall runs after the datapath barrier for a rule
// whose initial create was skipped while its endpoint source was unresolved.
func (R *RuleH) flushQuicLBCtAfterDeferredInstall(r *ruleEnt) bool {
	if !r.quicCTFlushDeferred || r.sync != 0 || r.addrRslv {
		return false
	}
	action := r.act.action.(*ruleLBActs)
	work := newQuicLBCtFlush(r, action)
	if work == nil {
		r.quicCTFlushDeferred = false
		return false
	}
	if !R.flushQuicLBCtWork(r, work) {
		return false
	}
	r.quicCTFlushDeferred = false
	return true
}

func (R *RuleH) flushQuicLBCtAfterEndpointUpdate(r *ruleEnt, resetAllEndpoints bool) {
	if resetAllEndpoints {
		R.flushQuicLBCtEntries(r, r.act.action.(*ruleLBActs))
	}
}
