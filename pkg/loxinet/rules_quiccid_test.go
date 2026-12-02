/*
 * Copyright (c) 2026 LoxiLB Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package loxinet

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	opts "github.com/loxilb-io/loxilb/options"
)

func TestValidateQuicCidRule(t *testing.T) {
	eps := []cmn.LbEndPointArg{{EpIP: "10.0.0.1"}, {EpIP: "10.0.0.2"}}
	good := cmn.LbServiceArg{
		ServIP: "20.0.0.1", Proto: "udp", Sel: cmn.LbSelQuicCID,
		QuicLb: &cmn.QuicLbArg{SidLen: 4},
	}

	tests := []struct {
		name   string
		mod    func(*cmn.LbServiceArg)
		eps    []cmn.LbEndPointArg
		ok     bool
		sidLen uint8
		cr     uint8
	}{
		{name: "default mode with explicit parameters", mod: func(s *cmn.LbServiceArg) {}, ok: true, sidLen: 4},
		{name: "missing quicLb", mod: func(s *cmn.LbServiceArg) { s.QuicLb = nil }},
		{name: "onearm", mod: func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeOneArm }, ok: true, sidLen: 4},
		{name: "fullnat", mod: func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeFullNAT }, ok: true, sidLen: 4},
		{name: "hostonearm", mod: func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeHostOneArm; s.ServIP = "0.0.0.0" }, ok: true, sidLen: 4},
		{name: "explicit", mod: func(s *cmn.LbServiceArg) { s.QuicLb = &cmn.QuicLbArg{SidLen: 4, Cr: 7} }, ok: true, sidLen: 4, cr: 7},
		{name: "dsr", mod: func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeDSR }},
		{name: "fullproxy", mod: func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeFullProxy }},
		{name: "tcp", mod: func(s *cmn.LbServiceArg) { s.Proto = "tcp" }},
		{name: "sctp", mod: func(s *cmn.LbServiceArg) { s.Proto = "sctp" }},
		{name: "snat", mod: func(s *cmn.LbServiceArg) { s.Snat = true }},
		{name: "egress", mod: func(s *cmn.LbServiceArg) { s.Egress = true }},
		{name: "ppv2", mod: func(s *cmn.LbServiceArg) { s.ProxyProtocolV2 = true }},
		{name: "v6 vip", mod: func(s *cmn.LbServiceArg) { s.ServIP = "2001:db8::1" }},
		{name: "sidLen 0", mod: func(s *cmn.LbServiceArg) { s.QuicLb = &cmn.QuicLbArg{SidLen: 0} }},
		{name: "sidLen 3", mod: func(s *cmn.LbServiceArg) { s.QuicLb = &cmn.QuicLbArg{SidLen: 3} }},
		{name: "sidLen 5", mod: func(s *cmn.LbServiceArg) { s.QuicLb = &cmn.QuicLbArg{SidLen: 5} }},
		{name: "cr 8", mod: func(s *cmn.LbServiceArg) { s.QuicLb = &cmn.QuicLbArg{SidLen: 4, Cr: 8} }},
		{name: "v6 ep", mod: func(s *cmn.LbServiceArg) {}, eps: []cmn.LbEndPointArg{{EpIP: "2001:db8::2"}}},
		{name: "dup ep", mod: func(s *cmn.LbServiceArg) {}, eps: []cmn.LbEndPointArg{{EpIP: "10.0.0.1"}, {EpIP: "10.0.0.1", EpPort: 8443}}},
	}
	for _, tc := range tests {
		s := good
		tc.mod(&s)
		e := eps
		if tc.eps != nil {
			e = tc.eps
		}
		sidLen, cr, err := validateQuicCidRule(&s, e)
		if tc.ok != (err == nil) {
			t.Errorf("%s: err %v, want ok %v", tc.name, err, tc.ok)
		}
		if tc.ok && (sidLen != tc.sidLen || cr != tc.cr) {
			t.Errorf("%s: got sidLen %d cr %d", tc.name, sidLen, cr)
		}
	}
}

func TestQuicCIDUnavailableRejectsRule(t *testing.T) {
	if os.Getenv("LOXILB_TEST_QUIC_CID_OFF") != "1" {
		t.Skip("requires the QUIC_CID=0 build on private bpffs")
	}
	if DpQuicCidAvail() {
		t.Fatal("QUIC CID datapath unexpectedly available")
	}
	service := cmn.LbServiceArg{
		ServIP: "192.0.2.10", ServPort: 443, Proto: "udp", Sel: cmn.LbSelQuicCID,
		QuicLb: &cmn.QuicLbArg{SidLen: 4},
	}
	endpoints := []cmn.LbEndPointArg{{EpIP: "198.51.100.1", EpPort: 443}}
	rc, err := (&RuleH{}).AddLbRule(service, nil, nil, endpoints)
	if rc != RuleArgsErr || err == nil || err.Error() != "quic-cid-args error: datapath built without the selector" {
		t.Fatalf("rc=%d, err=%v, want unavailable selector rule error", rc, err)
	}
}

func TestQuicCIDAdmission(t *testing.T) {
	name := os.Getenv("LOXILB_TEST_QUIC_CID_RETAINED_PIN")
	if name == "" {
		t.Skip("requires the selected datapath objects and a pin on private bpffs")
	}

	// CI selects one case per process because loxiNetInit owns process-wide state.
	tests := map[string]struct {
		egress     bool
		wantAccept bool
	}{
		"default_egress_on":      {egress: true, wantAccept: true},
		"default_egress_off":     {wantAccept: true},
		"compile_off_egress_on":  {egress: true},
		"compile_off_egress_off": {},
	}
	test, ok := tests[name]
	if !ok {
		t.Fatalf("unknown QUIC CID admission case %q", name)
	}

	opts.Opts.NoNlp = true
	opts.Opts.NoAPI = true
	opts.Opts.CPUProfile = "none"
	opts.Opts.K8sAPI = "none"
	opts.Opts.ClusterNodes = "none"
	opts.Opts.EgrHooks = test.egress
	loxiNetInit()
	if mh.zr == nil {
		t.Fatal("loxinet startup failed")
	}

	for _, hook := range []string{"ingress", "egress"} {
		filters, err := exec.Command("tc", "filter", "show", "dev", "llb0", hook).CombinedOutput()
		wantAttached := hook == "ingress" || test.egress
		if err != nil || bytes.Contains(filters, []byte("tc_packet_func")) != wantAttached {
			t.Fatalf("management TC %s want attached=%t: %v\n%s", hook, wantAttached, err, filters)
		}
	}
	if _, _, _, ok := DpQuicCidStatsGet(0); !ok {
		t.Fatal("quic_cid_stats pin could not be opened and read")
	}
	t.Logf("%s: quic_cid_stats pin opened and read after startup", name)

	rule := cmn.LbRuleMod{
		Serv: cmn.LbServiceArg{
			ServIP: "192.0.2.10", ServPort: 443, Proto: "udp", Sel: cmn.LbSelQuicCID,
			QuicLb: &cmn.QuicLbArg{SidLen: 4, Cr: 3},
		},
		Eps: []cmn.LbEndPointArg{{EpIP: "198.51.100.1", EpPort: 443}},
	}
	rc, err := NetAPIInit(false).NetLbRuleAdd(&rule)
	t.Logf("selector-7 admission rc=%d err=%v", rc, err)
	if test.wantAccept {
		if rc != 0 || err != nil {
			t.Fatal("want accepted selector-7 rule")
		}
	} else if rc != RuleArgsErr || err == nil || err.Error() != "quic-cid-args error: datapath built without the selector" {
		t.Fatal("want unavailable selector rule error")
	}
}
