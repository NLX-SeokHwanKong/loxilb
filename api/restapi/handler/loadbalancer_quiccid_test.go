package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
)

type quicCIDPostHooks struct {
	cmn.NetHookInterface
	rule *cmn.LbRuleMod
}

func (h *quicCIDPostHooks) NetLbRuleAdd(rule *cmn.LbRuleMod) (int, error) {
	h.rule = rule
	return 0, nil
}

func TestPostQUICCIDRequiresExplicitParameters(t *testing.T) {
	oldHooks := ApiHooks
	t.Cleanup(func() { ApiHooks = oldHooks })

	tests := []struct {
		name string
		args string
		want *cmn.QuicLbArg
	}{
		{name: "missing quicLb", args: ""},
		{name: "missing sidLen", args: `,"quicLb":{"cr":0}`},
		{name: "missing cr", args: `,"quicLb":{"sidLen":4}`},
		{name: "sidLen 3", args: `,"quicLb":{"sidLen":3,"cr":0}`},
		{name: "sidLen narrowing", args: `,"quicLb":{"sidLen":260,"cr":0}`},
		{name: "negative cr", args: `,"quicLb":{"sidLen":4,"cr":-1}`},
		{name: "cr 8", args: `,"quicLb":{"sidLen":4,"cr":8}`},
		{name: "explicit cr 0", args: `,"quicLb":{"sidLen":4,"cr":0}`, want: &cmn.QuicLbArg{SidLen: 4}},
		{name: "explicit cr 7", args: `,"quicLb":{"sidLen":4,"cr":7}`, want: &cmn.QuicLbArg{SidLen: 4, Cr: 7}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hooks := &quicCIDPostHooks{}
			ApiHooks = hooks
			var attr models.LoadbalanceEntry
			body := `{"serviceArguments":{"externalIP":"192.0.2.10","port":443,"protocol":"udp","sel":7` + tc.args +
				`},"endpoints":[{"endpointIP":"198.51.100.1","targetPort":443,"weight":1}]}`
			if err := json.Unmarshal([]byte(body), &attr); err != nil {
				t.Fatal(err)
			}
			params := operations.PostConfigLoadbalancerParams{
				HTTPRequest: httptest.NewRequest(http.MethodPost, "/netlox/v1/config/loadbalancer", nil),
				Attr:        &attr,
			}
			recorder := httptest.NewRecorder()
			ConfigPostLoadbalancer(params, nil).WriteResponse(recorder, runtime.JSONProducer())
			if tc.want == nil {
				if recorder.Code != http.StatusBadRequest || hooks.rule != nil {
					t.Fatalf("got HTTP %d, rule submitted: %t, body: %s", recorder.Code, hooks.rule != nil, recorder.Body)
				}
				return
			}
			if recorder.Code != http.StatusOK || hooks.rule == nil || hooks.rule.Serv.QuicLb == nil ||
				*hooks.rule.Serv.QuicLb != *tc.want {
				t.Fatalf("got HTTP %d and rule %+v, want parameters %+v", recorder.Code, hooks.rule, tc.want)
			}
		})
	}
}
