//go:build with_gvisor

package vpntun

import (
	"strings"
	"testing"
)

func TestInspectionPageBudgetPreservesCompleteRulePayloadAndConnectionChain(t *testing.T) {
	name := strings.Repeat("<", 100000) // JSON escaping expands the serialized frame
	rules := InspectionReply{Rules: []InspectionRule{{Index: 7, Payload: name}, {Index: 21, Payload: name}}}
	rules.fitPage()
	if len(rules.Rules) != 1 || rules.Rules[0].Payload != name || rules.Next != "21" || rules.Code != "" {
		t.Fatal("rule did not fit its first page intact")
	}
	hops := []string{name, "DIRECT"}
	conns := InspectionReply{Connections: []InspectionConnection{{ID: "first", Chain: hops}, {ID: "second", Chain: hops}}}
	conns.fitPage()
	if len(conns.Connections) != 1 || conns.Connections[0].Chain[0] != name || conns.Next != "first" || conns.Code != "" {
		t.Fatal("connection did not fit its first page intact")
	}
	large := InspectionReply{Rules: []InspectionRule{{Index: 0, Payload: strings.Repeat("<", 200000)}}}
	large.fitPage()
	if large.Code != "INSPECTION_REPLY_INVALID" || len(large.Rules) != 0 || large.Next != "" {
		t.Fatal("oversized individual row reported as an empty result")
	}
}
