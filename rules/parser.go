package rules

import (
	"fmt"

	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/rules/logic"
	RP "github.com/metacubex/mihomo/rules/provider"
)

func ParseRule(tp, payload, target string, params []string, subRules map[string][]C.Rule) (C.Rule, error) {
	return parseRule(tp, payload, target, params, subRules, nil)
}

// WithGeo binds resource-specific leaves including those below logic rules.
func WithGeo(geo RC.ParseRuleFunc) RC.ParseRuleFunc {
	if geo == nil {
		return ParseRule
	}
	var parse RC.ParseRuleFunc
	parse = func(tp, payload, target string, params []string, subRules map[string][]C.Rule) (C.Rule, error) {
		switch tp {
		case "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN":
			return geo(tp, payload, target, params, subRules)
		default:
			return parseRule(tp, payload, target, params, subRules, parse)
		}
	}
	return parse
}

func parseRule(tp, payload, target string, params []string, subRules map[string][]C.Rule, nested RC.ParseRuleFunc) (parsed C.Rule, parseErr error) {
	if nested == nil {
		nested = ParseRule
	}
	if tp != "MATCH" && payload == "" { // only MATCH allowed doesn't contain payload
		return nil, fmt.Errorf("missing subsequent parameters: %s", tp)
	}

	switch tp {
	case "DOMAIN":
		parsed = RC.NewDomain(payload, target)
	case "DOMAIN-SUFFIX":
		parsed = RC.NewDomainSuffix(payload, target)
	case "DOMAIN-KEYWORD":
		parsed = RC.NewDomainKeyword(payload, target)
	case "DOMAIN-REGEX":
		parsed, parseErr = RC.NewDomainRegex(payload, target)
	case "DOMAIN-WILDCARD":
		parsed, parseErr = RC.NewDomainWildcard(payload, target)
	case "GEOSITE":
		parsed, parseErr = RC.NewGEOSITE(payload, target)
	case "GEOIP":
		isSrc, noResolve := RC.ParseParams(params)
		parsed, parseErr = RC.NewGEOIP(payload, target, isSrc, noResolve)
	case "SRC-GEOIP":
		parsed, parseErr = RC.NewGEOIP(payload, target, true, true)
	case "IP-ASN":
		isSrc, noResolve := RC.ParseParams(params)
		parsed, parseErr = RC.NewIPASN(payload, target, isSrc, noResolve)
	case "SRC-IP-ASN":
		parsed, parseErr = RC.NewIPASN(payload, target, true, true)
	case "IP-CIDR", "IP-CIDR6":
		isSrc, noResolve := RC.ParseParams(params)
		parsed, parseErr = RC.NewIPCIDR(payload, target, RC.WithIPCIDRSourceIP(isSrc), RC.WithIPCIDRNoResolve(noResolve))
	case "SRC-IP-CIDR":
		parsed, parseErr = RC.NewIPCIDR(payload, target, RC.WithIPCIDRSourceIP(true), RC.WithIPCIDRNoResolve(true))
	case "IP-SUFFIX":
		isSrc, noResolve := RC.ParseParams(params)
		parsed, parseErr = RC.NewIPSuffix(payload, target, isSrc, noResolve)
	case "SRC-IP-SUFFIX":
		parsed, parseErr = RC.NewIPSuffix(payload, target, true, true)
	case "SRC-PORT":
		parsed, parseErr = RC.NewPort(payload, target, C.SrcPort)
	case "DST-PORT":
		parsed, parseErr = RC.NewPort(payload, target, C.DstPort)
	case "IN-PORT":
		parsed, parseErr = RC.NewPort(payload, target, C.InPort)
	case "DSCP":
		parsed, parseErr = RC.NewDSCP(payload, target)
	case "PROCESS-NAME":
		parsed, parseErr = RC.NewProcess(payload, target, C.ProcessName)
	case "PROCESS-PATH":
		parsed, parseErr = RC.NewProcess(payload, target, C.ProcessPath)
	case "PROCESS-NAME-REGEX":
		parsed, parseErr = RC.NewProcess(payload, target, C.ProcessNameRegex)
	case "PROCESS-PATH-REGEX":
		parsed, parseErr = RC.NewProcess(payload, target, C.ProcessPathRegex)
	case "PROCESS-NAME-WILDCARD":
		parsed, parseErr = RC.NewProcess(payload, target, C.ProcessNameWildcard)
	case "PROCESS-PATH-WILDCARD":
		parsed, parseErr = RC.NewProcess(payload, target, C.ProcessPathWildcard)
	case "NETWORK":
		parsed, parseErr = RC.NewNetworkType(payload, target)
	case "UID":
		parsed, parseErr = RC.NewUid(payload, target)
	case "IN-TYPE":
		parsed, parseErr = RC.NewInType(payload, target)
	case "IN-USER":
		parsed, parseErr = RC.NewInUser(payload, target)
	case "IN-NAME":
		parsed, parseErr = RC.NewInName(payload, target)
	case "REMATCH-NAME":
		parsed, parseErr = RC.NewRematchName(payload, target)
	case "SUB-RULE":
		parsed, parseErr = logic.NewSubRule(payload, target, subRules, nested)
	case "AND":
		parsed, parseErr = logic.NewAND(payload, target, nested)
	case "OR":
		parsed, parseErr = logic.NewOR(payload, target, nested)
	case "NOT":
		parsed, parseErr = logic.NewNOT(payload, target, nested)
	case "RULE-SET":
		isSrc, noResolve := RC.ParseParams(params)
		parsed, parseErr = RP.NewRuleSet(payload, target, isSrc, noResolve)
	case "MATCH":
		parsed = RC.NewMatch(target)
		parseErr = nil
	default:
		parseErr = fmt.Errorf("unsupported rule type: %s", tp)
	}

	if parseErr != nil {
		return nil, parseErr
	}

	return
}

var _ RC.ParseRuleFunc = ParseRule
