package config

import (
	R "github.com/metacubex/mihomo/rules"
	RC "github.com/metacubex/mihomo/rules/common"
)

const (
	DefaultCountryGeoURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
	DefaultSiteGeoURL    = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
)

func IsGeoRule(kind string) bool {
	switch kind {
	case "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN":
		return true
	default:
		return false
	}
}

func resourceRuleParser(raw *RawConfig, enabled bool) RC.ParseRuleFunc {
	if !enabled && raw.MobileGeoInactive != nil {
		return R.WithGeo(raw.MobileGeoInactive)
	}
	return R.WithGeo(raw.MobileGeo)
}

func geositeRule(parse RC.ParseRuleFunc, country, adapter string) (*RC.GEOSITE, error) {
	parsed, err := parse("GEOSITE", country, adapter, nil, nil)
	if err != nil {
		return nil, err
	}
	return parsed.(*RC.GEOSITE), nil
}

func geoipRule(parse RC.ParseRuleFunc, country, adapter string, noResolve bool) (*RC.GEOIP, error) {
	var params []string
	if noResolve {
		params = []string{"no-resolve"}
	}
	parsed, err := parse("GEOIP", country, adapter, params, nil)
	if err != nil {
		return nil, err
	}
	return parsed.(*RC.GEOIP), nil
}
