package profile

import (
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/georesource"
)

func GeoSettings(raw *config.RawConfig) georesource.Settings {
	return georesource.Settings{Loader: raw.GeodataLoader, Matcher: raw.GeositeMatcher, DATMode: raw.GeodataMode,
		PackagedSources: packagedGeoSources(raw), Sources: map[georesource.Kind]string{
			georesource.GeoIP: raw.GeoXUrl.GeoIp, georesource.GeoSite: raw.GeoXUrl.GeoSite,
			georesource.Country: raw.GeoXUrl.Mmdb, georesource.ASN: raw.GeoXUrl.ASN,
		}}
}

func planGeo(raw *config.RawConfig) func() []georesource.Kind {
	required := make(map[georesource.Kind]bool)
	parse := georesource.Parser(nil, raw.GeodataMode)
	raw.MobileGeoInactive = parse
	raw.MobileGeo = func(tp, payload, target string, params []string, subRules map[string][]C.Rule) (C.Rule, error) {
		kind := georesource.RuleKind(tp, payload, raw.GeodataMode)
		required[kind] = true
		return parse(tp, payload, target, params, subRules)
	}
	return func() []georesource.Kind {
		var packageGeo []georesource.Kind
		for _, kind := range packagedGeoSources(raw) {
			if required[kind] {
				packageGeo = append(packageGeo, kind)
			}
		}
		return packageGeo
	}
}

func packagedGeoSources(raw *config.RawConfig) []georesource.Kind {
	var kinds []georesource.Kind
	if raw.GeoXUrl.Mmdb == config.DefaultCountryGeoURL {
		kinds = append(kinds, georesource.Country)
	}
	if raw.GeoXUrl.GeoSite == config.DefaultSiteGeoURL {
		kinds = append(kinds, georesource.GeoSite)
	}
	return kinds
}
