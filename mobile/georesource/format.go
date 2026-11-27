package georesource

import (
	"errors"
	"net/netip"

	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/oschwald/maxminddb-golang"
	"google.golang.org/protobuf/proto"
)

type Kind string

const (
	GeoIP   Kind = "geoip"
	GeoSite Kind = "geosite"
	Country Kind = "mmdb"
	ASN     Kind = "asn"
)

func (kind Kind) valid() bool {
	return kind == GeoIP || kind == GeoSite || kind == Country || kind == ASN
}

var ErrFormat = errors.New("GEO_FORMAT_INVALID")

// Verify checks the selected format. DAT encodings overlap at the envelope,
// so their native leaf types must also be readable. MMDB follows native
// open-time validation and distinguishes the supported ASN layouts.
func Verify(kind Kind, data []byte) error {
	if len(data) == 0 {
		return ErrFormat
	}
	switch kind {
	case GeoIP:
		var ip router.GeoIPList
		if proto.Unmarshal(data, &ip) != nil || len(ip.Entry) == 0 {
			return ErrFormat
		}
		hasRecords := false
		for _, entry := range ip.Entry {
			if entry.CountryCode == "" {
				return ErrFormat
			}
			for _, cidr := range entry.Cidr {
				address, ok := netip.AddrFromSlice(cidr.Ip)
				if !ok || cidr.Prefix > uint32(address.BitLen()) {
					return ErrFormat
				}
				hasRecords = true
			}
		}
		if !hasRecords {
			return ErrFormat
		}
	case GeoSite:
		var sites router.GeoSiteList
		if proto.Unmarshal(data, &sites) != nil || len(sites.Entry) == 0 {
			return ErrFormat
		}
		hasRecords := false
		for _, entry := range sites.Entry {
			if entry.CountryCode == "" {
				return ErrFormat
			}
			for _, domain := range entry.Domain {
				if domain.Value == "" || domain.Type < router.Domain_Plain || domain.Type > router.Domain_Full {
					return ErrFormat
				}
				hasRecords = true
			}
		}
		if !hasRecords {
			return ErrFormat
		}
	case Country, ASN:
		reader, err := maxminddb.FromBytes(data)
		if err != nil {
			return ErrFormat
		}
		asn := isASN(reader.Metadata.DatabaseType)
		valid := reader.Metadata.DatabaseType != "" && asn == (kind == ASN)
		if reader.Close() != nil || !valid {
			return ErrFormat
		}
	default:
		return ErrFormat
	}
	return nil
}

func isASN(databaseType string) bool {
	switch databaseType {
	case "GeoLite2-ASN", "DBIP-ASN-Lite (compat=GeoLite2-ASN)", "ipinfo generic_asn_free.mmdb":
		return true
	default:
		return false
	}
}
