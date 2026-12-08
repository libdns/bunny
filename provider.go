package bunny

import (
	"context"
	"strings"
	"sync"

	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with Bunny.net
type Provider struct {
	// AccessKey is the Bunny.net API key - see https://docs.bunny.net/reference/bunnynet-api-overview
	AccessKey string                        `json:"access_key"`
	Debug     bool                          `json:"debug"`
	Logger    func(string, []libdns.Record) `json:"-"`

	// ZoneIDs optionally limits the provider to these Bunny.net DNS zone IDs.
	// When set, zones are fetched by ID and never listed or searched, which is
	// required for API keys that are limited to selected DNS zones: those keys
	// cannot list zones. Requests for a domain outside these zones fail, and
	// so does every request while one of these zones cannot be fetched. A
	// non-nil empty list allows no zones at all. Set ZoneIDs before first use.
	ZoneIDs []int `json:"zone_ids,omitzero"`

	zones     map[string]bunnyZone `json:"-"`
	zonesByID map[int]bunnyZone    `json:"-"`
	zonesMu   sync.Mutex

	// apiBase overrides the API base URL in tests.
	apiBase string
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, domain string) ([]libdns.Record, error) {
	zone, err := p.getZone(ctx, unFQDN(domain))
	if err != nil {
		return nil, err
	}

	records, err := p.getAllRecords(ctx, zone)
	if err != nil {
		return nil, err
	}

	return records, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, domain string, records []libdns.Record) ([]libdns.Record, error) {
	zone, err := p.getZone(ctx, unFQDN(domain))
	if err != nil {
		return nil, err
	}

	var appendedRecords []libdns.Record
	for _, record := range records {
		newRecord, err := p.createRecord(ctx, zone, record)
		if err != nil {
			return nil, err
		}
		appendedRecords = append(appendedRecords, newRecord)
	}

	return appendedRecords, nil
}

// SetRecords sets the records in the zone, either by updating existing records or creating new ones.
// It returns the updated records.
func (p *Provider) SetRecords(ctx context.Context, domain string, records []libdns.Record) ([]libdns.Record, error) {
	prevs, err := p.GetRecords(ctx, domain)
	if err != nil {
		return nil, err
	}

	toDelete := []libdns.Record{}
	for _, prev := range prevs {
		for _, new := range records {
			if prev.RR().Name == new.RR().Name && prev.RR().Type == new.RR().Type {
				toDelete = append(toDelete, prev)
			}
		}
	}

	p.DeleteRecords(ctx, domain, toDelete)
	setRecords, err := p.AppendRecords(ctx, domain, records)

	return setRecords, err
}

// DeleteRecords deletes the records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, domain string, records []libdns.Record) ([]libdns.Record, error) {
	zone, err := p.getZone(ctx, unFQDN(domain))
	if err != nil {
		return nil, err
	}

	for _, record := range records {
		err := p.deleteRecord(ctx, zone, record)
		if err != nil {
			return nil, err
		}
	}

	return records, nil
}

// ListZones returns the list of available DNS zones.
//
// With ZoneIDs set, it returns those zones without listing all zones.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	bunnyZones, err := p.listZones(ctx)
	if err != nil {
		return nil, err
	}

	zones := make([]libdns.Zone, len(bunnyZones))
	for i, bunnyZone := range bunnyZones {
		zones[i] = libdns.Zone{
			Name: bunnyZone.Domain,
		}
	}

	return zones, nil
}

func (p *Provider) listZones(ctx context.Context) ([]bunnyZone, error) {
	if p.ZoneIDs == nil {
		return p.getAllZones(ctx)
	}

	p.zonesMu.Lock()
	defer p.zonesMu.Unlock()

	return p.getConfiguredZones(ctx)
}

// unFQDN trims any trailing "." from fqdn. Bunny.net's API does not use FQDNs.
func unFQDN(fqdn string) string {
	return strings.TrimSuffix(fqdn, ".")
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
