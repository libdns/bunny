package bunny

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// fakeBunny is a minimal stand-in for the Bunny DNS API. Zones listed in
// allowed behave like a scoped API key limited to those zones: every other
// zone, and the zone list/search endpoints, answer 403.
type fakeBunny struct {
	t       *testing.T
	zones   map[int]string // zone ID -> domain
	allowed map[int]bool   // nil: account key with access to everything

	mu       sync.Mutex
	requests []string
	records  map[int][]bunnyRecord
	nextID   int
}

func newFakeBunny(t *testing.T, zones map[int]string, allowed ...int) (*fakeBunny, *Provider) {
	t.Helper()

	f := &fakeBunny{t: t, zones: zones, records: map[int][]bunnyRecord{}, nextID: 100}
	if len(allowed) > 0 {
		f.allowed = map[int]bool{}
		for _, id := range allowed {
			f.allowed[id] = true
		}
	}

	server := httptest.NewServer(f)
	t.Cleanup(server.Close)

	return f, &Provider{AccessKey: "test-key", apiBase: server.URL}
}

func (f *fakeBunny) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())

	if r.Header.Get("AccessKey") != "test-key" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) == 0 || parts[0] != "dnszone" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	if len(parts) == 1 {
		if f.allowed != nil {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"ErrorKey":"scopedApiKey.forbidden"}`)
			return
		}
		search := r.URL.Query().Get("search")
		items := []bunnyZone{}
		for id, domain := range f.zones {
			if search == "" || strings.Contains(domain, search) {
				items = append(items, bunnyZone{ID: id, Domain: domain})
			}
		}
		f.writeJSON(w, map[string]any{"Items": items})
		return
	}

	var id int
	if _, err := fmt.Sscanf(parts[1], "%d", &id); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	domain, ok := f.zones[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if f.allowed != nil && !f.allowed[id] {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	switch {
	case len(parts) == 2 && r.Method == http.MethodGet:
		f.writeJSON(w, map[string]any{"Id": id, "Domain": domain, "Records": f.records[id]})
	case len(parts) == 3 && parts[2] == "records" && r.Method == http.MethodPut:
		var rec bunnyRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.nextID++
		rec.ID = f.nextID
		f.records[id] = append(f.records[id], rec)
		w.WriteHeader(http.StatusCreated)
		f.writeJSON(w, rec)
	case len(parts) == 4 && parts[2] == "records" && r.Method == http.MethodDelete:
		var recordID int
		fmt.Sscanf(parts[3], "%d", &recordID)
		kept := f.records[id][:0]
		for _, rec := range f.records[id] {
			if rec.ID != recordID {
				kept = append(kept, rec)
			}
		}
		f.records[id] = kept
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeBunny) writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		f.t.Errorf("encoding fake response: %v", err)
	}
}

func (f *fakeBunny) requestLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fakeBunny) count(prefix string) int {
	n := 0
	for _, req := range f.requestLog() {
		if strings.HasPrefix(req, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeBunny) assertNoListing(t *testing.T) {
	t.Helper()
	for _, req := range f.requestLog() {
		if strings.HasPrefix(req, "GET /dnszone?") || req == "GET /dnszone" {
			t.Errorf("unexpected zone list/search request: %s", req)
		}
	}
}

func (f *fakeBunny) zoneRecords(id int) []bunnyRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bunnyRecord(nil), f.records[id]...)
}

var challenge = libdns.TXT{Name: "_acme-challenge", TTL: 2 * time.Minute, Text: "token-1"}

func TestZoneIDs_AppendAndDeleteWithScopedKey(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{822960: "example.be", 886712: "example.dev"}, 822960)
	p.ZoneIDs = []int{822960}
	ctx := context.Background()

	added, err := p.AppendRecords(ctx, "example.be.", []libdns.Record{challenge})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(added) != 1 || added[0].RR().Name != "_acme-challenge" {
		t.Fatalf("unexpected appended records: %v", added)
	}
	if got := f.zoneRecords(822960); len(got) != 1 || got[0].Name != "_acme-challenge" || got[0].Value != "token-1" {
		t.Fatalf("record not stored in zone 822960: %+v", got)
	}

	if _, err := p.DeleteRecords(ctx, "example.be.", []libdns.Record{challenge}); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if got := f.zoneRecords(822960); len(got) != 0 {
		t.Fatalf("record not deleted: %+v", got)
	}

	f.assertNoListing(t)
}

func TestZoneIDs_WildcardAndApexChallengesCoexist(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be"}, 1)
	p.ZoneIDs = []int{1}
	ctx := context.Background()
	second := libdns.TXT{Name: "_acme-challenge", TTL: 2 * time.Minute, Text: "token-2"}

	if _, err := p.AppendRecords(ctx, "example.be.", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AppendRecords(ctx, "example.be.", []libdns.Record{second}); err != nil {
		t.Fatal(err)
	}
	if got := f.zoneRecords(1); len(got) != 2 {
		t.Fatalf("expected both TXT values, got %+v", got)
	}

	if _, err := p.DeleteRecords(ctx, "example.be.", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}
	if got := f.zoneRecords(1); len(got) != 1 || got[0].Value != "token-2" {
		t.Fatalf("deleting one value must keep the other, got %+v", got)
	}
}

func TestZoneIDs_SubdomainUsesNameBase(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be"}, 1)
	p.ZoneIDs = []int{1}

	if _, err := p.AppendRecords(context.Background(), "stg.example.be", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}

	got := f.zoneRecords(1)
	if len(got) != 1 || got[0].Name != "_acme-challenge.stg" {
		t.Fatalf("expected record name relative to the zone apex, got %+v", got)
	}

	records, err := p.GetRecords(context.Background(), "stg.example.be")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].RR().Name != "_acme-challenge" {
		t.Fatalf("expected record name relative to the requested domain, got %v", records)
	}
}

func TestZoneIDs_MostSpecificZoneWins(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be", 2: "sub.example.be"}, 1, 2)
	p.ZoneIDs = []int{1, 2}
	ctx := context.Background()

	if _, err := p.AppendRecords(ctx, "sub.example.be", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AppendRecords(ctx, "EXAMPLE.be", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}

	if got := f.zoneRecords(2); len(got) != 1 || got[0].Name != "_acme-challenge" {
		t.Fatalf("sub.example.be record must go to zone 2, got %+v", got)
	}
	if got := f.zoneRecords(1); len(got) != 1 || got[0].Name != "_acme-challenge" {
		t.Fatalf("example.be record must go to zone 1, got %+v", got)
	}
}

func TestZoneIDs_DomainOutsideConfiguredZonesFails(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be", 2: "example.dev"})
	p.ZoneIDs = []int{1}

	_, err := p.AppendRecords(context.Background(), "example.dev", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "not in any configured zone (1=example.be)") {
		t.Fatalf("expected out-of-zone error, got %v", err)
	}
	if n := f.count("PUT "); n != 0 {
		t.Fatalf("expected no writes, got %d", n)
	}
	f.assertNoListing(t)
}

func TestZoneIDs_InaccessibleZoneFails(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be", 2: "sub.example.be"}, 1)
	p.ZoneIDs = []int{1, 2}

	_, err := p.AppendRecords(context.Background(), "sub.example.be", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "fetching configured zone ID 2: Forbidden (403)") {
		t.Fatalf("expected error for zone 2, got %v", err)
	}
	if n := f.count("PUT "); n != 0 {
		t.Fatalf("must not fall back to the parent zone, got %d write(s)", n)
	}
	f.assertNoListing(t)
}

func TestZoneIDs_InvalidID(t *testing.T) {
	_, p := newFakeBunny(t, map[int]string{1: "example.be"})
	p.ZoneIDs = []int{0}

	if _, err := p.GetRecords(context.Background(), "example.be"); err == nil || !strings.Contains(err.Error(), "invalid zone ID 0") {
		t.Fatalf("expected invalid zone ID error, got %v", err)
	}
}

func TestZoneIDs_ZoneFetchedOnce(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be"}, 1)
	p.ZoneIDs = []int{1, 1}
	ctx := context.Background()

	for _, domain := range []string{"example.be", "a.example.be", "b.example.be"} {
		if _, err := p.AppendRecords(ctx, domain, []libdns.Record{challenge}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.ListZones(ctx); err != nil {
		t.Fatal(err)
	}

	if n := f.count("GET /dnszone/1"); n != 1 {
		t.Fatalf("expected the configured zone to be fetched once, got %d: %v", n, f.requestLog())
	}
}

func TestZoneIDs_ListZones(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be", 2: "example.dev", 3: "other.io"}, 1, 2)
	p.ZoneIDs = []int{2, 1}

	zones, err := p.ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 2 || zones[0].Name != "example.dev" || zones[1].Name != "example.be" {
		t.Fatalf("expected the configured zones, got %v", zones)
	}
	f.assertNoListing(t)
}

func TestZoneIDs_EmptyListAllowsNoZones(t *testing.T) {
	// An account key: without the fail-closed check, an empty list would
	// fall back to searching and could write to any zone.
	f, p := newFakeBunny(t, map[int]string{1: "example.be"})
	p.ZoneIDs = []int{}

	_, err := p.AppendRecords(context.Background(), "example.be", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "ZoneIDs is set but empty") {
		t.Fatalf("expected empty ZoneIDs error, got %v", err)
	}
	zones, err := p.ListZones(context.Background())
	if err != nil || len(zones) != 0 {
		t.Fatalf("expected no zones, got %v (err %v)", zones, err)
	}
	if reqs := f.requestLog(); len(reqs) != 0 {
		t.Fatalf("expected no API requests, got %v", reqs)
	}
}

func TestZoneIDs_NarrowedListIsHonored(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be", 2: "example.dev"})
	p.ZoneIDs = []int{1, 2}
	if _, err := p.AppendRecords(context.Background(), "example.dev", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}

	p.ZoneIDs = []int{1}
	_, err := p.AppendRecords(context.Background(), "example.dev", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "not in any configured zone (1=example.be)") {
		t.Fatalf("expected out-of-zone error after narrowing ZoneIDs, got %v", err)
	}
	if n := f.count("PUT "); n != 1 {
		t.Fatalf("expected only the first write, got %d", n)
	}
}

func TestZoneIDs_ConcurrentChallengesFetchZoneOnce(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be"}, 1)
	p.ZoneIDs = []int{1}

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := libdns.TXT{Name: "_acme-challenge", Text: fmt.Sprintf("token-%d", i)}
			if _, err := p.AppendRecords(context.Background(), "example.be", []libdns.Record{rec}); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if n := f.count("GET /dnszone/1"); n != 1 {
		t.Fatalf("expected one zone fetch, got %d", n)
	}
	if n := f.count("PUT "); n != 20 {
		t.Fatalf("expected 20 writes, got %d", n)
	}
	f.assertNoListing(t)
}

func TestZoneIDs_MatchesOnLabelBoundary(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be"}, 1)
	p.ZoneIDs = []int{1}

	_, err := p.AppendRecords(context.Background(), "notexample.be", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "not in any configured zone") {
		t.Fatalf("expected out-of-zone error, got %v", err)
	}
	if n := f.count("PUT "); n != 0 {
		t.Fatalf("expected no writes, got %d", n)
	}
}

func TestZoneIDs_EmptyListSurvivesJSON(t *testing.T) {
	data, err := json.Marshal(&Provider{ZoneIDs: []int{}})
	if err != nil {
		t.Fatal(err)
	}
	var p Provider
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	if p.ZoneIDs == nil {
		t.Fatalf("empty ZoneIDs became nil (unrestricted) after a JSON round trip: %s", data)
	}

	data, err = json.Marshal(&Provider{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "zone_ids") {
		t.Fatalf("unset ZoneIDs should be omitted: %s", data)
	}
}

func TestWithoutZoneIDs_SearchesZones(t *testing.T) {
	f, p := newFakeBunny(t, map[int]string{1: "example.be", 2: "example.dev"})

	if _, err := p.AppendRecords(context.Background(), "example.dev", []libdns.Record{challenge}); err != nil {
		t.Fatal(err)
	}

	if n := f.count("GET /dnszone?search=example.dev"); n != 1 {
		t.Fatalf("expected one zone search, got %v", f.requestLog())
	}
	if got := f.zoneRecords(2); len(got) != 1 {
		t.Fatalf("expected record in zone 2, got %+v", got)
	}
}

func TestWithoutZoneIDs_ScopedKeyErrorExplainsZoneIDs(t *testing.T) {
	_, p := newFakeBunny(t, map[int]string{1: "example.be"}, 1)

	_, err := p.AppendRecords(context.Background(), "example.be", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "Forbidden (403)") || !strings.Contains(err.Error(), "set ZoneIDs") {
		t.Fatalf("expected a hint about ZoneIDs, got %v", err)
	}

	_, err = p.ListZones(context.Background())
	if err == nil || !strings.Contains(err.Error(), "set ZoneIDs") {
		t.Fatalf("expected a hint about ZoneIDs from ListZones, got %v", err)
	}
}

func TestWithoutZoneIDs_InvalidKeyGetsNoScopedHint(t *testing.T) {
	_, p := newFakeBunny(t, map[int]string{1: "example.be"})
	p.AccessKey = "wrong-key"

	_, err := p.AppendRecords(context.Background(), "example.be", []libdns.Record{challenge})
	if err == nil || !strings.Contains(err.Error(), "Unauthorized (401)") || strings.Contains(err.Error(), "ZoneIDs") {
		t.Fatalf("expected a plain 401 error, got %v", err)
	}
}
