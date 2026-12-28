package onlydns_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onlydns/onlydns-sdk-go"
)

func TestClientAuthMissing(t *testing.T) {
	t.Setenv("ONLYDNS_API_TOKEN", "")

	_, err := onlydns.NewClient("")
	if err == nil {
		t.Fatalf("expected error when token is missing")
	}
}

func TestListDomains(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test_token" {
			t.Errorf("unexpected auth header: %s", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/dns" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode([]string{"example.com", "example.net"})
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	domains, err := client.ListDomains(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(domains) != 2 || domains[0] != "example.com" {
		t.Errorf("unexpected domains returned: %v", domains)
	}
}

func TestAddRecordHelper(t *testing.T) {
	var changes []onlydns.DNSRecordChange

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/dns/example.com/records" {
			json.NewEncoder(w).Encode([]onlydns.DNSRecord{
				{Name: "mail", Type: onlydns.RecordTypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			})
			return
		}
		if r.Method == "PATCH" && r.URL.Path == "/dns/example.com/records" {
			json.NewDecoder(r.Body).Decode(&changes)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	updated, err := client.AddRecord(context.Background(), "example.com", "mail", onlydns.RecordTypeA, []string{"192.0.2.2"}, 600)
	if err != nil {
		t.Fatalf("failed to add record: %v", err)
	}

	if len(updated) != 1 {
		t.Fatalf("expected 1 record group, got %d", len(updated))
	}
	if len(updated[0].Records) != 2 || updated[0].Records[1] != "192.0.2.2" {
		t.Errorf("unexpected records: %v", updated[0].Records)
	}
	if updated[0].TTL != 600 {
		t.Errorf("expected TTL 600, got %d", updated[0].TTL)
	}
	if len(changes) != 1 || changes[0].Action != onlydns.RecordActionModify || changes[0].Name != "mail.example.com." || len(changes[0].Records) != 2 {
		t.Errorf("unexpected changes sent: %+v", changes)
	}
}

func TestFindRecords(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/dns/example.com/records" {
			json.NewEncoder(w).Encode([]onlydns.DNSRecord{
				{Name: "api.example.com.", Type: onlydns.RecordTypeA, TTL: 300, Records: []string{"192.0.2.1"}},
				{Name: "mail.example.com.", Type: onlydns.RecordTypeA, TTL: 300, Records: []string{"192.0.2.25"}},
				{Name: "www.example.com.", Type: onlydns.RecordTypeCNAME, TTL: 600, Records: []string{"example.com."}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	val := "192.0.2.25"
	found, err := client.FindRecords(context.Background(), "example.com", nil, nil, &val)
	if err != nil {
		t.Fatalf("failed to find records: %v", err)
	}
	if len(found) != 1 || found[0].Name != "mail.example.com." {
		t.Errorf("expected mail record, got: %+v", found)
	}

	nameSub := "mail"
	foundName, err := client.FindRecords(context.Background(), "example.com", &nameSub, nil, nil)
	if err != nil {
		t.Fatalf("failed to find records by name substring: %v", err)
	}
	if len(foundName) != 1 || foundName[0].Name != "mail.example.com." {
		t.Errorf("expected mail record by substring, got: %+v", foundName)
	}

	allSub := "example"
	foundAll, err := client.FindRecords(context.Background(), "example.com", &allSub, nil, nil)
	if err != nil {
		t.Fatalf("failed to find all records by domain substring: %v", err)
	}
	if len(foundAll) != 3 {
		t.Errorf("expected 3 records, got %d", len(foundAll))
	}
}

func TestTSIGOperations(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/dns/tsig" {
			json.NewEncoder(w).Encode(onlydns.TsigKey{
				Name:      "key-1",
				Algorithm: onlydns.TsigAlgorithmHmacSHA256,
				Key:       "secret123",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	key, err := client.CreateTsigKey(context.Background(), onlydns.TsigAlgorithmHmacSHA256)
	if err != nil {
		t.Fatalf("failed to create tsig key: %v", err)
	}

	if key.Name != "key-1" || key.Algorithm != onlydns.TsigAlgorithmHmacSHA256 {
		t.Errorf("unexpected key created: %+v", key)
	}
}

func TestCreateDomain(t *testing.T) {
	var createdReq onlydns.CreateDomainRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/dns" {
			json.NewDecoder(r.Body).Decode(&createdReq)
			w.WriteHeader(http.StatusCreated)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	err = client.CreateDomain(context.Background(), "newexample.com")
	if err != nil {
		t.Fatalf("unexpected error creating domain: %v", err)
	}

	if createdReq.Domain != "newexample.com" {
		t.Errorf("expected domain newexample.com, got %s", createdReq.Domain)
	}
}

func TestDNSSECOperations(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/dns/example.com/dnssec" {
			json.NewEncoder(w).Encode(onlydns.DNSSECStatus{
				Enabled:    true,
				Nsec3param: "1 0 10 12345678",
				Keys: []onlydns.DNSSECDsKey{
					{
						KeyTag:     2371,
						Algorithm:  onlydns.DNSSECKeyAlgorithmECDSAP256SHA256,
						DigestType: onlydns.DNSSECKeyDigestTypeSHA256,
						Digest:     "abc123def456",
					},
				},
			})
			return
		}
		if r.Method == "POST" && r.URL.Path == "/dns/example.com/dnssec" {
			w.WriteHeader(http.StatusCreated)
			return
		}
		if r.Method == "DELETE" && r.URL.Path == "/dns/example.com/dnssec" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	status, err := client.GetDnssecStatus(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error getting dnssec status: %v", err)
	}

	if !status.Enabled || status.Nsec3param != "1 0 10 12345678" || len(status.Keys) != 1 {
		t.Errorf("unexpected dnssec status: %+v", status)
	}
	if status.Keys[0].KeyTag != 2371 || status.Keys[0].Algorithm != onlydns.DNSSECKeyAlgorithmECDSAP256SHA256 {
		t.Errorf("unexpected key details: %+v", status.Keys[0])
	}

	if err := client.EnableDnssec(context.Background(), "example.com"); err != nil {
		t.Fatalf("unexpected error enabling dnssec: %v", err)
	}

	if err := client.DisableDnssec(context.Background(), "example.com"); err != nil {
		t.Fatalf("unexpected error disabling dnssec: %v", err)
	}
}

func TestAccountOperations(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/account" {
			active := "2024-01-01T00:00:00+00:00"
			json.NewEncoder(w).Encode(onlydns.AccountInfo{
				AccountID:   "018f1234-5678-7000-8000-000000000001",
				ActiveAt:    &active,
				CompanyName: "Acme Corporation",
				FirstName:   "Jane",
				LastName:    "Doe",
				Address: &onlydns.AccountPostalAddress{
					Street1:    "123 Innovation Way",
					City:       "Austin",
					State:      "TX",
					CountryID:  "US",
					PostalCode: "78701",
				},
				Package: &onlydns.BillingPackage{
					ID:          "018f1234-5678-7000-8000-000000000002",
					Description: "Enterprise Tier",
					Amount:      49.99,
					Features: onlydns.BillingPackageFeatures{
						Domains:   50,
						Records:   5000,
						Queries:   1000000,
						DNSSEC:    true,
						TSIG:      true,
						Proxy:     true,
						CustomSSO: true,
					},
				},
			})
			return
		}

		if r.Method == "GET" && r.URL.Path == "/account/oidc" {
			accID := "018f1234-5678-7000-8000-000000000001"
			disc := "https://idp.example.com/.well-known/openid-configuration"
			cid := "client-123"
			masked := "secr*****"
			json.NewEncoder(w).Encode(onlydns.AccountOidcResponse{
				Configured:            true,
				AccountID:             &accID,
				DiscoveryURL:          &disc,
				ClientID:              &cid,
				ClientSecretMasked:    &masked,
				EnforceSSO:            false,
				BreakGlassAdminsCount: 1,
				CanEnforceSSO:         true,
			})
			return
		}

		if r.Method == "POST" && r.URL.Path == "/account/oidc" {
			var req onlydns.SaveAccountOidcRequest
			json.NewDecoder(r.Body).Decode(&req)
			disc := req.DiscoveryURL
			cid := req.ClientID
			enforce := false
			if req.EnforceSSO != nil {
				enforce = *req.EnforceSSO
			}
			json.NewEncoder(w).Encode(onlydns.AccountOidcResponse{
				Configured:   true,
				DiscoveryURL: &disc,
				ClientID:     &cid,
				EnforceSSO:   enforce,
			})
			return
		}

		if r.Method == "DELETE" && r.URL.Path == "/account/oidc" {
			json.NewEncoder(w).Encode(onlydns.AccountOidcDeleteResponse{
				Success: true,
				Message: "OIDC configuration removed successfully",
			})
			return
		}

		if r.Method == "POST" && r.URL.Path == "/account/oidc/test" {
			issuer := "https://idp.example.com"
			json.NewEncoder(w).Encode(onlydns.AccountOidcTestResponse{
				Success: true,
				Issuer:  &issuer,
			})
			return
		}

		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	// 1. GetAccount
	info, err := client.GetAccount(context.Background())
	if err != nil {
		t.Fatalf("unexpected error getting account info: %v", err)
	}
	if info.AccountID != "018f1234-5678-7000-8000-000000000001" || info.CompanyName != "Acme Corporation" {
		t.Errorf("unexpected account info: %+v", info)
	}
	if info.Package == nil || !info.Package.Features.CustomSSO {
		t.Errorf("expected CustomSSO feature to be true: %+v", info.Package)
	}

	// 2. GetAccountOidc
	oidc, err := client.GetAccountOidc(context.Background())
	if err != nil {
		t.Fatalf("unexpected error getting account oidc: %v", err)
	}
	if !oidc.Configured || *oidc.ClientID != "client-123" {
		t.Errorf("unexpected oidc response: %+v", oidc)
	}

	// 3. SaveAccountOidc
	enforceTrue := true
	saved, err := client.SaveAccountOidc(context.Background(), &onlydns.SaveAccountOidcRequest{
		DiscoveryURL: "https://idp.example.com/.well-known/openid-configuration",
		ClientID:     "client-123",
		ClientSecret: "secret123",
		EnforceSSO:   &enforceTrue,
	})
	if err != nil {
		t.Fatalf("unexpected error saving oidc: %v", err)
	}
	if !saved.EnforceSSO {
		t.Errorf("expected enforceSso to be true: %+v", saved)
	}

	// 4. TestAccountOidc
	testRes, err := client.TestAccountOidc(context.Background(), &onlydns.AccountOidcTestRequest{
		DiscoveryURL: "https://idp.example.com/.well-known/openid-configuration",
	})
	if err != nil {
		t.Fatalf("unexpected error testing oidc: %v", err)
	}
	if !testRes.Success || *testRes.Issuer != "https://idp.example.com" {
		t.Errorf("unexpected test result: %+v", testRes)
	}

	// 5. DeleteAccountOidc
	delRes, err := client.DeleteAccountOidc(context.Background())
	if err != nil {
		t.Fatalf("unexpected error deleting oidc: %v", err)
	}
	if !delRes.Success {
		t.Errorf("unexpected delete result: %+v", delRes)
	}
}

func TestStatisticsEndpoints(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/stats/traffic") {
			if r.URL.Path != "/dns/example.com/stats/traffic" {
				t.Errorf("unexpected path for traffic: %s", r.URL.Path)
			}
			if r.URL.Query().Get("step") != "1h" || r.URL.Query().Get("includeReferrals") != "false" {
				t.Errorf("unexpected query for traffic: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsTrafficPoint{
				{
					Time:          "2026-12-03T14:00:00Z",
					Queries:       61234,
					NoError:       57012,
					NXDomain:      3981,
					OtherRcode:    241,
					ResponseBytes: 8712233,
				},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/qtypes") {
			if r.URL.Path != "/dns/example.com/stats/qtypes" {
				t.Errorf("unexpected path for qtypes: %s", r.URL.Path)
			}
			if r.URL.Query().Get("includeReferrals") != "true" {
				t.Errorf("unexpected query for qtypes: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsQtypeRow{
				{Qtype: 1, Queries: 40000},
				{Qtype: 28, Queries: 20000},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/rcodes") {
			if r.URL.Path != "/dns/example.com/stats/rcodes" {
				t.Errorf("unexpected path for rcodes: %s", r.URL.Path)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsRcodeRow{
				{Rcode: 0, Queries: 57012},
				{Rcode: 3, Queries: 3981},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/subdomains/series") {
			if r.URL.Path != "/dns/example.com/stats/subdomains/series" {
				t.Errorf("unexpected path for subdomains series: %s", r.URL.Path)
			}
			if r.URL.Query().Get("subdomains") != "www,@,shop" || r.URL.Query().Get("step") != "5m" {
				t.Errorf("unexpected query for subdomains series: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsSubdomainPoint{
				{Time: "2026-12-03T14:00:00Z", Subdomain: "www", Queries: 25000},
				{Time: "2026-12-03T14:00:00Z", Subdomain: "@", Queries: 15000},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/subdomains") {
			if r.URL.Path != "/dns/example.com/stats/subdomains" {
				t.Errorf("unexpected path for subdomains: %s", r.URL.Path)
			}
			if r.URL.Query().Get("limit") != "10" {
				t.Errorf("unexpected query for subdomains: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsSubdomainRow{
				{Subdomain: "www", Queries: 25000, NXDomain: 0},
				{Subdomain: "@", Queries: 15000, NXDomain: 10},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/nxdomain") {
			if r.URL.Path != "/dns/example.com/stats/nxdomain" {
				t.Errorf("unexpected path for nxdomain: %s", r.URL.Path)
			}
			if r.URL.Query().Get("limit") != "5" {
				t.Errorf("unexpected query for nxdomain: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsNxdomainRow{
				{Name: "rand123.example.com", Queries: 500},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/countries/series") {
			if r.URL.Path != "/dns/example.com/stats/countries/series" {
				t.Errorf("unexpected path for countries series: %s", r.URL.Path)
			}
			if r.URL.Query().Get("top") != "3" || r.URL.Query().Get("step") != "15m" {
				t.Errorf("unexpected query for countries series: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsCountryPoint{
				{Time: "2026-12-03T14:00:00Z", Country: "US", Queries: 30000},
				{Time: "2026-12-03T14:00:00Z", Country: "DE", Queries: 10000},
			})
			return
		}

		if strings.Contains(r.URL.Path, "/stats/countries") {
			if r.URL.Path != "/dns/example.com/stats/countries" {
				t.Errorf("unexpected path for countries: %s", r.URL.Path)
			}
			if r.URL.Query().Get("limit") != "20" {
				t.Errorf("unexpected query for countries: %s", r.URL.RawQuery)
			}
			json.NewEncoder(w).Encode([]onlydns.StatsCountryRow{
				{Country: "US", Queries: 30000, NXDomain: 1200},
				{Country: "DE", Queries: 10000, NXDomain: 300},
			})
			return
		}

		if r.URL.Path == "/dns/spikeStats" {
			json.NewEncoder(w).Encode([]onlydns.StatsSpikeRow{
				{
					Zone:            "attacked-domain.com",
					RecentQueries:   150000,
					BaselineQueries: 5000,
					Ratio:           30.0,
				},
			})
			return
		}

		http.NotFound(w, r)
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	includeFalse := false
	includeTrue := true

	// 1. GetStatsTraffic with unnormalized domain
	traffic, err := client.GetStatsTraffic(context.Background(), "EXAMPLE.COM.", onlydns.StatsTrafficOptions{
		From:             "2026-12-03T00:00:00Z",
		To:               "2026-12-03T23:59:59Z",
		Step:             onlydns.StatsStep1h,
		IncludeReferrals: &includeFalse,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats traffic: %v", err)
	}
	if len(traffic) != 1 || traffic[0].Queries != 61234 || traffic[0].ResponseBytes != 8712233 {
		t.Errorf("unexpected traffic response: %+v", traffic)
	}

	// 2. GetStatsQtypes
	qtypes, err := client.GetStatsQtypes(context.Background(), "example.com", onlydns.StatsQtypesOptions{
		IncludeReferrals: &includeTrue,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats qtypes: %v", err)
	}
	if len(qtypes) != 2 || qtypes[0].Qtype != 1 || qtypes[0].Queries != 40000 {
		t.Errorf("unexpected qtypes response: %+v", qtypes)
	}

	// 3. GetStatsRcodes
	rcodes, err := client.GetStatsRcodes(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error getting stats rcodes: %v", err)
	}
	if len(rcodes) != 2 || rcodes[0].Rcode != 0 || rcodes[0].Queries != 57012 {
		t.Errorf("unexpected rcodes response: %+v", rcodes)
	}

	// 4. GetStatsSubdomains
	subdomains, err := client.GetStatsSubdomains(context.Background(), "example.com", onlydns.StatsSubdomainsOptions{
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats subdomains: %v", err)
	}
	if len(subdomains) != 2 || subdomains[0].Subdomain != "www" {
		t.Errorf("unexpected subdomains response: %+v", subdomains)
	}

	// 5. GetStatsSubdomainSeries
	subSeries, err := client.GetStatsSubdomainSeries(context.Background(), "example.com", onlydns.StatsSubdomainSeriesOptions{
		Subdomains: []string{"www", "@", "shop"},
		Step:       onlydns.StatsStep5m,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats subdomain series: %v", err)
	}
	if len(subSeries) != 2 || subSeries[0].Subdomain != "www" {
		t.Errorf("unexpected subdomain series response: %+v", subSeries)
	}

	// 6. GetStatsNxdomain
	nxdomains, err := client.GetStatsNxdomain(context.Background(), "example.com", onlydns.StatsNxdomainOptions{
		Limit: 5,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats nxdomain: %v", err)
	}
	if len(nxdomains) != 1 || nxdomains[0].Name != "rand123.example.com" {
		t.Errorf("unexpected nxdomain response: %+v", nxdomains)
	}

	// 7. GetStatsCountries
	countries, err := client.GetStatsCountries(context.Background(), "example.com", onlydns.StatsCountriesOptions{
		Limit: 20,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats countries: %v", err)
	}
	if len(countries) != 2 || countries[0].Country != "US" {
		t.Errorf("unexpected countries response: %+v", countries)
	}

	// 8. GetStatsCountrySeries
	countrySeries, err := client.GetStatsCountrySeries(context.Background(), "example.com", onlydns.StatsCountrySeriesOptions{
		Top:  3,
		Step: onlydns.StatsStep15m,
	})
	if err != nil {
		t.Fatalf("unexpected error getting stats country series: %v", err)
	}
	if len(countrySeries) != 2 || countrySeries[0].Country != "US" {
		t.Errorf("unexpected country series response: %+v", countrySeries)
	}

	// 9. GetTrafficSpikes
	spikes, err := client.GetTrafficSpikes(context.Background())
	if err != nil {
		t.Fatalf("unexpected error getting traffic spikes: %v", err)
	}
	if len(spikes) != 1 || spikes[0].Zone != "attacked-domain.com" || spikes[0].Ratio != 30.0 {
		t.Errorf("unexpected spikes response: %+v", spikes)
	}
}

func TestGetTrafficSpikesEmpty(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]onlydns.StatsSpikeRow{})
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	spikes, err := client.GetTrafficSpikes(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if spikes == nil || len(spikes) != 0 {
		t.Errorf("expected empty slice, got %+v", spikes)
	}
}

func TestZoneHistory(t *testing.T) {
	const id = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.EscapedPath()+"?"+r.URL.RawQuery)
		switch {
		case strings.HasSuffix(r.URL.Path, "/restore"):
			if r.ContentLength > 0 {
				t.Errorf("restore sent a body")
			}
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/records"):
			json.NewEncoder(w).Encode([]onlydns.DNSRecord{{Name: "www.example.com.", Type: "A", TTL: 300, Records: []string{"192.0.2.1"}}})
		default:
			json.NewEncoder(w).Encode([]onlydns.DNSHistoryPoint{{HistoryID: id, Serial: 2026121001, CreatedAt: "2026-12-10T08:00:00.000Z"}})
		}
	}))
	defer ts.Close()

	client, _ := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	ctx := context.Background()

	points, err := client.ListHistory(ctx, "Example.COM.", onlydns.ListHistoryOptions{Offset: 10, Limit: 5})
	if err != nil || len(points) != 1 || points[0].Serial != 2026121001 || points[0].HistoryID != id {
		t.Fatalf("ListHistory: %v %v", points, err)
	}
	if _, err := client.ListHistory(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	records, err := client.GetHistoryRecords(ctx, "example.com", "a/b")
	if err != nil || len(records) != 1 || records[0].Type != "A" {
		t.Fatalf("GetHistoryRecords: %v %v", records, err)
	}
	if err := client.RestoreHistory(ctx, "example.com.", id); err != nil {
		t.Fatalf("RestoreHistory: %v", err)
	}

	want := []string{
		"GET /dns/example.com/history?limit=5&offset=10",
		"GET /dns/example.com/history?",
		"GET /dns/example.com/history/a%2Fb/records?",
		"POST /dns/example.com/history/" + id + "/restore?",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
}

func TestZoneHistoryErrors(t *testing.T) {
	for _, status := range []int{403, 404, 409} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]interface{}{"title": "refused", "description": []string{"refused"}})
		}))
		client, _ := onlydns.NewClient("t", onlydns.WithBaseURL(ts.URL))
		err := client.RestoreHistory(context.Background(), "example.com", "x")
		ts.Close()
		switch status {
		case 404:
			if _, ok := err.(*onlydns.NotFoundError); !ok {
				t.Errorf("404: got %T", err)
			}
		default:
			apiErr, ok := err.(*onlydns.APIError)
			if !ok || apiErr.StatusCode != status {
				t.Errorf("%d: got %T %v", status, err, err)
			}
		}
	}
}

func TestDiffRecords(t *testing.T) {
	before := []onlydns.DNSRecord{
		{Name: "example.com.", Type: "MX", TTL: 3600, Records: []string{"10 a.example.com.", "20 b.example.com."}},
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []string{"192.0.2.1"}},
		{Name: "old.example.com.", Type: "A", TTL: 300, Records: []string{"192.0.2.9"}},
		{Name: "ttl.example.com.", Type: "TXT", TTL: 300, Records: []string{`"x"`}},
	}
	after := []onlydns.DNSRecord{
		{Name: "EXAMPLE.COM", Type: "mx", TTL: 3600, Records: []string{"20 b.example.com.", "10 a.example.com."}},
		{Name: "www.example.com.", Type: "A", TTL: 300, Records: []string{"192.0.2.2"}},
		{Name: "new.example.com.", Type: "AAAA", TTL: 300, Records: []string{"2001:db8::1"}},
		{Name: "ttl.example.com.", Type: "TXT", TTL: 600, Records: []string{`"x"`}},
	}
	d := onlydns.DiffRecords(before, after)
	if len(d.Added) != 1 || d.Added[0].Name != "new.example.com." {
		t.Errorf("added: %v", d.Added)
	}
	if len(d.Removed) != 1 || d.Removed[0].Name != "old.example.com." {
		t.Errorf("removed: %v", d.Removed)
	}
	if len(d.Changed) != 2 || d.Changed[0].After.Name != "ttl.example.com." || d.Changed[1].Before.Records[0] != "192.0.2.1" {
		t.Errorf("changed: %v", d.Changed)
	}
	empty := onlydns.DiffRecords(nil, nil)
	if len(empty.Added)+len(empty.Removed)+len(empty.Changed) != 0 || empty.Added == nil {
		t.Errorf("empty diff: %#v", empty)
	}
}

func TestPatchRecords(t *testing.T) {
	var method, path, body string
	status := http.StatusNoContent
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := new(strings.Builder)
		var raw json.RawMessage
		json.NewDecoder(r.Body).Decode(&raw)
		buf.Write(raw)
		method, path, body = r.Method, r.URL.Path, buf.String()
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			w.Write([]byte(`{"title":"Error processing request","description":["Record already exists"]}`))
		}
	}))
	defer ts.Close()

	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ttl, zero := 300, 0
	changes := []onlydns.DNSRecordChange{
		{Action: onlydns.RecordActionCreate, Name: "api.example.com.", Type: onlydns.RecordTypeA, TTL: &ttl, Records: []string{"192.0.2.1"}},
		{Action: onlydns.RecordActionModify, Name: "www.example.com.", Type: onlydns.RecordTypeA, TTL: &zero},
		{Action: onlydns.RecordActionDelete, Name: "old.example.com.", Type: onlydns.RecordTypeCNAME},
		{Action: onlydns.RecordActionModify, Name: "empty.example.com.", Type: onlydns.RecordTypeA, Records: []string{}},
	}
	if err := client.PatchRecords(context.Background(), "example.com", changes); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if method != "PATCH" || path != "/dns/example.com/records" {
		t.Errorf("unexpected request: %s %s", method, path)
	}
	want := `[{"action":"create","name":"api.example.com.","type":"A","ttl":300,"records":["192.0.2.1"]},` +
		`{"action":"modify","name":"www.example.com.","type":"A","ttl":0},` +
		`{"action":"delete","name":"old.example.com.","type":"CNAME"},` +
		`{"action":"modify","name":"empty.example.com.","type":"A","records":[]}]`
	if body != want {
		t.Errorf("unexpected body:\n got %s\nwant %s", body, want)
	}

	status = http.StatusConflict
	err = client.PatchRecords(context.Background(), "example.com", changes)
	if apiErr, ok := err.(*onlydns.APIError); !ok || apiErr.StatusCode != 409 {
		t.Errorf("expected APIError 409, got %v", err)
	}
	status = http.StatusNotFound
	err = client.PatchRecords(context.Background(), "example.com", changes)
	if _, ok := err.(*onlydns.NotFoundError); !ok {
		t.Errorf("expected NotFoundError, got %v", err)
	}
}

func TestRecordHelpersChangeOnlyTheirRecordSets(t *testing.T) {
	var sent string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			w.Write([]byte(`[{"name":"www.example.com.","type":"A","ttl":300,"records":["192.0.2.1"]},` +
				`{"name":"www.example.com.","type":"TXT","ttl":300,"records":["\"x\""]},` +
				`{"name":"other.example.com.","type":"A","ttl":300,"records":["192.0.2.9"]}]`))
		case "PATCH":
			var raw json.RawMessage
			json.NewDecoder(r.Body).Decode(&raw)
			sent = string(raw)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer ts.Close()
	client, err := onlydns.NewClient("test_token", onlydns.WithBaseURL(ts.URL))
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	typeA, ttl := onlydns.RecordTypeA, 60
	value, missing := "192.0.2.1", "192.0.2.77"
	five := []string{"192.0.2.5"}
	tests := []struct {
		name  string
		run   func() ([]onlydns.DNSRecord, error)
		sent  string
		count int
	}{
		{"add new", func() ([]onlydns.DNSRecord, error) {
			return client.AddRecord(ctx, "example.com", "new", typeA, five, 0)
		},
			`[{"action":"create","name":"new.example.com.","type":"A","ttl":300,"records":["192.0.2.5"]}]`, 4},
		{"add keeps ttl", func() ([]onlydns.DNSRecord, error) {
			return client.AddRecord(ctx, "example.com", "www", typeA, five, 0)
		},
			`[{"action":"modify","name":"www.example.com.","type":"A","records":["192.0.2.1","192.0.2.5"]}]`, 3},
		{"update", func() ([]onlydns.DNSRecord, error) {
			return client.UpdateRecord(ctx, "example.com", "www.example.com", typeA, five, nil)
		},
			`[{"action":"modify","name":"www.example.com.","type":"A","records":["192.0.2.5"]}]`, 3},
		{"update new", func() ([]onlydns.DNSRecord, error) {
			return client.UpdateRecord(ctx, "example.com", "@", typeA, five, &ttl)
		},
			`[{"action":"create","name":"example.com.","type":"A","ttl":60,"records":["192.0.2.5"]}]`, 4},
		{"remove all types", func() ([]onlydns.DNSRecord, error) { return client.RemoveRecord(ctx, "example.com", "www", nil, nil) },
			`[{"action":"delete","name":"www.example.com.","type":"A"},{"action":"delete","name":"www.example.com.","type":"TXT"}]`, 1},
		{"remove last value", func() ([]onlydns.DNSRecord, error) {
			return client.RemoveRecord(ctx, "example.com", "www", &typeA, &value)
		},
			`[{"action":"delete","name":"www.example.com.","type":"A"}]`, 2},
		{"remove missing value", func() ([]onlydns.DNSRecord, error) {
			return client.RemoveRecord(ctx, "example.com", "www", &typeA, &missing)
		}, "", 3},
	}
	for _, tt := range tests {
		sent = ""
		records, err := tt.run()
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		if sent != tt.sent || len(records) != tt.count {
			t.Errorf("%s:\n got %d %s\nwant %d %s", tt.name, len(records), sent, tt.count, tt.sent)
		}
	}
}
