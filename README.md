# OnlyDNS Go SDK

Official Go SDK for [OnlyDNS](https://www.onlydns.com) to programmatically manage authoritative Anycast DNS zones, records, 1-click DNSSEC, and RFC 2136 TSIG keys. Learn more in the [OnlyDNS Technical How-To Guides](https://www.onlydns.com/howto/).

```bash
go get github.com/onlydns/onlydns-sdk-go
```

**Authentication Environment Variable:** `ONLYDNS_API_TOKEN`.

## Features

- **Idiomatic Go**: Context-aware API calls, clean error handling, and zero external dependencies.
- **High-Level Atomic Helpers**: Convenient methods (`AddRecord`, `RemoveRecord`, `UpdateRecord`, `FindRecords`) that manage read-modify-write cycles over bulk replacement.
- **Complete TSIG Key Management**: Generate and assign TSIG keys with fine-grained AXFR / DNS update permissions.
- **Environment Auto-Detection**: Automatically reads token from `ONLYDNS_API_TOKEN`.

## Installation

```bash
go get github.com/onlydns/onlydns-sdk-go
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/onlydns/onlydns-sdk-go"
)

func main() {
	ctx := context.Background()

	// Initialize client (defaults to ONLYDNS_API_TOKEN from environment)
	client, err := onlydns.NewClient("your_api_token_here")
	if err != nil {
		log.Fatalf("Failed to initialize client: %v", err)
	}

	// 1. List Domains
	domains, err := client.ListDomains(ctx)
	if err != nil {
		log.Fatalf("Failed to list domains: %v", err)
	}
	fmt.Printf("Domains: %v\n", domains)

	// 2. Fetch DNS Records
	records, err := client.GetRecords(ctx, "example.com")
	if err != nil {
		log.Fatalf("Failed to get records: %v", err)
	}
	for _, r := range records {
		fmt.Printf("%s (%s): %v [TTL %d]\n", r.Name, r.Type, r.Records, r.TTL)
	}

	// 3. High-Level Helper: Add an A Record
	_, err = client.AddRecord(ctx, "example.com", "api", onlydns.RecordTypeA, []string{"192.0.2.1"}, 300)
	if err != nil {
		log.Fatalf("Failed to add record: %v", err)
	}

	// 4. High-Level Helper: Update / Upsert CNAME
	_, err = client.UpdateRecord(ctx, "example.com", "www", onlydns.RecordTypeCNAME, []string{"example.com"}, nil)
	if err != nil {
		log.Fatalf("Failed to update record: %v", err)
	}

	// 5. High-Level Helper: Remove Record Value
	valueToRemove := "192.0.2.1"
	recType := onlydns.RecordTypeA
	_, err = client.RemoveRecord(ctx, "example.com", "api", &recType, &valueToRemove)
	if err != nil {
		log.Fatalf("Failed to remove record: %v", err)
	}
}
```

## TSIG Key Management

```go
// List TSIG Keys
keys, err := client.GetTsigKeys(ctx)

// Create a new TSIG key
key, err := client.CreateTsigKey(ctx, onlydns.TsigAlgorithmHmacSHA256)
fmt.Printf("Created TSIG Key: %s\n", key.Name)

// Update domain TSIG permissions
err = client.UpdateDomainTsig(ctx, "example.com", key.Name, true, true)

// Delete all TSIG keys on a domain
err = client.DeleteDomainTsig(ctx, "example.com")
```

## DNSSEC & Domain Creation

```go
// Create a new domain
err = client.CreateDomain(ctx, "my-new-domain.com")

// Get DNSSEC status & DS keys
dnssec, err := client.GetDnssecStatus(ctx, "my-new-domain.com")
if err != nil {
	log.Fatalf("Failed to get dnssec status: %v", err)
}
fmt.Printf("DNSSEC Enabled: %v\n", dnssec.Enabled)
for _, key := range dnssec.Keys {
	fmt.Printf("KeyTag: %d, Digest: %s\n", key.KeyTag, key.Digest)
}

// Enable DNSSEC
err = client.EnableDnssec(ctx, "my-new-domain.com")

// Disable DNSSEC
err = client.DisableDnssec(ctx, "my-new-domain.com")
```

## DNS Statistics & Traffic Spikes

```go
// 1. Fetch traffic time series by response code bucket
includeRef := false
traffic, err := client.GetStatsTraffic(ctx, "example.com", onlydns.StatsTrafficOptions{
	From:             "2026-12-03T00:00:00Z",
	To:               "2026-12-03T23:59:59Z",
	Step:             onlydns.StatsStep1h,
	IncludeReferrals: &includeRef,
})
if err != nil {
	log.Fatalf("Failed to fetch traffic stats: %v", err)
}
for _, p := range traffic {
	fmt.Printf("%s: %d queries (noerror: %d, nxdomain: %d)\n", p.Time, p.Queries, p.NoError, p.NXDomain)
}

// 2. Query distribution by record type and response code
qtypes, err := client.GetStatsQtypes(ctx, "example.com")
rcodes, err := client.GetStatsRcodes(ctx, "example.com")

// 3. Top queried subdomains and subdomain time series
subdomains, err := client.GetStatsSubdomains(ctx, "example.com", onlydns.StatsSubdomainsOptions{Limit: 10})
subSeries, err := client.GetStatsSubdomainSeries(ctx, "example.com", onlydns.StatsSubdomainSeriesOptions{
	Subdomains: []string{"www", "@"},
	Step:       onlydns.StatsStep5m,
})

// 4. Investigate NXDOMAIN query floods
nxdomains, err := client.GetStatsNxdomain(ctx, "example.com", onlydns.StatsNxdomainOptions{Limit: 20})

// 5. Geographical metrics and country time series
countries, err := client.GetStatsCountries(ctx, "example.com", onlydns.StatsCountriesOptions{Limit: 10})
countrySeries, err := client.GetStatsCountrySeries(ctx, "example.com", onlydns.StatsCountrySeriesOptions{Top: 5, Step: onlydns.StatsStep1h})

// 6. Monitor account-wide traffic spikes (>= 3x 7-day median baseline)
spikes, err := client.GetTrafficSpikes(ctx)
if err != nil {
	log.Fatalf("Failed to get traffic spikes: %v", err)
}
for _, spike := range spikes {
	fmt.Printf("Spike in zone %s: ratio %.2f (recent: %d, baseline: %d)\n", spike.Zone, spike.Ratio, spike.RecentQueries, spike.BaselineQueries)
}
```

## License

MIT License.
