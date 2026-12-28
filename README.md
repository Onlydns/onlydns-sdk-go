# OnlyDNS Go SDK

Official Go SDK for [OnlyDNS](https://www.onlydns.com) to programmatically manage authoritative Anycast DNS zones, records, 1-click DNSSEC, and RFC 2136 TSIG keys. Learn more in the [OnlyDNS Technical How-To Guides](https://www.onlydns.com/howto/).

```bash
go get github.com/onlydns/onlydns-sdk-go
```

**Authentication Environment Variable:** `ONLYDNS_API_TOKEN`.

## Features

- **Idiomatic Go**: Context-aware API calls, clean error handling, and zero external dependencies.
- **High-Level Atomic Helpers**: Convenient methods (`AddRecord`, `RemoveRecord`, `UpdateRecord`, `FindRecords`) that read the current records and change only the record sets concerned.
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

## Changing Individual Records

`PatchRecords` creates, modifies and deletes record sets in one request. All changes are
applied, or none. Record sets you don't name are left alone. The add, update
and remove helpers above use the same request for the record sets they change.

```go
ttl := 300
err := client.PatchRecords(ctx, "example.com", []onlydns.DNSRecordChange{
	{Action: onlydns.RecordActionCreate, Name: "api.example.com.", Type: onlydns.RecordTypeA, TTL: &ttl, Records: []string{"192.0.2.1"}},
	{Action: onlydns.RecordActionModify, Name: "www.example.com.", Type: onlydns.RecordTypeA, Records: []string{"192.0.2.2"}},
	{Action: onlydns.RecordActionDelete, Name: "old.example.com.", Type: onlydns.RecordTypeCNAME},
})
```

- **create** needs a TTL and records; the record set must not exist yet.
- **modify** takes a TTL, records or both; what you leave out keeps its value.
  Records replace *all* values of the record set.
- **delete** removes the whole record set and takes no TTL or records. To remove
  one value, use modify with the values to keep.
- Deletes are applied first, so a `CNAME` can be replaced by an `A` record in
  one call. Each name and type can be used once per call.
- Names can be relative (`www`, `@` for the domain itself) or full (`www.example.com.`).

| Status | Error | Meaning |
|---|---|---|
| 400 | `*ValidationError` | Invalid change, for example a name outside the zone, or the record contents were refused |
| 403 | `*APIError` | The token lacks the `records:write` scope, the account is suspended, or the package's record limit would be exceeded |
| 404 | `*NotFoundError` | Domain not found, or a record set to modify or delete does not exist |
| 409 | `*APIError` | A record set to create already exists, or conflicts with an `A`, `URL` or `PROXY` record of the same name |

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

## Zone History

A version of a zone is saved each time its SOA serial changes. You can list
the versions, read the records of one, compare it with the current records
and restore it.

```go
// 1. Versions, newest first (default limit 200, maximum 1000)
versions, err := client.ListHistory(ctx, "example.com", onlydns.ListHistoryOptions{Limit: 20})
if err != nil {
	log.Fatal(err)
}

// 2. Records of one version, in the same form as GetRecords
old, err := client.GetHistoryRecords(ctx, "example.com", versions[1].HistoryID)

// 3. What changed since that version (restoring it undoes these changes):
//    Added since (a restore deletes them), Removed = deleted since (a restore adds
//    them back), Changed with Before (in the version) and After (now)
current, err := client.GetRecords(ctx, "example.com")
diff := onlydns.DiffRecords(old, current)
fmt.Printf("since then: %d added, %d deleted, %d changed\n", len(diff.Added), len(diff.Removed), len(diff.Changed))

// 4. Restore it (needs the records:write scope). The restore is saved as a
//    new version, so it can be undone the same way.
err = client.RestoreHistory(ctx, "example.com", versions[1].HistoryID)
```

`DiffRecords(before, after)` matches record sets by name (case and trailing
dot ignored) and type; a set is changed when its TTL or its values differ
(value order ignored).

How many versions and how many days are kept depends on the billing package
(`Features.ZoneHistoryChanges` and `Features.ZoneHistoryRetentionDays`;
`-1` means unlimited). A restore is never blocked by the daily change limit,
so a broken zone can always be put back.

Errors:

| Status | Error | Meaning |
|---|---|---|
| 403 | `*APIError` | Zone history is not in the package, the version is outside the package limits, the token lacks the scope, or the account is suspended |
| 404 | `*NotFoundError` | Domain or version not found |
| 409 | `*APIError` | The version has no records, so it cannot be restored |

## License

MIT License.
