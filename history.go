package onlydns

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ListHistory lists the saved versions of a zone, newest first. A version is saved
// each time the zone's SOA serial changes. How many versions and how many days are
// available depends on the billing package.
//
// Returns an *APIError with StatusCode 403 when the package includes no zone history.
func (c *Client) ListHistory(ctx context.Context, domainName string, opts ...ListHistoryOptions) ([]DNSHistoryPoint, error) {
	path := fmt.Sprintf("/dns/%s/history", url.PathEscape(cleanDomain(domainName)))

	query := url.Values{}
	if len(opts) > 0 {
		if opts[0].Offset > 0 {
			query.Set("offset", strconv.Itoa(opts[0].Offset))
		}
		if opts[0].Limit > 0 {
			query.Set("limit", strconv.Itoa(opts[0].Limit))
		}
	}

	var points []DNSHistoryPoint
	if err := c.request(ctx, "GET", path, query, nil, &points); err != nil {
		return nil, err
	}
	if points == nil {
		points = []DNSHistoryPoint{}
	}
	return points, nil
}

// GetHistoryRecords returns the records of a saved zone version, in the same form
// as GetRecords, so the two can be compared with DiffRecords.
func (c *Client) GetHistoryRecords(ctx context.Context, domainName, historyID string) ([]DNSRecord, error) {
	path := fmt.Sprintf("/dns/%s/history/%s/records",
		url.PathEscape(cleanDomain(domainName)), url.PathEscape(historyID))

	var records []DNSRecord
	if err := c.request(ctx, "GET", path, nil, nil, &records); err != nil {
		return nil, err
	}
	if records == nil {
		records = []DNSRecord{}
	}
	return records, nil
}

// RestoreHistory replaces the zone's current records with those of a saved version.
// The restore is itself saved as a new version, so it can be undone. It is never
// blocked by the daily change limit. Requires the records:write scope.
//
// Returns an *APIError with StatusCode 403 (outside the package limits, suspended
// account or missing scope) or 409 (the version has no records).
func (c *Client) RestoreHistory(ctx context.Context, domainName, historyID string) error {
	path := fmt.Sprintf("/dns/%s/history/%s/restore",
		url.PathEscape(cleanDomain(domainName)), url.PathEscape(historyID))
	return c.request(ctx, "POST", path, nil, nil, nil)
}

func recordSetKey(r DNSRecord) string {
	name := strings.TrimRight(strings.ToLower(strings.TrimSpace(r.Name)), ".")
	return name + ". " + strings.ToUpper(strings.TrimSpace(string(r.Type)))
}

func sameRecordSet(a, b DNSRecord) bool {
	if a.TTL != b.TTL {
		return false
	}
	if len(a.Records) != len(b.Records) {
		return false
	}
	va := append([]string(nil), a.Records...)
	vb := append([]string(nil), b.Records...)
	sort.Strings(va)
	sort.Strings(vb)
	for i := range va {
		if va[i] != vb[i] {
			return false
		}
	}
	return true
}

// DiffRecords compares two lists of record sets, for example the current records
// and a history version, to show what a restore would change.
//
// Record sets are matched by name (case and trailing dot ignored) and type. A set
// is changed when its TTL or its values differ (value order ignored). Results are
// sorted by name and type.
func DiffRecords(before, after []DNSRecord) RecordDiff {
	a := make(map[string]DNSRecord, len(before))
	b := make(map[string]DNSRecord, len(after))
	for _, r := range before {
		a[recordSetKey(r)] = r
	}
	for _, r := range after {
		b[recordSetKey(r)] = r
	}

	diff := RecordDiff{Added: []DNSRecord{}, Removed: []DNSRecord{}, Changed: []RecordSetChange{}}
	for key, r := range b {
		old, ok := a[key]
		if !ok {
			diff.Added = append(diff.Added, r)
		} else if !sameRecordSet(old, r) {
			diff.Changed = append(diff.Changed, RecordSetChange{Before: old, After: r})
		}
	}
	for key, r := range a {
		if _, ok := b[key]; !ok {
			diff.Removed = append(diff.Removed, r)
		}
	}

	sort.Slice(diff.Added, func(i, j int) bool { return recordSetKey(diff.Added[i]) < recordSetKey(diff.Added[j]) })
	sort.Slice(diff.Removed, func(i, j int) bool { return recordSetKey(diff.Removed[i]) < recordSetKey(diff.Removed[j]) })
	sort.Slice(diff.Changed, func(i, j int) bool {
		return recordSetKey(diff.Changed[i].After) < recordSetKey(diff.Changed[j].After)
	})
	return diff
}
