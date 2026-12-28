package onlydns

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// GetRecords retrieves all DNS records for a domain.
func (c *Client) GetRecords(ctx context.Context, domainName string) ([]DNSRecord, error) {
	encodedDomain := url.PathEscape(domainName)
	path := fmt.Sprintf("/dns/%s/records", encodedDomain)

	var records []DNSRecord
	if err := c.request(ctx, "GET", path, nil, nil, &records); err != nil {
		return nil, err
	}
	if records == nil {
		records = []DNSRecord{}
	}
	return records, nil
}

// ReplaceRecords replaces all DNS records on a domain (atomic bulk replace).
func (c *Client) ReplaceRecords(ctx context.Context, domainName string, records []DNSRecord) error {
	encodedDomain := url.PathEscape(domainName)
	path := fmt.Sprintf("/dns/%s/records", encodedDomain)

	return c.request(ctx, "PUT", path, nil, records, nil)
}

// PatchRecords creates, modifies and deletes individual record sets. All changes are applied, or none;
// record sets that are not named are left alone. Requires the records:write scope.
//
// Returns a *NotFoundError when a record set to modify or delete does not exist, and an *APIError with
// status 409 when a record set to create already exists.
func (c *Client) PatchRecords(ctx context.Context, domainName string, changes []DNSRecordChange) error {
	encodedDomain := url.PathEscape(domainName)
	path := fmt.Sprintf("/dns/%s/records", encodedDomain)

	payload := make([]DNSRecordChange, len(changes))
	for i, change := range changes {
		change.Name = fullRecordName(change.Name, domainName)
		payload[i] = change
	}
	return c.request(ctx, "PATCH", path, nil, payload, nil)
}

// fullRecordName completes a relative name ("www", "@") to a full host name in the domain.
// Names that are empty, or end with a dot but are outside the domain, are left for the API to refuse.
func fullRecordName(name, domainName string) string {
	domain := strings.ToLower(strings.TrimRight(strings.TrimSpace(domainName), "."))
	trimmed := strings.ToLower(strings.TrimSpace(name))
	clean := strings.TrimRight(trimmed, ".")
	switch {
	case trimmed == "@":
		return domain + "."
	case clean == domain || strings.HasSuffix(clean, "."+domain):
		return clean + "."
	case trimmed == "" || strings.HasSuffix(trimmed, "."):
		return trimmed
	default:
		return clean + "." + domain + "."
	}
}

// findRecordSet returns the index of the record set with this name and type, or -1.
func findRecordSet(records []DNSRecord, domainName, name string, recordType RecordType) int {
	fullName := fullRecordName(name, domainName)
	for i := range records {
		if fullRecordName(records[i].Name, domainName) == fullName && strings.EqualFold(string(records[i].Type), string(recordType)) {
			return i
		}
	}
	return -1
}

// createRecordSet creates a record set and returns current with it added.
func (c *Client) createRecordSet(ctx context.Context, domainName string, current []DNSRecord, record DNSRecord) ([]DNSRecord, error) {
	record.Name = fullRecordName(record.Name, domainName)
	err := c.PatchRecords(ctx, domainName, []DNSRecordChange{
		{Action: RecordActionCreate, Name: record.Name, Type: record.Type, TTL: &record.TTL, Records: record.Records},
	})
	if err != nil {
		return nil, err
	}
	return append(current, record), nil
}

// AddRecord adds or merges DNS record values for a specific hostname and type.
// Only this record set is changed. A ttl of 0 keeps the current TTL (300 for a new record set).
func (c *Client) AddRecord(ctx context.Context, domainName, name string, recordType RecordType, records []string, ttl int) ([]DNSRecord, error) {
	current, err := c.GetRecords(ctx, domainName)
	if err != nil {
		return nil, err
	}

	i := findRecordSet(current, domainName, name, recordType)
	if i < 0 {
		if ttl <= 0 {
			ttl = 300
		}
		return c.createRecordSet(ctx, domainName, current, DNSRecord{Name: name, Type: recordType, TTL: ttl, Records: records})
	}

	rec := &current[i]
	for _, val := range records {
		exists := false
		for _, existingVal := range rec.Records {
			if existingVal == val {
				exists = true
				break
			}
		}
		if !exists {
			rec.Records = append(rec.Records, val)
		}
	}
	change := DNSRecordChange{Action: RecordActionModify, Name: rec.Name, Type: rec.Type, Records: rec.Records}
	if ttl > 0 {
		rec.TTL = ttl
		change.TTL = &ttl
	}
	if err := c.PatchRecords(ctx, domainName, []DNSRecordChange{change}); err != nil {
		return nil, err
	}
	return current, nil
}

// RemoveRecord removes a matching DNS record or a specific value from a domain.
// Only matching record sets are changed; nothing is sent when none match.
func (c *Client) RemoveRecord(ctx context.Context, domainName, name string, recordType *RecordType, value *string) ([]DNSRecord, error) {
	current, err := c.GetRecords(ctx, domainName)
	if err != nil {
		return nil, err
	}

	var updated []DNSRecord
	var changes []DNSRecordChange
	fullName := fullRecordName(name, domainName)

	for _, rec := range current {
		nameMatches := fullRecordName(rec.Name, domainName) == fullName
		typeMatches := recordType == nil || strings.EqualFold(string(rec.Type), string(*recordType))
		if !nameMatches || !typeMatches {
			updated = append(updated, rec)
			continue
		}

		var remaining []string
		if value != nil {
			for _, val := range rec.Records {
				if val != *value {
					remaining = append(remaining, val)
				}
			}
			if len(remaining) == len(rec.Records) {
				updated = append(updated, rec)
				continue
			}
		}
		if len(remaining) == 0 {
			changes = append(changes, DNSRecordChange{Action: RecordActionDelete, Name: rec.Name, Type: rec.Type})
			continue
		}
		rec.Records = remaining
		changes = append(changes, DNSRecordChange{Action: RecordActionModify, Name: rec.Name, Type: rec.Type, Records: remaining})
		updated = append(updated, rec)
	}

	if len(changes) > 0 {
		if err := c.PatchRecords(ctx, domainName, changes); err != nil {
			return nil, err
		}
	}
	return updated, nil
}

// UpdateRecord replaces all values for a specific hostname and type combination, or creates it.
// Only this record set is changed. A nil ttl keeps the current TTL (300 for a new record set).
func (c *Client) UpdateRecord(ctx context.Context, domainName, name string, recordType RecordType, records []string, ttl *int) ([]DNSRecord, error) {
	current, err := c.GetRecords(ctx, domainName)
	if err != nil {
		return nil, err
	}

	i := findRecordSet(current, domainName, name, recordType)
	if i < 0 {
		recordTTL := 300
		if ttl != nil {
			recordTTL = *ttl
		}
		return c.createRecordSet(ctx, domainName, current, DNSRecord{Name: name, Type: recordType, TTL: recordTTL, Records: records})
	}

	rec := &current[i]
	rec.Records = records
	if ttl != nil {
		rec.TTL = *ttl
	}
	err = c.PatchRecords(ctx, domainName, []DNSRecordChange{
		{Action: RecordActionModify, Name: rec.Name, Type: rec.Type, TTL: ttl, Records: records},
	})
	if err != nil {
		return nil, err
	}
	return current, nil
}

// FindRecords searches and filters DNS records by name, type, and/or value without altering zone data.
func (c *Client) FindRecords(ctx context.Context, domainName string, name *string, recordType *RecordType, value *string) ([]DNSRecord, error) {
	records, err := c.GetRecords(ctx, domainName)
	if err != nil {
		return nil, err
	}

	var nameLower *string
	if name != nil {
		s := strings.ToLower(strings.TrimSpace(*name))
		nameLower = &s
	}

	var filtered []DNSRecord
	var typeUpper *string
	if recordType != nil {
		s := strings.ToUpper(string(*recordType))
		typeUpper = &s
	}

	for _, rec := range records {
		if nameLower != nil && !strings.Contains(strings.ToLower(rec.Name), *nameLower) {
			continue
		}
		if typeUpper != nil && strings.ToUpper(string(rec.Type)) != *typeUpper {
			continue
		}
		if value != nil {
			valLower := strings.ToLower(strings.TrimSpace(*value))
			matched := false
			for _, v := range rec.Records {
				if strings.Contains(strings.ToLower(v), valLower) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, rec)
	}

	return filtered, nil
}
