package onlydns

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func cleanDomain(domain string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
}

// GetStatsTraffic retrieves traffic time series for a zone, split by response code bucket.
func (c *Client) GetStatsTraffic(ctx context.Context, domainName string, opts ...StatsTrafficOptions) ([]StatsTrafficPoint, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/traffic", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.Step != "" {
			query.Set("step", string(o.Step))
		}
		if o.IncludeReferrals != nil {
			query.Set("includeReferrals", strconv.FormatBool(*o.IncludeReferrals))
		}
	}

	var res []StatsTrafficPoint
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsTrafficPoint{}
	}
	return res, nil
}

// GetStatsQtypes retrieves query distribution by DNS query type (RR type) for a zone.
func (c *Client) GetStatsQtypes(ctx context.Context, domainName string, opts ...StatsQtypesOptions) ([]StatsQtypeRow, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/qtypes", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.IncludeReferrals != nil {
			query.Set("includeReferrals", strconv.FormatBool(*o.IncludeReferrals))
		}
	}

	var res []StatsQtypeRow
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsQtypeRow{}
	}
	return res, nil
}

// GetStatsRcodes retrieves query distribution by DNS response code (RCODE) for a zone.
func (c *Client) GetStatsRcodes(ctx context.Context, domainName string, opts ...StatsRcodesOptions) ([]StatsRcodeRow, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/rcodes", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.IncludeReferrals != nil {
			query.Set("includeReferrals", strconv.FormatBool(*o.IncludeReferrals))
		}
	}

	var res []StatsRcodeRow
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsRcodeRow{}
	}
	return res, nil
}

// GetStatsSubdomains retrieves top queried subdomains with NXDOMAIN counts for a zone.
func (c *Client) GetStatsSubdomains(ctx context.Context, domainName string, opts ...StatsSubdomainsOptions) ([]StatsSubdomainRow, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/subdomains", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.Limit > 0 {
			query.Set("limit", strconv.Itoa(o.Limit))
		}
		if o.IncludeReferrals != nil {
			query.Set("includeReferrals", strconv.FormatBool(*o.IncludeReferrals))
		}
	}

	var res []StatsSubdomainRow
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsSubdomainRow{}
	}
	return res, nil
}

// GetStatsSubdomainSeries retrieves traffic time series for selected subdomains of a zone.
func (c *Client) GetStatsSubdomainSeries(ctx context.Context, domainName string, opts StatsSubdomainSeriesOptions) ([]StatsSubdomainPoint, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/subdomains/series", encoded)

	query := url.Values{}
	if len(opts.Subdomains) > 0 {
		query.Set("subdomains", strings.Join(opts.Subdomains, ","))
	}
	if opts.From != "" {
		query.Set("from", opts.From)
	}
	if opts.To != "" {
		query.Set("to", opts.To)
	}
	if opts.Step != "" {
		query.Set("step", string(opts.Step))
	}
	if opts.IncludeReferrals != nil {
		query.Set("includeReferrals", strconv.FormatBool(*opts.IncludeReferrals))
	}

	var res []StatsSubdomainPoint
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsSubdomainPoint{}
	}
	return res, nil
}

// GetStatsNxdomain retrieves top queried non-existent domain names for a zone.
func (c *Client) GetStatsNxdomain(ctx context.Context, domainName string, opts ...StatsNxdomainOptions) ([]StatsNxdomainRow, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/nxdomain", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.Limit > 0 {
			query.Set("limit", strconv.Itoa(o.Limit))
		}
	}

	var res []StatsNxdomainRow
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsNxdomainRow{}
	}
	return res, nil
}

// GetStatsCountries retrieves query distribution by client/resolver country for a zone.
func (c *Client) GetStatsCountries(ctx context.Context, domainName string, opts ...StatsCountriesOptions) ([]StatsCountryRow, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/countries", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.Limit > 0 {
			query.Set("limit", strconv.Itoa(o.Limit))
		}
		if o.IncludeReferrals != nil {
			query.Set("includeReferrals", strconv.FormatBool(*o.IncludeReferrals))
		}
	}

	var res []StatsCountryRow
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsCountryRow{}
	}
	return res, nil
}

// GetStatsCountrySeries retrieves traffic time series for top countries for a zone.
func (c *Client) GetStatsCountrySeries(ctx context.Context, domainName string, opts ...StatsCountrySeriesOptions) ([]StatsCountryPoint, error) {
	encoded := url.PathEscape(cleanDomain(domainName))
	path := fmt.Sprintf("/dns/%s/stats/countries/series", encoded)

	query := url.Values{}
	if len(opts) > 0 {
		o := opts[0]
		if o.From != "" {
			query.Set("from", o.From)
		}
		if o.To != "" {
			query.Set("to", o.To)
		}
		if o.Step != "" {
			query.Set("step", string(o.Step))
		}
		if o.Top > 0 {
			query.Set("top", strconv.Itoa(o.Top))
		}
		if o.IncludeReferrals != nil {
			query.Set("includeReferrals", strconv.FormatBool(*o.IncludeReferrals))
		}
	}

	var res []StatsCountryPoint
	if err := c.request(ctx, "GET", path, query, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsCountryPoint{}
	}
	return res, nil
}

// GetTrafficSpikes retrieves zones exhibiting unusual traffic surges across all zones in the account.
func (c *Client) GetTrafficSpikes(ctx context.Context) ([]StatsSpikeRow, error) {
	path := "/dns/spikeStats"

	var res []StatsSpikeRow
	if err := c.request(ctx, "GET", path, nil, nil, &res); err != nil {
		return nil, err
	}
	if res == nil {
		res = []StatsSpikeRow{}
	}
	return res, nil
}
