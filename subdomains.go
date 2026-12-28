package main

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const maxSubdomains = 60

type Subdomain struct {
	Name    string   `json:"name"`
	Records []Record `json:"records"` // empty: the name once existed but no longer leads anywhere
	Unknown bool     `json:"unknown"` // DNS did not answer
}

type SubdomainReport struct {
	Error   Text        `json:"error"`
	Partial bool        `json:"partial"` // one of the two logs did not answer
	Total   int         `json:"total"`
	Names   []Subdomain `json:"names"`
}

// Subdomains looks for subdomains in the public certificate logs, then for their addresses.
// The list is never guaranteed to be complete: DNS cannot enumerate a domain.
func (c *Checker) Subdomains(ctx context.Context, input string) SubdomainReport {
	t, err := parseTarget(input)
	if err != nil {
		return SubdomainReport{Error: textOf(err)}
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	var spotter []struct {
		Names []string `json:"dns_names"`
	}
	var crtsh []struct {
		Names string `json:"name_value"`
	}
	var errSpotter, errCrtsh error
	var wg sync.WaitGroup
	q := url.QueryEscape(t.Domain)
	// shortcut: first page only (10 requests per hour without a key), paginate if a key is added.
	wg.Go(func() {
		errSpotter = getJSON(ctx, c.client, c.certspotter+"?include_subdomains=true&expand=dns_names&domain="+q, &spotter)
	})
	wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		errCrtsh = getJSON(ctx, c.client, c.crtsh+"?output=json&q="+q, &crtsh)
	})
	wg.Wait()
	if errSpotter != nil && errCrtsh != nil {
		return SubdomainReport{Error: tr("Les registres de certificats n'ont pas répondu ou limitent les demandes. Réessayez dans une heure.", "The certificate logs did not answer or are limiting requests. Try again in an hour.")}
	}

	var raw []string
	for _, x := range spotter {
		raw = append(raw, x.Names...)
	}
	for _, x := range crtsh {
		raw = append(raw, strings.Split(x.Names, "\n")...)
	}
	names := subdomainsOf(t.Domain, raw)
	r := SubdomainReport{Partial: errSpotter != nil || errCrtsh != nil, Total: len(names), Names: []Subdomain{}}
	names = names[:min(len(names), maxSubdomains)]
	r.Names = make([]Subdomain, len(names))
	slots := make(chan struct{}, 10)
	for i, n := range names {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			r.Names[i] = Subdomain{Name: toUnicode(n), Records: []Record{}}
			for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
				a := c.resolve(ctx, n, typ)
				if a == nil {
					r.Names[i].Unknown = true
				} else {
					for _, rec := range a.records {
						if !contains(r.Names[i].Records, rec) {
							r.Names[i].Records = append(r.Names[i].Records, rec)
						}
					}
				}
			}
		})
	}
	wg.Wait()
	return r
}

// subdomainsOf keeps the valid names under domain, without duplicates, shortest first.
func subdomainsOf(domain string, raw []string) []string {
	var out []string
	for _, n := range raw {
		n = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*.")
		if strings.HasSuffix(n, "."+domain) && len(n) <= 253 && hostname.MatchString(n) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.Count(a, "."), strings.Count(b, ".")), cmp.Compare(a, b))
	})
	return slices.Compact(out)
}
