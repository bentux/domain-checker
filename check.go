package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// filter is a security DNS that refuses to answer for malicious domains.
type filter struct{ name, url string }

// Checker holds the services queried; the tests replace them with local servers.
type Checker struct {
	client    *http.Client
	resolvers []string
	filters   []filter
	bootstrap string

	certspotter, crtsh, urlhaus, safeBrowsing string

	keys     func() (Keys, error)
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	dialCert func(ctx context.Context, host string, ip netip.Addr) (*x509.Certificate, error)
}

// newChecker sets up the real services, all over HTTPS and without a key.
func newChecker() *Checker {
	c := &Checker{
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" || len(via) > 4 {
					return errors.New("redirect refused")
				}
				return nil
			},
		},
		resolvers: []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"},
		filters: []filter{
			{"Cloudflare Security", "https://security.cloudflare-dns.com/dns-query"},
			{"DNS4EU", "https://protective.joindns4.eu/dns-query"},
			{"Control D", "https://freedns.controld.com/p1"},
		},
		bootstrap: "https://data.iana.org/rdap/dns.json",
		dialCert:  dialCert,
		keys:      loadKeys,

		certspotter:  "https://api.certspotter.com/v1/issuances",
		crtsh:        "https://crt.sh/",
		urlhaus:      "https://urlhaus-api.abuse.ch/v1/host/",
		safeBrowsing: "https://safebrowsing.googleapis.com/v5/urls:search",
	}
	c.dial = c.dialPublic
	return c
}

// Facts gathers the raw observations; judge draws the verdict from them. nil = no answer.
type Facts struct {
	Target                           Target
	Now                              time.Time
	A, AAAA, NS, MX, TXT, CAA, DMARC *dnsAnswer
	Filters                          []FilterResult
	Reg                              *Registration
	RegErr                           error
	Cert                             *x509.Certificate
	CertErr                          error
	Hosting                          *Hosting
	KeysErr                          error
	CertTried                        bool
}

// FilterResult is the opinion of one filter. Answered false means that nothing is known, not that all is well.
type FilterResult struct {
	Name      string
	Answered  bool
	Blocked   bool
	Past      bool // reported, but no longer active
	Elsewhere bool // reported on a site open to anyone, with no proven link to the address
	NoKey     bool // not queried
	Refused   Text // why the key was rejected
	Why       Text // why there was no answer, if known
}

// resolve queries the neutral DNS services in order and returns the first answer, or nil.
func (c *Checker) resolve(ctx context.Context, name string, typ dnsmessage.Type) *dnsAnswer {
	for _, r := range c.resolvers {
		if a, err := queryDoH(ctx, c.client, r, name, typ); err == nil {
			return a
		}
	}
	return nil
}

// askFilter queries a filter, twice if needed: a brief outage must not cost an opinion.
func (c *Checker) askFilter(ctx context.Context, endpoint, host string) (a *dnsAnswer, why Text) {
	for range 2 {
		try, cancel := context.WithTimeout(ctx, 5*time.Second)
		var err error
		a, err = queryDoH(try, c.client, endpoint, host, dnsmessage.TypeA)
		cancel()
		if answered(a) {
			return a, Text{}
		}
		if u, isNet := errors.AsType[*url.Error](err); isNet && u.Timeout() {
			why = tr("délai dépassé", "timed out")
		} else if isNet {
			why = tr("connexion impossible", "could not connect")
		} else if err != nil {
			why = textOf(err)
		} else if a.rcode == dnsmessage.RCodeRefused {
			why = tr("le service refuse la requête", "the service refuses the request")
		} else {
			why = tr("erreur DNS %d", "DNS error %d", int(a.rcode))
		}
		c.client.CloseIdleConnections() // the second try must not reuse a dead connection
	}
	return a, why
}

// gather runs all requests in parallel, then reads the certificate once the address is known.
func (c *Checker) gather(ctx context.Context, t Target, link string) Facts {
	f := Facts{Target: t, Now: time.Now(), Filters: make([]FilterResult, len(c.filters))}
	filtered := make([]*dnsAnswer, len(c.filters))
	var keys Keys
	keys, f.KeysErr = c.keys()
	urlhaus, safe := FilterResult{Name: "URLhaus", NoKey: true}, FilterResult{Name: "Google Safe Browsing", NoKey: true}

	var wg sync.WaitGroup
	ask := func(dst **dnsAnswer, name string, typ dnsmessage.Type) {
		wg.Go(func() { *dst = c.resolve(ctx, name, typ) })
	}
	ask(&f.A, t.Host, dnsmessage.TypeA)
	ask(&f.AAAA, t.Host, dnsmessage.TypeAAAA)
	ask(&f.NS, t.Domain, dnsmessage.TypeNS)
	ask(&f.MX, t.Domain, dnsmessage.TypeMX)
	ask(&f.TXT, t.Domain, dnsmessage.TypeTXT)
	ask(&f.CAA, t.Domain, typeCAA)
	ask(&f.DMARC, "_dmarc."+t.Domain, dnsmessage.TypeTXT)
	for i, fl := range c.filters {
		wg.Go(func() { filtered[i], f.Filters[i].Why = c.askFilter(ctx, fl.url, t.Host) })
	}
	if t.Shared == "" {
		wg.Go(func() { f.Reg, f.RegErr = lookupRDAP(ctx, c.client, c.bootstrap, t.Domain) })
	}
	if keys.URLhaus != "" {
		wg.Go(func() { urlhaus = c.askURLhaus(ctx, t, keys.URLhaus) })
	}
	if keys.SafeBrowsing != "" {
		wg.Go(func() { safe = c.askSafeBrowsing(ctx, link, keys.SafeBrowsing) })
	}
	wg.Wait()

	for i, a := range filtered {
		f.Filters[i] = FilterResult{Name: c.filters[i].name, Answered: answered(f.A) && answered(a), Blocked: blocked(f.A, a), Why: f.Filters[i].Why}
	}
	f.Filters = append(f.Filters, urlhaus, safe)
	if i := slices.IndexFunc(f.addrs(), isPublic); i >= 0 {
		ip := f.addrs()[i]
		f.CertTried = true
		wg.Go(func() { f.Cert, f.CertErr = c.dialCert(ctx, t.Host, ip) })
		wg.Go(func() { f.Hosting = c.lookupHosting(ctx, ip) })
		wg.Wait()
	}
	return f
}

func (f *Facts) addrs() (out []netip.Addr) {
	for _, a := range []*dnsAnswer{f.A, f.AAAA} {
		if a != nil {
			out = append(out, a.addrs...)
		}
	}
	return out
}

// answered: the filter gave a usable answer ("exists" or "does not exist").
func answered(a *dnsAnswer) bool {
	return a != nil && (a.rcode == dnsmessage.RCodeSuccess || a.rcode == dnsmessage.RCodeNameError)
}

// Observed on malware.wicar.org on 28 December 2026, not documented by DNS4EU.
var dns4euWarning = netip.MustParseAddr("51.15.69.11")

// blocked compares a filter's answer with that of a neutral DNS.
// Cloudflare and Control D answer 0.0.0.0, DNS4EU the address of its warning page.
func blocked(neutral, filtered *dnsAnswer) bool {
	if neutral == nil || neutral.rcode != dnsmessage.RCodeSuccess || filtered == nil {
		return false
	}
	refusal := func(ip netip.Addr) bool { return ip == netip.IPv4Unspecified() || ip == dns4euWarning }
	real := func(ip netip.Addr) bool { return !refusal(ip) }
	// A domain that itself publishes 0.0.0.0, and nothing else, is not blocked for all that.
	return slices.ContainsFunc(filtered.addrs, refusal) && (len(neutral.addrs) == 0 || slices.ContainsFunc(neutral.addrs, real))
}

// dialCert opens a verified TLS connection, reads the certificate and hangs up without requesting a page.
func dialCert(ctx context.Context, host string, ip netip.Addr) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0], nil
}

// Check is the entry point: raw input, then collection, then verdict, in 25 seconds at most.
func (c *Checker) Check(ctx context.Context, input string) Report {
	t, err := parseTarget(input)
	if err != nil {
		return Report{Error: textOf(err)}
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	u, err := cleanURL(input)
	if err != nil {
		return Report{Error: textOf(err)}
	}
	return judge(c.gather(ctx, t, u.Scheme+"://"+t.Host+u.EscapedPath()))
}
