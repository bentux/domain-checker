package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// filter est un DNS de sécurité qui refuse de répondre pour les domaines malveillants.
type filter struct{ name, url string }

// Checker porte les services interrogés ; les tests les remplacent par des serveurs locaux.
type Checker struct {
	client    *http.Client
	resolvers []string
	filters   []filter
	bootstrap string
	dialCert  func(ctx context.Context, host string, ip netip.Addr) (*x509.Certificate, error)
}

// newChecker configure les services réels, tous en HTTPS et sans clé.
func newChecker() *Checker {
	return &Checker{
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" || len(via) > 4 {
					return errors.New("redirection refusée")
				}
				return nil
			},
		},
		resolvers: []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"},
		filters: []filter{
			{"Quad9", "https://dns.quad9.net/dns-query"},
			{"Cloudflare Security", "https://security.cloudflare-dns.com/dns-query"},
		},
		bootstrap: "https://data.iana.org/rdap/dns.json",
		dialCert:  dialCert,
	}
}

// Facts regroupe les observations brutes ; judge en tire le verdict. nil = pas de réponse.
type Facts struct {
	Target                           Target
	Now                              time.Time
	A, AAAA, NS, MX, TXT, CAA, DMARC *dnsAnswer
	Filters                          []FilterResult
	Reg                              *Registration
	RegErr                           error
	Cert                             *x509.Certificate
	CertErr                          error
	CertTried                        bool
}

// FilterResult est l'avis d'un filtre. Answered faux signifie qu'on ne sait rien, pas que tout va bien.
type FilterResult struct {
	Name     string
	Answered bool
	Blocked  bool
}

// resolve interroge les DNS neutres dans l'ordre et rend la première réponse, ou nil.
func (c *Checker) resolve(ctx context.Context, name string, typ dnsmessage.Type) *dnsAnswer {
	for _, r := range c.resolvers {
		if a, err := queryDoH(ctx, c.client, r, name, typ); err == nil {
			return a
		}
	}
	return nil
}

// gather lance toutes les requêtes en parallèle, puis lit le certificat une fois l'adresse connue.
func (c *Checker) gather(ctx context.Context, t Target) Facts {
	f := Facts{Target: t, Now: time.Now(), Filters: make([]FilterResult, len(c.filters))}
	filtered := make([]*dnsAnswer, len(c.filters))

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
		wg.Go(func() { filtered[i], _ = queryDoH(ctx, c.client, fl.url, t.Host, dnsmessage.TypeA) })
	}
	if t.Shared == "" {
		wg.Go(func() { f.Reg, f.RegErr = lookupRDAP(ctx, c.client, c.bootstrap, t.Domain) })
	}
	wg.Wait()

	for i, a := range filtered {
		f.Filters[i] = FilterResult{c.filters[i].name, answered(a), blocked(f.A, a)}
	}
	for _, ip := range f.addrs() {
		if isPublic(ip) {
			f.CertTried = true
			f.Cert, f.CertErr = c.dialCert(ctx, t.Host, ip)
			break
		}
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

// answered : le filtre a donné une réponse exploitable (« existe » ou « n'existe pas »).
func answered(a *dnsAnswer) bool {
	return a != nil && (a.rcode == dnsmessage.RCodeSuccess || a.rcode == dnsmessage.RCodeNameError)
}

// blocked compare la réponse d'un filtre à celle d'un DNS neutre.
// Un refus Quad9 est un NXDOMAIN sans section « authority » ; Cloudflare répond 0.0.0.0.
func blocked(neutral, filtered *dnsAnswer) bool {
	if neutral == nil || neutral.rcode != dnsmessage.RCodeSuccess || filtered == nil {
		return false
	}
	if filtered.rcode == dnsmessage.RCodeNameError && filtered.authority == 0 {
		return true
	}
	zero := func(ip netip.Addr) bool { return ip == netip.IPv4Unspecified() }
	real := func(ip netip.Addr) bool { return !zero(ip) }
	// Un domaine qui publie lui-même 0.0.0.0, et rien d'autre, n'est pas bloqué pour autant.
	return slices.ContainsFunc(filtered.addrs, zero) && (len(neutral.addrs) == 0 || slices.ContainsFunc(neutral.addrs, real))
}

// dialCert ouvre une connexion TLS vérifiée, lit le certificat et raccroche sans demander de page.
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

// Check est le point d'entrée : saisie brute, puis collecte, puis verdict, en 25 secondes au plus.
func (c *Checker) Check(ctx context.Context, input string) Report {
	t, err := parseTarget(input)
	if err != nil {
		return Report{Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	return judge(c.gather(ctx, t))
}
