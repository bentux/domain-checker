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
	"strconv"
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

	certspotter, crtsh, urlhaus, safeBrowsing string

	keys     func() (Keys, error)
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	dialCert func(ctx context.Context, host string, ip netip.Addr) (*x509.Certificate, error)
}

// newChecker configure les services réels, tous en HTTPS et sans clé.
func newChecker() *Checker {
	c := &Checker{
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
	Hosting                          *Hosting
	KeysErr                          error
	CertTried                        bool
}

// FilterResult est l'avis d'un filtre. Answered faux signifie qu'on ne sait rien, pas que tout va bien.
type FilterResult struct {
	Name      string
	Answered  bool
	Blocked   bool
	Past      bool   // signalé, mais plus actif
	Elsewhere bool   // signalé sur un site ouvert à tous, sans lien établi avec l'adresse
	NoKey     bool   // pas consulté
	Refused   string // motif du refus de la clé
	Why       string // motif d'une absence de réponse, s'il est connu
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

// askFilter interroge un filtre, deux fois s'il le faut : une coupure brève ne doit pas priver d'un avis.
func (c *Checker) askFilter(ctx context.Context, endpoint, host string) (a *dnsAnswer, why string) {
	for range 2 {
		try, cancel := context.WithTimeout(ctx, 5*time.Second)
		var err error
		a, err = queryDoH(try, c.client, endpoint, host, dnsmessage.TypeA)
		cancel()
		if answered(a) {
			return a, ""
		}
		if u, isNet := errors.AsType[*url.Error](err); isNet && u.Timeout() {
			why = "délai dépassé"
		} else if isNet {
			why = "connexion impossible"
		} else if err != nil {
			why = err.Error()
		} else {
			why = "erreur DNS " + strconv.Itoa(int(a.rcode))
		}
		c.client.CloseIdleConnections() // le second essai ne doit pas reprendre une connexion morte
	}
	return a, why
}

// gather lance toutes les requêtes en parallèle, puis lit le certificat une fois l'adresse connue.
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

// answered : le filtre a donné une réponse exploitable (« existe » ou « n'existe pas »).
func answered(a *dnsAnswer) bool {
	return a != nil && (a.rcode == dnsmessage.RCodeSuccess || a.rcode == dnsmessage.RCodeNameError)
}

// Constatée sur malware.wicar.org le 28 décembre 2026, DNS4EU ne la documente pas.
var dns4euWarning = netip.MustParseAddr("51.15.69.11")

// blocked compare la réponse d'un filtre à celle d'un DNS neutre.
// Un refus Quad9 est un NXDOMAIN sans section « authority » ; Cloudflare et Control D répondent 0.0.0.0,
// DNS4EU l'adresse de sa page d'avertissement.
func blocked(neutral, filtered *dnsAnswer) bool {
	if neutral == nil || neutral.rcode != dnsmessage.RCodeSuccess || filtered == nil {
		return false
	}
	if filtered.rcode == dnsmessage.RCodeNameError && filtered.authority == 0 {
		return true
	}
	refusal := func(ip netip.Addr) bool { return ip == netip.IPv4Unspecified() || ip == dns4euWarning }
	real := func(ip netip.Addr) bool { return !refusal(ip) }
	// Un domaine qui publie lui-même 0.0.0.0, et rien d'autre, n'est pas bloqué pour autant.
	return slices.ContainsFunc(filtered.addrs, refusal) && (len(neutral.addrs) == 0 || slices.ContainsFunc(neutral.addrs, real))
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
	u, err := cleanURL(input)
	if err != nil {
		return Report{Error: err.Error()}
	}
	return judge(c.gather(ctx, t, u.Scheme+"://"+t.Host+u.EscapedPath()))
}
