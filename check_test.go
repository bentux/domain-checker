package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]Target{
		"exemple.fr":                           {"exemple.fr", "exemple.fr", ""},
		"  HTTPS://WWW.Exemple.FR:8443/a?b#c ": {"www.exemple.fr", "exemple.fr", ""},
		"https://paypal.com@evil.com/x":        {"evil.com", "evil.com", ""},
		`https://evil.com\@paypal.com`:         {"evil.com", "evil.com", ""},
		"hxxps://evil[.]com/login":             {"evil.com", "evil.com", ""},
		"contact@exemple.co.uk":                {"exemple.co.uk", "exemple.co.uk", ""},
		"a.b.impots.gouv.fr.":                  {"a.b.impots.gouv.fr", "impots.gouv.fr", ""},
		"moi.github.io":                        {"moi.github.io", "moi.github.io", "github.io"},
		"github.io":                            {"github.io", "github.io", ""},
		"evil.com/?u=https://paypal.com":       {"evil.com", "evil.com", ""},
		"//evil.com/https://paypal.com":        {"evil.com", "evil.com", ""},
		"evil.com/login#://paypal.com":         {"evil.com", "evil.com", ""},
		"my_shop.evil.com":                     {"my_shop.evil.com", "evil.com", ""},
		"r3---sn-abc.googlevideo.com":          {"r3---sn-abc.googlevideo.com", "googlevideo.com", ""},
		"https://sites.google.com/view/x":      {"sites.google.com", "sites.google.com", "sites.google.com"},
		"bit.ly/abc":                           {"bit.ly", "bit.ly", "bit.ly"},
		"pirate.free.fr":                       {"pirate.free.fr", "pirate.free.fr", "free.fr"},
		"mobile.free.fr":                       {"mobile.free.fr", "free.fr", ""},
		"www.wordpress.com":                    {"www.wordpress.com", "wordpress.com", ""},
		"société.fr":                           {"xn--socit-esab.fr", "xn--socit-esab.fr", ""},
	} {
		got, err := parseTarget(in)
		if err != nil || got != want {
			t.Errorf("%q : %+v, %v ; attendu %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "localhost", "192.168.1.1", "http://[::1]/", "co.uk", "a..fr", "javascript:alert(1)", "exemple .fr", strings.Repeat("a", 64) + ".fr", "ex\nemple.fr"} {
		if got, err := parseTarget(in); err == nil || textOf(err).FR == textOf(err).EN {
			t.Errorf("%q accepté : %+v", in, got)
		}
	}
}

func TestImitation(t *testing.T) {
	for in, want := range map[string]string{
		"paypa1.com": "strong", "pаypal.com": "strong", "rnicrosoft.com": "strong", "paypal.com.evil.xyz": "strong",
		"paypal.xyz": "simple", "ameli-remboursement.com": "strong", "paypalsecure.com": "strong", "netfilx.com": "strong", "faceboook.com": "simple", "orange.exemple.fr": "weak", "leboncion.fr": "simple", "netflix.evil.xyz": "strong",
		"orange-county.com": "weak", "start-ups.fr": "weak",
		"paypal-secure.vieux-site.fr": "strong", "www-paypal-com.vieux-site.fr": "strong", "paypa1.vieux-site.fr": "strong", "paypal-aide.weebly.com": "strong",
		"la-poste-suivi.com": "strong", "creditagricole-securite.com": "strong", "la-banque-postale-client.com": "strong", "sncfconnect-remboursement.com": "strong",
		"googleapis.com": "", "sites.google.com": "", "letelegramme.fr": "", "www.exemple.fr": "",
		"paypal.com": "", "www.impots.gouv.fr": "", "ici.fr": "", "grange.fr": "", "orangerie.fr": "", "exemple.fr": "", "wikipedia.org": "", "lemonde.fr": "", "upside.com": "",
	} {
		tg, err := parseTarget(in)
		if err != nil {
			t.Fatal(in, err)
		}
		got := ""
		if im := findImitation(tg); im != nil {
			got = map[bool]string{true: "strong", false: "simple"}[im.Strong]
			if im.Weak {
				got = "weak"
			}
		}
		if got != want {
			t.Errorf("%s : %q, attendu %q", in, got, want)
		}
	}
}

func TestIsPublic(t *testing.T) {
	for ip, want := range map[string]bool{"1.1.1.1": true, "2606:4700::1": true, "127.0.0.1": false, "10.0.0.1": false, "192.168.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false, "fe80::1": false, "fd00::1": false, "::ffff:127.0.0.1": false, "64:ff9b::7f00:1": false} {
		if got := isPublic(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s : %v", ip, got)
		}
	}
}

// good : un domaine ancien, sain et complet ; chaque cas en modifie un aspect.
func good(host string) Facts {
	tg, err := parseTarget(host)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	ans := func(typ, v string) *dnsAnswer { return &dnsAnswer{records: []Record{{typ, v}}} }
	a := ans("A", "93.184.216.34")
	a.addrs = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	return Facts{Target: tg, Now: now, A: a, AAAA: &dnsAnswer{}, NS: ans("NS", "ns1."+tg.Domain), MX: ans("MX", "10 mail."+tg.Domain),
		TXT: ans("TXT", "v=spf1 -all"), DMARC: ans("TXT", "v=DMARC1; p=reject"), CAA: &dnsAnswer{},
		Filters: []FilterResult{{Name: "DNS4EU", Answered: true}, {Name: "Cloudflare Security", Answered: true}},
		Reg:     &Registration{Created: now.AddDate(-12, 0, 0), Expires: now.AddDate(1, 0, 0), Registrar: "Gandi"},
		Cert:    &x509.Certificate{NotAfter: now.AddDate(0, 2, 0)}, CertTried: true}
}

func TestVerdict(t *testing.T) {
	young := func(f *Facts) { f.Reg.Created = f.Now.AddDate(0, 0, -10) }
	nx := func(f *Facts) { f.A = &dnsAnswer{rcode: dnsmessage.RCodeNameError}; f.NS = f.A }
	for name, c := range map[string]struct {
		host, want string
		change     func(*Facts)
	}{
		"sain":                 {"exemple.fr", "safe", func(f *Facts) {}},
		"bloqué":               {"exemple.fr", "danger", func(f *Facts) { f.Filters[0].Blocked = true }},
		"récent":               {"exemple.fr", "caution", young},
		"imitation récente":    {"paypal-client.fr", "danger", young},
		"imitation ancienne":   {"paypal-client.fr", "caution", func(f *Facts) {}},
		"caractères trompeurs": {"paypa1.com", "caution", func(f *Facts) {}},
		"homonyme ancien":      {"paypal.be", "safe", func(f *Facts) {}},
		"mot courant ancien":   {"orange-county.com", "safe", func(f *Facts) {}},
		"mot courant récent":   {"orange-county.com", "caution", young},
		"filtres muets":        {"exemple.fr", "caution", func(f *Facts) { f.Filters[0].Answered = false; f.Filters[1].Answered = false }},
		"clé refusée": {"exemple.fr", "safe", func(f *Facts) {
			f.Filters = append(f.Filters, FilterResult{Name: "URLhaus", Refused: tr("Clé refusée par le service", "Key rejected by the service")})
		}},
		"signalé autrefois": {"exemple.fr", "caution", func(f *Facts) {
			f.Filters = append(f.Filters, FilterResult{Name: "URLhaus", Answered: true, Past: true})
		}},
		"hébergeur connu":          {"exemple.fr", "safe", func(f *Facts) { f.Hosting = &Hosting{"Cloudflare, Inc.", tr("États-Unis", "United States")} }},
		"un filtre muet":           {"exemple.fr", "safe", func(f *Facts) { f.Filters[0].Answered = false }},
		"registre en panne":        {"exemple.fr", "caution", func(f *Facts) { f.Reg, f.RegErr = nil, errors.New("panne") }},
		"registre muet par choix":  {"exemple.de", "caution", func(f *Facts) { f.Reg, f.RegErr = nil, errNoRDAP }},
		"hors ligne":               {"exemple.fr", "failed", func(f *Facts) { f.A, f.AAAA = nil, nil }},
		"inexistant":               {"exemple.fr", "absent", nx},
		"DNS cassé":                {"exemple.fr", "caution", func(f *Facts) { f.A = &dnsAnswer{rcode: dnsmessage.RCodeServerFailure} }},
		"adresse privée":           {"exemple.fr", "caution", func(f *Facts) { f.A.addrs[0] = netip.MustParseAddr("192.168.1.1") }},
		"plateforme partagée":      {"moi.github.io", "caution", func(f *Facts) { f.Reg = nil }},
		"officiel sans registre":   {"github.io", "safe", func(f *Facts) { f.Reg, f.RegErr = nil, errNoRDAP }},
		"absent du registre":       {"exemple.fr", "caution", func(f *Facts) { f.Reg, f.RegErr = nil, errNotFound }},
		"horloge fausse":           {"exemple.fr", "caution", func(f *Facts) { f.Reg.Created = f.Now.AddDate(1, 0, 0) }},
		"sans HTTPS":               {"exemple.fr", "caution", func(f *Facts) { f.Cert, f.CertErr = nil, errors.New("refus") }},
		"page Google":              {"sites.google.com", "caution", func(f *Facts) { f.Reg = nil }},
		"hébergement OVH":          {"evil.cluster1.hosting.ovh.net", "caution", func(f *Facts) { f.Reg = nil }},
		"marque courante, 13 mois": {"amazon-securite.com", "caution", func(f *Facts) { f.Reg.Created = f.Now.AddDate(0, -13, 0) }},
		"leurre 0.0.0.0":           {"exemple.fr", "caution", func(f *Facts) { f.A.addrs = append(f.A.addrs, netip.IPv4Unspecified()) }},
		"alphabet unique":          {"пример.com", "safe", func(f *Facts) {}},
		"suspendu":                 {"exemple.fr", "caution", func(f *Facts) { f.Reg.Status = []string{"server hold"} }},
	} {
		f := good(c.host)
		c.change(&f)
		if r := judge(f); r.Verdict != c.want {
			t.Errorf("%s : %s (%s), attendu %s", name, r.Verdict, r.Summary.FR, c.want)
		} else {
			bilingual(t, name, append(r.Findings, r.Lists...), r.Headline, r.Summary)
		}
	}
}

// Fait passer un vrai message DNS et un vrai JSON RDAP par toute la chaîne, sans Internet.
func TestCheckEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	dns := func(block string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var m dnsmessage.Message
			if err := m.Unpack(body); err != nil {
				t.Error(err)
			}
			q := m.Questions[0]
			m.Response = true
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}
			evil := strings.HasPrefix(q.Name.String(), "evil")
			switch {
			case block == "refused":
				m.RCode = dnsmessage.RCodeRefused
			case q.Type == dnsmessage.TypeA && block == "zero" && evil:
				m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{}}}
			case q.Type == dnsmessage.TypeA:
				m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}}}}
			case q.Type == dnsmessage.TypeTXT:
				m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "<b>\u202e"}}}}
			case q.Type == typeCAA:
				m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.UnknownResource{Type: typeCAA, Data: []byte("\x00\x05issueca.test")}}}
			}
			out, err := m.Pack()
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write(out)
		}
	}
	mux.Handle("/dns", dns(""))
	mux.Handle("/refused", dns("refused"))
	mux.Handle("/zero", dns("zero"))
	var calls atomic.Int32
	mux.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%2 == 1 {
			http.Error(w, "panne", 503)
			return
		}
		dns("zero")(w, r)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	mux.HandleFunc("/boot", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"services": [][][]string{{{"com"}, {srv.URL + "/rdap/"}}}})
	})
	mux.HandleFunc("/rdap/domain/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"events":[{"eventAction":"registration","eventDate":"2001-02-01T00:00:00Z"}],"status":["active"],
			"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Bureau Test"]]]}]}`)
	})
	c := newChecker()
	c.client.Transport = srv.Client().Transport
	c.keys = func() (Keys, error) { return Keys{}, nil }
	c.resolvers = []string{srv.URL + "/absent", srv.URL + "/dns"} // le premier tombe en panne : secours
	c.bootstrap = srv.URL + "/boot"
	c.dialCert = func(context.Context, string, netip.Addr) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(day)}, nil
	}
	for _, f := range []string{"/zero", "/flaky"} {
		c.filters = []filter{{"Filtre", srv.URL + f}}
		if r := c.Check(context.Background(), "evil.com"); r.Verdict != "danger" {
			t.Errorf("%s : %s", f, r.Verdict)
		}
		r := c.Check(context.Background(), "gentil.com")
		out, _ := json.Marshal(r)
		if r.Verdict != "safe" || !strings.Contains(string(out), "1er février 2001 chez Bureau Test") || !strings.Contains(string(out), "Registered on 1 February 2001 with Bureau Test") {
			t.Errorf("%s : %s", f, out)
		}
		for _, want := range []Record{{"TXT", "v=spf1 <b>·"}, {"CAA", "issue ca.test"}} {
			if !contains(r.Records, want) {
				t.Errorf("enregistrement absent : %v dans %v", want, r.Records)
			}
		}
	}
	c.filters = []filter{{"Filtre", srv.URL + "/refused"}}
	if r := c.Check(context.Background(), "gentil.com"); r.Verdict != "caution" || !strings.Contains(r.Lists[0].Detail.FR, "refuse la requête") {
		t.Errorf("refus : %s %+v", r.Verdict, r.Lists)
	}
}

func TestAskFilterWhy(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	c := newChecker()
	c.client.Transport = srv.Client().Transport
	if a, why := c.askFilter(context.Background(), srv.URL, "a.com"); a != nil || why != same("HTTP 404") {
		t.Error(a, why)
	}
	srv.Close()
	if a, why := c.askFilter(context.Background(), srv.URL, "a.com"); a != nil || why.FR != "connexion impossible" {
		t.Error(a, why)
	}
}

func TestBlocked(t *testing.T) {
	zero, real := netip.IPv4Unspecified(), netip.MustParseAddr("1.1.1.1")
	ans := func(ips ...netip.Addr) *dnsAnswer { return &dnsAnswer{addrs: ips} }
	for name, c := range map[string]struct {
		neutral, filtered *dnsAnswer
		want              bool
	}{
		"normal": {ans(real), ans(real), false}, "Cloudflare": {ans(real), ans(zero), true}, "leurre": {ans(real, zero), ans(zero), true},
		"0.0.0.0 d'origine": {ans(zero), ans(zero), false}, "muet": {ans(real), nil, false},
		"DNS4EU":        {ans(real), ans(dns4euWarning), true},
		"cache négatif": {ans(real), &dnsAnswer{rcode: dnsmessage.RCodeNameError}, false},
	} {
		if blocked(c.neutral, c.filtered) != c.want {
			t.Errorf("%s : attendu %v", name, c.want)
		}
	}
}

func FuzzParseTarget(f *testing.F) {
	f.Add("https://a.b.github.io/x")
	f.Fuzz(func(t *testing.T, s string) {
		if tg, err := parseTarget(s); err == nil {
			findImitation(tg)
			if !strings.HasSuffix(tg.Host, tg.Domain) {
				t.Errorf("%q : %+v", s, tg)
			}
		}
	})
}

func FuzzParseDNS(f *testing.F) {
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseDNS(b) })
}

// LIVE=domaine1,domaine2 go test -run TestLive -v : interroge les vrais services. PAGES=1 ouvre aussi les pages.
func TestLive(t *testing.T) {
	if os.Getenv("LIVE") == "" {
		t.Skip("LIVE non défini")
	}
	for _, d := range strings.Split(os.Getenv("LIVE"), ",") {
		out, _ := json.MarshalIndent(newChecker().Check(context.Background(), d), "", " ")
		t.Logf("%s\n%s", d, out)
		if os.Getenv("PAGES") != "" {
			c := newChecker()
			out, _ = json.MarshalIndent(c.Follow(context.Background(), d), "", " ")
			t.Logf("page\n%s", out)
			subs := c.Subdomains(context.Background(), d)
			subs.Names = subs.Names[:min(3, len(subs.Names))]
			out, _ = json.MarshalIndent(subs, "", " ")
			t.Logf("sous-domaines\n%s", out)
		}
	}
}
