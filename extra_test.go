package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFollow(t *testing.T) {
	mux := http.NewServeMux()
	hop := func(path, to string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		})
	}
	hop("/a", "http://user:mdp@cible.com/b")
	hop("/b", "/meta")
	mux.HandleFunc("/meta", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<!doctype html><meta http-equiv=refresh content="0; url='/fin?x=1'">`)
	})
	hop("/boucle", "/boucle")
	mux.HandleFunc("/attente", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<!doctype html><title>PayPal</title><input type=password><meta http-equiv=refresh content="30;url=https://www.paypal.com/x">`)
	})
	hop("/ailleurs", "http://autre.xyz/vide")
	mux.HandleFunc("/vide", func(http.ResponseWriter, *http.Request) {})
	hop("/appli", "ms-msdt:/id")
	mux.HandleFunc("/fin", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<!doctype html><title>PayPal - Connexion</title><form><input type=password></form>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := newChecker()
	c.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	got := c.Follow(context.Background(), "hxxp://lien[.]fr/a")
	want := []string{"http://lien.fr/a", "http://cible.com/b", "http://cible.com/meta", "http://cible.com/fin?x=1"}
	if !reflect.DeepEqual(got.Steps, want) || !got.Moved || got.Verdict != "danger" || got.Error != (Text{}) {
		t.Errorf("%+v", got)
	}
	if r := c.Follow(context.Background(), "http://lien.fr/boucle"); len(r.Steps) != maxHops || r.Error == (Text{}) || r.Moved {
		t.Errorf("boucle : %+v", r)
	}
	if r := c.Follow(context.Background(), "http://paypal-aide.fr/attente"); r.Verdict != "danger" {
		t.Errorf("page d'attente : %+v", r)
	}
	if r := c.Follow(context.Background(), "http://lien.fr/ailleurs"); r.Verdict != "caution" || !r.Moved {
		t.Errorf("redirection ouverte : %+v", r)
	}
	if r := c.Follow(context.Background(), "http://lien.fr/appli"); len(r.Steps) != 1 || r.Verdict != "caution" {
		t.Errorf("application : %+v", r)
	}
}

func TestDialPublicRefusesLocal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := newChecker()
	c.resolvers = nil
	for _, a := range []string{l.Addr().String(), "169.254.169.254:80", "[::1]:80", "192.168.1.1:80"} {
		if conn, err := c.dialPublic(context.Background(), "tcp", a); err == nil {
			conn.Close()
			t.Errorf("%s accepté", a)
		}
	}
}

func TestLists(t *testing.T) {
	answer, status := "", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Auth-Key")+r.Header.Get("X-Goog-Api-Key") != "cle" {
			t.Error("clé absente de l'en-tête")
		}
		if strings.Contains(r.URL.String(), "cle") {
			t.Error("clé dans l'adresse")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	c := newChecker()
	c.urlhaus, c.safeBrowsing = srv.URL, srv.URL
	for _, x := range []struct {
		host, answer string
		status       int
		want         FilterResult
	}{
		{"evil.com", `{"query_status":"ok","urls":[{"url_status":"offline"},{"url_status":"online"}]}`, 200, FilterResult{Name: "URLhaus", Answered: true, Blocked: true, Past: true}},
		{"evil.com", `{"query_status":"ok","urls":[{"url_status":"offline"}]}`, 200, FilterResult{Name: "URLhaus", Answered: true, Past: true}},
		{"github.com", `{"query_status":"ok","urls":[{"url_status":"online"}]}`, 200, FilterResult{Name: "URLhaus", Answered: true, Elsewhere: true}},
		{"evil.com", `{"query_status":"no_results"}`, 200, FilterResult{Name: "URLhaus", Answered: true}},
		{"evil.com", `{"query_status":"unknown_auth_key"}`, 403, FilterResult{Name: "URLhaus", Refused: tr("Clé refusée par le service", "Key rejected by the service")}},
		{"evil.com", `{"error":"Unauthorized"}`, 401, FilterResult{Name: "URLhaus", Refused: tr("Clé refusée par le service", "Key rejected by the service")}},
		{"evil.com", `panne`, 200, FilterResult{Name: "URLhaus"}},
	} {
		answer, status = x.answer, x.status
		tg, _ := parseTarget(x.host)
		if got := c.askURLhaus(context.Background(), tg, "cle"); got != x.want {
			t.Errorf("URLhaus %s : %+v", x.answer, got)
		}
	}
	for a, want := range map[string]bool{`{}`: false, `{"threats":[{"url":"evil.com/","threatTypes":["MALWARE"]}]}`: true} {
		answer, status = a, 200
		if got := c.askSafeBrowsing(context.Background(), "https://evil.com/", "cle"); !got.Answered || got.Blocked != want {
			t.Errorf("Safe Browsing %s : %+v", a, got)
		}
	}
	for _, x := range []struct {
		answer string
		status int
		want   string
	}{
		{`{"error":{"details":[{"reason":"API_KEY_INVALID"}]}}`, 400, "Clé refusée"},
		{`{"error":{"details":[{"reason":"SERVICE_DISABLED"}]}}`, 403, "pas activée"},
		{`{"error":{"details":[{"reason":"API_KEY_SERVICE_BLOCKED"}]}}`, 403, "restrictions"},
		{`{"error":{"status":"INVALID_ARGUMENT"}}`, 400, ""},
		{`{}`, 429, ""},
	} {
		answer, status = x.answer, x.status
		got := c.askSafeBrowsing(context.Background(), "https://evil.com/", "cle")
		if got.Answered || (got.Refused == Text{}) != (x.want == "") || !strings.Contains(got.Refused.FR, x.want) {
			t.Errorf("Safe Browsing %s : %+v", x.answer, got)
		}
	}
}

func TestListLine(t *testing.T) {
	for _, x := range []struct {
		r           FilterResult
		err         error
		level, text string
	}{
		{FilterResult{Answered: true}, nil, ok, "Rien trouvé"},
		{FilterResult{Answered: true, Blocked: true, Past: true}, nil, bad, "malveillant"},
		{FilterResult{Answered: true, Past: true}, nil, warn, "passé"},
		{FilterResult{Answered: true, Elsewhere: true}, nil, info, "sans lien établi"},
		{FilterResult{NoKey: true}, nil, unknown, "pas de clé"},
		{FilterResult{NoKey: true}, io.EOF, unknown, "illisible"},
		{FilterResult{Refused: same("Clé refusée")}, nil, unknown, "Clé refusée"},
		{FilterResult{}, nil, unknown, "Pas de réponse"},
		{FilterResult{Why: same("délai dépassé")}, nil, unknown, "Pas d'avis : délai dépassé"},
	} {
		if got := listLine(x.r, x.err); got.Level != x.level || !strings.Contains(got.Detail.FR, x.text) {
			t.Errorf("%+v : %+v", x.r, got)
		}
	}
}

func TestKeys(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("AppData", os.Getenv("XDG_CONFIG_HOME"))
	if k, err := loadKeys(); err != nil || k != (Keys{}) {
		t.Error(k, err)
	}
	if err := saveKeys(Keys{URLhaus: " abc-1 "}); err != nil {
		t.Error(err)
	}
	if k, err := loadKeys(); err != nil || k.URLhaus != "abc-1" {
		t.Error(k, err)
	}
	if saveKeys(Keys{URLhaus: "a\r\nHost: x"}) == nil {
		t.Error("clé invalide acceptée")
	}
}

func TestKeysRenamed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	old := filepath.Join(dir, "DomaineChecker")
	put := func(key string) {
		if err := os.MkdirAll(old, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(old, "cles.json"), []byte(`{"urlhaus":"`+key+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("ancienne")
	if k, err := loadKeys(); err != nil || k.URLhaus != "ancienne" {
		t.Error(k, err)
	}
	if err := saveKeys(Keys{URLhaus: "nouvelle"}); err != nil {
		t.Fatal(err)
	}
	put("ancienne") // une ancienne version relancée ne doit pas écraser les nouvelles clés
	if k, err := loadKeys(); err != nil || k.URLhaus != "nouvelle" {
		t.Error(k, err)
	}
}

// bilingual vérifie que chaque texte existe dans les deux langues, sans valeur oubliée ni français dans l'anglais.
func bilingual(t *testing.T, name string, list []Finding, more ...Text) {
	t.Helper()
	for _, f := range list {
		more = append(more, f.Title, f.Detail)
	}
	for _, x := range more {
		if x.FR == "" || x.EN == "" || strings.Contains(x.FR+x.EN, "%") || strings.ContainsAny(x.EN, "«»éèêàç") {
			t.Errorf("%s : %+v", name, x)
		}
	}
}

func TestText(t *testing.T) {
	if got := tr("%s et %[2]d", "%[2]d and %[1]s", tr("un", "one"), 2); got != (Text{"un et 2", "2 and one"}) {
		t.Error(got)
	}
	if got := date(time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)); got != (Text{"1er août 2026", "1 August 2026"}) {
		t.Error(got)
	}
	if got := join([]string{"a", "b", "c"}); got != (Text{"a, b et c", "a, b and c"}) {
		t.Error(got)
	}
	if textOf(nil) != (Text{}) || textOf(errInput) != errInput || textOf(io.EOF) != same("EOF") {
		t.Error("textOf")
	}
}

func TestSubdomainsOf(t *testing.T) {
	got := subdomainsOf("exemple.fr", []string{"b.exemple.fr", "*.exemple.fr", "WWW.exemple.fr", "a.b.exemple.fr", "*.b.exemple.fr", "autreexemple.fr", "exemple.fr", "<x>.exemple.fr", "a@exemple.fr"})
	if want := []string{"b.exemple.fr", "www.exemple.fr", "a.b.exemple.fr"}; !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
}

func TestCymruName(t *testing.T) {
	for ip, want := range map[string]string{"1.2.3.4": "4.3.2.1.origin.asn.cymru.com",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com"} {
		if got := cymruName(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s : %s", ip, got)
		}
	}
}

func TestJudgePage(t *testing.T) {
	const text = "<p>" + "Bonjour à toutes et à tous sur ce site. "
	for name, c := range map[string]struct{ addr, body, want string }{
		"simple":            {"https://exemple.fr/", "<title>Accueil</title>" + strings.Repeat(text, 9), ok},
		"connexion normale": {"https://exemple.fr/", "<title>Accueil</title><form action=/login><input type=password></form>", info},
		"marque usurpée":    {"https://netflix-compte.fr/", "<title>Netflix | Connexion</title><input type=PASSWORD>", bad},
		"vraie marque":      {"https://www.netflix.com/", "<title>Netflix</title><form action=/x><input type=password></form>", info},
		"mot courant":       {"https://exemple.fr/", "<title>Orange amère</title><input type=password>", warn},
		"article":           {"https://exemple.fr/", "<title>PayPal augmente ses tarifs</title>", info},
		"envoi ailleurs":    {"https://exemple.fr/", "<form action=https://voleur.xyz/p><input type=password></form>", warn},
		"envoi vers une IP": {"https://exemple.fr/", "<form action=https://1.2.3.4/p><input type=password></form>", bad},
		"envoi en clair":    {"https://exemple.fr/", "<form action=http://exemple.fr/p><input name=cardNumber></form>", bad},
		"page en clair":     {"http://exemple.fr/", "<input autocomplete=cc-number>", bad},
		"plateforme":        {"https://moi.weebly.com/", "<title>Messagerie</title><input type=password>", warn},
		"script":            {"https://exemple.fr/", "<script>var a='" + strings.Repeat("x", 500) + "'</script><div id=app></div>", unknown},
		"titre seul":        {"https://cas.univ.fr/", "<title>Connexion Office 365</title><input type=password>", warn},
		"banque":            {"https://mabanque.bnpparibas/", "<title>BNP Paribas</title><input type=password>", info},
		"e-mail d'abord":    {"https://exemple.fr/", "<title>Sign in to your Microsoft account</title><input type=email>", warn},
		"faux champ texte":  {"https://paypal-x.fr/", "<title>PayPal</title><input type=text name=password>", bad},
		"base piégée":       {"https://exemple.fr/", "<base href=https://voleur.xyz/><form action=login.php><input type=password></form>", warn},
		"espace":            {"https://exemple.fr/", "<form action=' https://voleur.xyz/p'><input type=password></form>", warn},
		"barres inversées":  {"https://exemple.fr/", `<form action="\\voleur.xyz/p"><input type=password></form>`, warn},
		"champ détaché":     {"https://exemple.fr/", "<form id=f action=//voleur.xyz></form><input type=password form=f>", warn},
		"cadre":             {"https://exemple.fr/", "<iframe src=//voleur.xyz></iframe>" + strings.Repeat(text, 9), unknown},
		"trop longue":       {"https://exemple.fr/", "<!--" + strings.Repeat("x", maxPage) + "--><input type=password>", unknown},
		"avec script":       {"https://exemple.fr/", "<script></script>" + strings.Repeat(text, 9), info},
		"secret commenté":   {"https://exemple.fr/", "<!-- <input type=password> -->" + strings.Repeat(text, 9), ok},
	} {
		u, _ := url.Parse(c.addr)
		tg, _ := parseTarget(c.addr)
		p := Page{Status: 200}
		p.parse(strings.NewReader(c.body))
		if got := judgePage(p, u, tg); len(got) == 0 || got[0].Level != c.want {
			t.Errorf("%s : %+v, attendu %s", name, got, c.want)
		} else {
			bilingual(t, name, got)
		}
	}
}

func TestReadPageFile(t *testing.T) {
	req := httptest.NewRequest("GET", "https://exemple.fr/facture.php", nil)
	for _, h := range []http.Header{{"Content-Disposition": {`attachment; filename="facture.exe"`}}, {"Content-Type": {"application/octet-stream"}}, {"Content-Type": {"application/x-msdownload"}}} {
		if p := readPage(&http.Response{StatusCode: 200, Header: h, Request: req, Body: http.NoBody}); p.File == "" {
			t.Errorf("%v : téléchargement manqué", h)
		}
	}
}

func TestReadPagePartial(t *testing.T) {
	req := httptest.NewRequest("GET", "https://exemple.fr/", nil)
	for _, h := range []http.Header{{"Content-Type": {"application/pdf"}}, {"Content-Encoding": {"br"}}, {"Content-Type": {"text/html; charset=utf-16le"}}} {
		if p := readPage(&http.Response{StatusCode: 200, Header: h, Request: req, Body: http.NoBody}); !p.Partial || p.File != "" {
			t.Errorf("%v : %+v", h, p)
		}
	}
	p := readPage(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"*/*"}, "Refresh": {"0; url=/x"}}, Request: req, Body: io.NopCloser(strings.NewReader("<input type=password>"))})
	if !p.Password || p.Refresh != "/x" {
		t.Errorf("%+v", p)
	}
	var many Page
	many.parse(strings.NewReader(strings.Repeat("<form action=/a><input type=password>", 50) + strings.Repeat("<form action=//b.fr/><input type=password>", 50)))
	if len(many.Actions) != 2 {
		t.Error(many.Actions)
	}
}

func TestResolve(t *testing.T) {
	u, _ := url.Parse("https://exemple.fr/a/")
	for ref, want := range map[string]string{`/\voleur.xyz/p`: "https://voleur.xyz/p", " b\n": "https://exemple.fr/a/b", `?x=\`: `https://exemple.fr/a/?x=\`} {
		if got, err := resolve(u, ref); err != nil || got.String() != want {
			t.Errorf("%q : %v %v", ref, got, err)
		}
	}
	if _, err := resolve(u, "/%zz"); err == nil {
		t.Error("adresse illisible acceptée")
	}
}

func FuzzPage(f *testing.F) {
	f.Add("<form action=//x><input type=password><meta http-equiv=refresh content='0;url=/a'>")
	u, _ := url.Parse("https://exemple.fr/")
	f.Fuzz(func(t *testing.T, s string) {
		var p Page
		p.parse(strings.NewReader(s))
		judgePage(p, u, Target{Host: "exemple.fr", Domain: "exemple.fr"})
	})
}
