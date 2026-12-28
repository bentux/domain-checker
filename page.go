package main

import (
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

const maxPage = 2 << 20

// Page est ce que l'outil retient d'une page. Il n'exécute aucun script et n'affiche rien de son contenu.
type Page struct {
	Status   int
	File     string // nom du fichier si le lien télécharge au lieu d'afficher
	Title    string
	Base     string   // adresse de référence des liens relatifs
	Refresh  string   // redirection écrite dans la page ou l'en-tête
	Actions  []string // destinations des formulaires qui demandent un secret
	Password bool
	Card     bool
	Login    bool // demande une adresse e-mail ou un identifiant
	Scripts  bool
	Partial  bool // une partie du contenu n'a pas pu être lue
	Text     int  // lettres visibles
}

var (
	risky         = regexp.MustCompile(`(?i)\.(exe|msi|msix|appx|scr|com|bat|cmd|ps1|vbs|js|jse|hta|lnk|iso|img|vhd|zip|rar|7z|apk|dmg|pkg|jar|docm|xlsm|xll|one)$`)
	displayed     = regexp.MustCompile(`^(text|image|audio|video)/|^application/(pdf|json|xml|javascript|[a-z.]+\+(json|xml))$`)
	readable      = regexp.MustCompile(`(?i)^(|utf-?8|us-ascii|iso-8859-\d+|windows-125\d)$`)
	cardField     = regexp.MustCompile(`(?i)cc-number|cc-csc|card.?number|num.?carte|numero.?carte|\bcvv|\bcvc|cryptogramme`)
	passwordField = regexp.MustCompile(`(?i)passw|\bpwd\b|mot.?de.?passe|\bmdp\b`)
	loginField    = regexp.MustCompile(`(?i)login|user.?name|user.?id|identifiant`)
	refreshTo     = regexp.MustCompile(`(?i)^\s*(\d+)[\d.]*\s*[;,]?\s*(?:url\s*=)?\s*['"]?([^'"]+)`)
)

const maxActions = 10

func readPage(resp *http.Response) Page {
	p := Page{Status: resp.StatusCode}
	kind, format, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	disposition, params, _ := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	name := params["filename"]
	if name == "" {
		name = path.Base(resp.Request.URL.Path)
	}
	page := kind == "" || strings.HasSuffix(kind, "/*") || strings.Contains(kind, "html")
	if disposition == "attachment" || !page && (risky.MatchString(name) || !displayed.MatchString(kind)) {
		p.File = printable(name)
		return p
	}
	p.setRefresh(resp.Header.Get("Refresh"))
	// Go retire Content-Encoding quand il a décompressé lui-même.
	if !page || resp.Header.Get("Content-Encoding") != "" || !readable.MatchString(format["charset"]) {
		p.Partial = true
		return p
	}
	p.parse(resp.Body)
	return p
}

func (p *Page) setRefresh(content string) {
	if m := refreshTo.FindStringSubmatch(content); m != nil && p.Refresh == "" {
		if n, err := strconv.Atoi(m[1]); err == nil && n <= 30 {
			p.Refresh = m[2]
		}
	}
}

func (p *Page) asksSecret() bool { return p.Password || p.Card }

func (p *Page) addAction(a string) {
	if a != "" && len(p.Actions) < maxActions && !slices.Contains(p.Actions, a) {
		p.Actions = append(p.Actions, a)
	}
}

// parse lit la page au fil de l'eau : pas d'arbre en mémoire, donc pas d'imbrication piégée.
func (p *Page) parse(body io.Reader) {
	limited := &io.LimitedReader{R: body, N: maxPage}
	z := html.NewTokenizer(limited)
	z.SetMaxBuf(maxPage)
	action, secret, inTitle, hidden := "", false, false, 0
	forms, remote := map[string]string{}, []string{} // champs rattachés à un formulaire par son identifiant
	closeForm := func() {
		if secret {
			p.addAction(action)
		}
		action, secret = "", false
	}
	for {
		switch z.Next() {
		case html.ErrorToken:
			closeForm()
			for _, id := range remote {
				p.addAction(forms[id])
			}
			p.Partial = p.Partial || z.Err() != io.EOF || limited.N <= 0
			p.Title = printable(strings.Join(strings.Fields(strings.ToValidUTF8(p.Title, "")), " "))
			return
		case html.TextToken:
			if inTitle && len(p.Title) < 500 {
				p.Title += string(z.Text())
			} else if hidden == 0 {
				p.Text += len(strings.TrimSpace(string(z.Text())))
			}
		case html.EndTagToken:
			switch n, _ := z.TagName(); string(n) {
			case "title":
				inTitle = false
			case "script", "style", "noscript":
				hidden = max(0, hidden-1)
			case "form":
				closeForm()
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			a := map[string]string{}
			for _, x := range t.Attr {
				if _, seen := a[x.Key]; !seen { // comme les navigateurs, le premier attribut l'emporte
					a[x.Key] = x.Val
				}
			}
			switch t.Data {
			case "title":
				inTitle = p.Title == ""
			case "base":
				if p.Base == "" {
					p.Base = a["href"]
				}
			case "iframe", "frame", "object", "embed":
				p.Partial = true
			case "script":
				p.Scripts = true
				hidden++
			case "style", "noscript":
				hidden++
			case "form":
				closeForm()
				action = a["action"]
				if a["id"] != "" && len(forms) < 1000 {
					forms[a["id"]] = action
				}
			case "input", "button":
				kind := strings.ToLower(strings.TrimSpace(a["type"]))
				name := a["autocomplete"] + " " + a["name"] + " " + a["id"]
				asks := false
				switch {
				case t.Data == "button" || kind == "hidden" || kind == "submit" || kind == "checkbox" || kind == "radio":
				case kind == "password" || passwordField.MatchString(name):
					p.Password, asks = true, true
				case cardField.MatchString(name):
					p.Card, asks = true, true
				case kind == "email" || loginField.MatchString(name):
					p.Login = true
				}
				if asks && a["form"] != "" {
					if len(remote) < 1000 {
						remote = append(remote, a["form"])
					}
				} else if asks {
					secret = true
				}
				if secret {
					p.addAction(a["formaction"])
				}
			case "meta":
				if strings.EqualFold(a["http-equiv"], "refresh") {
					p.setRefresh(a["content"])
				}
			}
		}
	}
}

// resolve lit une adresse écrite dans une page ou un en-tête comme le ferait un navigateur.
func resolve(base *url.URL, ref string) (*url.URL, error) {
	ref = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(ref))
	path, rest := ref, ""
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		path, rest = ref[:i], ref[i:]
	}
	return base.Parse(strings.ReplaceAll(path, `\`, "/") + rest)
}

// baseOf rend l'adresse de référence de la page.
func (p *Page) baseOf(u *url.URL) *url.URL {
	if p.Base != "" {
		if b, err := resolve(u, p.Base); err == nil {
			return b
		}
	}
	return u
}

// judgePage transforme la page d'arrivée en constats. u est son adresse, t son domaine.
func judgePage(p Page, u *url.URL, t Target) []Finding {
	out := []Finding{}
	add := func(level, title, detail string) { out = append(out, Finding{level, title, detail}) }
	if p.File != "" {
		add(warn, "Le lien télécharge un fichier", "« "+p.File+" ». N'ouvrez ce fichier que si vous l'attendiez et connaissez son expéditeur.")
		return out
	}
	if p.Status >= 400 {
		add(info, "La page répond par une erreur", "Code "+strconv.Itoa(p.Status)+". Le site peut aussi refuser les outils automatiques, donc son contenu n'a pas pu être jugé.")
	}
	secret := p.asksSecret()
	what := "un identifiant"
	if p.Password {
		what = "un mot de passe"
	}
	if p.Card {
		what = "un numéro de carte"
		if p.Password {
			what = "un mot de passe et un numéro de carte"
		}
	}
	owner, official := isOfficial(t)
	b := brandIn(p.Title)
	if secret {
		for _, a := range p.Actions {
			dest, err := resolve(p.baseOf(u), a)
			if err != nil {
				add(warn, "Destination illisible", "La page demande "+what+" et l'envoie vers une adresse mal formée.")
				continue
			}
			if dest.Scheme != "http" && dest.Scheme != "https" {
				continue
			}
			d, err := parseTarget(dest.String())
			if err != nil {
				add(bad, "Vos données partiraient vers une adresse IP", "La page demande "+what+" et l'envoie vers "+printable(dest.Host)+".")
			} else if to, known := isOfficial(d); d.Domain != t.Domain && !(official && known && to == owner) {
				add(warn, "Vos données partiraient vers un autre site", "La page demande "+what+" et l'envoie vers "+toUnicode(d.Domain)+".")
			} else if dest.Scheme == "http" {
				add(bad, "Vos données partiraient sans protection", "La page demande "+what+" et l'envoie sans chiffrement.")
			}
		}
		if u.Scheme == "http" {
			add(bad, "Saisie sans protection", "La page demande "+what+" sur une connexion non chiffrée.")
		}
	}
	switch {
	// Un titre seul ne suffit pas à accuser : revendeurs et connexions d'entreprise citent aussi des marques.
	case b != nil && !official && secret && !b.common && (t.Shared != "" || findImitation(t) != nil):
		add(bad, "La page se fait passer pour "+b.name, "Son titre cite "+b.name+" et elle demande "+what+", mais l'adresse officielle est "+b.domains[0]+".")
	// Une page courte qui ne demande que l'e-mail est souvent la première étape d'un hameçonnage.
	case b != nil && !official && (secret || p.Login && p.Text < 1500):
		add(warn, "La page cite "+b.name+" et demande "+what, "L'adresse officielle de cette marque est "+b.domains[0]+".")
	case b != nil && !official:
		add(info, "La page cite "+b.name, "Ce n'est pas son site officiel ("+b.domains[0]+"). C'est courant dans un article ou chez un revendeur.")
	case secret && t.Shared != "":
		add(warn, "Saisie sur une plateforme ouverte à tous", "La page demande "+what+", alors que n'importe qui a pu la créer.")
	case secret:
		add(info, "La page demande "+what, "C'est normal si vous connaissez ce site et l'avez ouvert vous-même.")
	case p.Status < 400 && (p.Partial || p.Scripts && p.Text < 200):
		add(unknown, "Page analysée en partie", "Une partie de son contenu n'est pas lisible sans l'ouvrir vraiment, ce que l'outil évite par sécurité.")
	case p.Status < 400 && p.Scripts:
		add(info, "Rien de suspect repéré dans la page", "Elle contient du code que l'outil n'exécute pas : une demande de mot de passe pourrait n'apparaître qu'à l'ouverture.")
	case p.Status < 400:
		add(ok, "Rien de suspect dans la page", "Aucune demande de mot de passe ou de carte, aucune marque usurpée repérée.")
	}
	return out
}

// brandIn trouve une marque citée comme mot entier dans un titre.
func brandIn(title string) *brand {
	words := func(s string) string {
		return " " + strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789éèêàçôîû", r)
		}), " ") + " "
	}
	t := words(title)
	for i, b := range brands {
		if strings.Contains(t, words(b.name)) || strings.Contains(t, words(b.label)) {
			return &brands[i]
		}
	}
	return nil
}
