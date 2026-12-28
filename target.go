package main

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Target décrit le nom saisi. Tous les noms sont en ASCII (punycode).
type Target struct {
	Host   string // nom complet, ex. www.exemple.fr
	Domain string // partie que quelqu'un a réellement réservée, ex. exemple.fr
	Shared string // plateforme où n'importe qui publie, ex. github.io, sinon vide
}

var (
	scheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	// Règles proches de celles des navigateurs : « _ » et « --- » sont acceptés.
	toASCII  = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(false), idna.CheckHyphens(false))
	hostname = regexp.MustCompile(`^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$`)
)

// platforms : plateformes absentes de la liste publique des suffixes, avec leurs sous-domaines officiels.
// shortcut: liste courte tenue à la main, à compléter quand un raccourcisseur ou un hébergeur manque.
var platforms = func() map[string]string {
	m := map[string]string{"free.fr": " mobile portail webmail zimbra imp subscribe assistance adsl fibre pro signup boutique "}
	for _, d := range strings.Fields(`bit.ly tinyurl.com t.co cutt.ly is.gd rb.gy ow.ly shorturl.at goo.gl lnkd.in linktr.ee t.me we.tl
		forms.gle sites.google.com docs.google.com drive.google.com forms.google.com storage.googleapis.com googleusercontent.com
		forms.office.com sharepoint.com 1drv.ms githubusercontent.com wordpress.com weebly.com wixsite.com typeform.com jimdofree.com
		godaddysites.com square.site notion.site canva.site pagesperso-orange.fr`) {
		m[d] = ""
	}
	return m
}()

var errInput = tr("Saisissez un nom de domaine, par exemple exemple.fr", "Enter a domain name, for example example.com")

// cleanURL lit la saisie comme le ferait un navigateur, en http(s) et sans identifiants.
func cleanURL(input string) (*url.URL, error) {
	s := strings.TrimSpace(input)
	if s == "" || len(s) > 4096 {
		return nil, errInput
	}
	// Formes « désarmées » des alertes de sécurité.
	s = strings.NewReplacer("[.]", ".", "(.)", ".").Replace(s)
	prefix := scheme.FindString(s)
	s = strings.TrimLeft(s[len(prefix):], `/\`)
	// Les navigateurs lisent « \ » comme « / » avant les paramètres.
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = strings.ReplaceAll(s[:i], `\`, "/") + s[i:]
	} else {
		s = strings.ReplaceAll(s, `\`, "/")
	}
	proto := "https://"
	if p := strings.ToLower(prefix); p == "http://" || p == "hxxp://" {
		proto = "http://"
	}
	u, err := url.Parse(proto + s)
	if err != nil {
		return nil, errInput
	}
	u.User = nil
	return u, nil
}

// parseTarget extrait le nom d'hôte de la saisie, puis isole le domaine réservé.
func parseTarget(input string) (Target, error) {
	u, err := cleanURL(input)
	if err != nil {
		return Target{}, err
	}
	name := strings.TrimSuffix(u.Hostname(), ".")
	if _, err := netip.ParseAddr(name); err == nil {
		return Target{}, tr("Ceci est une adresse IP. Saisissez un nom de domaine, par exemple exemple.fr", "This is an IP address. Enter a domain name, for example example.com")
	}
	host, err := toASCII.ToASCII(name)
	if err != nil || len(host) > 253 || !hostname.MatchString(host) {
		return Target{}, errInput
	}
	if t, ok := onPlatform(host); ok {
		return t, nil
	}

	suffix, icann := publicsuffix.PublicSuffix(host)
	if !icann && strings.Contains(suffix, ".") {
		if host != suffix {
			d, err := publicsuffix.EffectiveTLDPlusOne(host)
			if err != nil {
				return Target{}, errInput
			}
			return Target{Host: host, Domain: d, Shared: suffix}, nil
		}
		// La plateforme elle-même (github.io) : on remonte jusqu'au domaine réservé.
		for !icann && strings.Contains(suffix, ".") {
			_, parent, _ := strings.Cut(suffix, ".")
			suffix, icann = publicsuffix.PublicSuffix(parent)
		}
	}
	if host == suffix {
		return Target{}, tr("« %[1]s » est une extension, pas un nom de domaine. Saisissez par exemple exemple.%[1]s", "“%[1]s” is an extension, not a domain name. Enter for example example.%[1]s", host)
	}
	rest := strings.TrimSuffix(host, "."+suffix)
	return Target{Host: host, Domain: rest[strings.LastIndex(rest, ".")+1:] + "." + suffix}, nil
}

// onPlatform reconnaît les plateformes de la liste platforms.
func onPlatform(host string) (Target, bool) {
	for p, official := range platforms {
		if host == p {
			// free.fr et wordpress.com hébergent leurs auteurs en sous-domaine : l'accueil est officiel.
			if official != "" || p == "wordpress.com" || p == "weebly.com" || p == "typeform.com" {
				return Target{}, false
			}
			return Target{Host: host, Domain: p, Shared: p}, true
		}
		if sub, ok := strings.CutSuffix(host, "."+p); ok {
			label := sub[strings.LastIndex(sub, ".")+1:]
			if label == "www" || strings.Contains(official, " "+label+" ") {
				return Target{}, false
			}
			return Target{Host: host, Domain: label + "." + p, Shared: p}, true
		}
	}
	return Target{}, false
}

// toUnicode rend la forme lisible d'un nom en punycode.
func toUnicode(name string) string {
	u, err := idna.Display.ToUnicode(name)
	if err != nil {
		return name
	}
	return u
}
