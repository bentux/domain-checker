package main

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Target describes the name entered. All names are in ASCII (punycode).
type Target struct {
	Host   string // full name, e.g. www.example.com
	Domain string // part that someone actually registered, e.g. example.com
	Shared string // platform where anyone can publish, e.g. github.io, otherwise empty
}

var (
	scheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	// Rules close to those of browsers: "_" and "---" are accepted.
	toASCII  = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(false), idna.CheckHyphens(false))
	hostname = regexp.MustCompile(`^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$`)
)

// platforms: platforms missing from the public suffix list, with their official subdomains.
// shortcut: short list kept by hand, add to it when a link shortener or a host is missing.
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

// cleanURL reads the input the way a browser would, as http(s) and without credentials.
func cleanURL(input string) (*url.URL, error) {
	s := strings.TrimSpace(input)
	if s == "" || len(s) > 4096 {
		return nil, errInput
	}
	// "Defanged" forms used in security alerts.
	s = strings.NewReplacer("[.]", ".", "(.)", ".").Replace(s)
	prefix := scheme.FindString(s)
	s = strings.TrimLeft(s[len(prefix):], `/\`)
	// Browsers read "\" as "/" before the parameters.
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

// parseTarget extracts the host name from the input, then isolates the registered domain.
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
		// The platform itself (github.io): go up to the registered domain.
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

// onPlatform recognizes the platforms of the platforms list.
func onPlatform(host string) (Target, bool) {
	for p, official := range platforms {
		if host == p {
			// free.fr and wordpress.com host their authors on subdomains: the home page is official.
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

// toUnicode returns the readable form of a punycode name.
func toUnicode(name string) string {
	u, err := idna.Display.ToUnicode(name)
	if err != nil {
		return name
	}
	return u
}
