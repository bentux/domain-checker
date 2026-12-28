package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const maxHops = 10

// Trail est le chemin suivi par un lien.
type Trail struct {
	Error Text     `json:"error"`
	Steps []string `json:"steps"` // adresses traversées, la dernière est la destination
	Moved bool     `json:"moved"` // la destination est sur un autre domaine

	Findings []Finding `json:"findings"` // analyse de la page d'arrivée
	Verdict  string    `json:"verdict"`  // danger ou caution si la page aggrave le résultat, sinon vide
	Headline Text      `json:"headline"`
	Summary  Text      `json:"summary"`
}

// Follow ouvre le lien et suit ses redirections, puis analyse la page d'arrivée sans exécuter son code.
// Appelée seulement à la demande : l'expéditeur du lien peut voir qu'il a été ouvert.
func (c *Checker) Follow(ctx context.Context, input string) Trail {
	t, err := parseTarget(input)
	if err != nil {
		return Trail{Error: textOf(err)}
	}
	u, err := cleanURL(input)
	if err != nil {
		return Trail{Error: textOf(err)}
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	jar, _ := cookiejar.New(nil) // certains sites redirigent en boucle sans cookie
	transport := &http.Transport{DialContext: c.dial, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 1 << 18}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	r := Trail{Steps: []string{}, Findings: []Finding{}}
	var page *Page
	for range maxHops {
		r.Steps = append(r.Steps, printable(u.String()))
		next, p, err := nextHop(ctx, client, u)
		if err != nil {
			r.Error = tr("La dernière adresse n'a pas répondu ou sa connexion n'est pas sûre. Le chemin s'arrête là.", "The last address did not answer or its connection is not secure. The path stops there.")
			break
		}
		if next == nil {
			page = &p
			break
		}
		// Une page piégée peut demander un secret, puis renvoyer vers le vrai site.
		if p.asksSecret() {
			if here, err := parseTarget(u.String()); err == nil {
				r.Findings = append(r.Findings, judgePage(p, u, here)...)
			}
		}
		if next.Scheme != "http" && next.Scheme != "https" {
			r.Error = tr("Le chemin s'arrête là : le lien veut ouvrir une application.", "The path stops there: the link wants to open an app.")
			r.Findings = append(r.Findings, Finding{warn, tr("Le lien ouvre une application", "The link opens an app"), tr("Il utilise une adresse « %s » au lieu d'une page web. N'acceptez pas si votre navigateur vous le propose.", "It uses a “%s” address instead of a web page. Do not accept if your browser offers to open it.", printable(next.Scheme))})
			break
		}
		next.User = nil
		u = next
		if len(r.Steps) == maxHops {
			r.Error = tr("Le lien enchaîne trop de redirections, ce qui est inhabituel.", "The link goes through too many redirects, which is unusual.")
		}
	}
	end, err := parseTarget(u.String())
	r.Moved = err != nil || end.Domain != t.Domain
	if err != nil {
		r.Findings = append(r.Findings, Finding{warn, tr("Le lien mène à une adresse sans nom de domaine", "The link leads to an address with no domain name"), tr("Un site sérieux n'utilise pas d'adresse IP : %s.", "A serious site does not use an IP address: %s.", printable(u.Host))})
	}
	if err == nil && r.Moved {
		if _, known := isOfficial(end); !known {
			detail := tr("La destination est %s. Le verdict affiché concerne le lien de départ : vérifiez aussi la destination.", "The destination is %s. The verdict shown is about the original link, so check the destination too.", toUnicode(end.Host))
			if im := findImitation(end); im != nil {
				detail = tr("La destination est %s, qui ressemble à %s : %s.", "The destination is %s, which resembles %s: %s.", toUnicode(end.Host), im.Brand, im.How)
			}
			r.Findings = append(r.Findings, Finding{warn, tr("Le lien mène vers un autre domaine", "The link leads to another domain"), detail})
		}
	}
	if page != nil {
		r.Findings = append(r.Findings, judgePage(*page, u, end)...)
	}
	// Le même arbitrage que pour le domaine, gardé seulement s'il aggrave le résultat.
	rep := Report{Findings: r.Findings}
	if conclude(&rep, false, false); rep.Verdict != "safe" {
		r.Verdict, r.Headline, r.Summary = rep.Verdict, rep.Headline, rep.Summary
	}
	return r
}

// nextHop rend l'adresse suivante, ou nil et la page si elle ne redirige pas.
func nextHop(ctx context.Context, client *http.Client, u *url.URL) (*url.URL, Page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, Page{}, err
	}
	// Un navigateur courant : des pages piégées cachent leur destination aux robots.
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	req.Header.Set("Accept-Language", "fr-FR,fr;q=0.9,en;q=0.5")
	resp, err := client.Do(req)
	if err != nil {
		return nil, Page{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		if l := resp.Header.Get("Location"); l != "" {
			next, err := resolve(u, l)
			return next, Page{}, err
		}
	}
	p := readPage(resp)
	if p.Refresh != "" {
		next, err := resolve(p.baseOf(u), p.Refresh)
		if err != nil {
			return nil, p, err
		}
		if next.String() != u.String() { // une page qui se recharge elle-même n'est pas une étape
			return next, p, nil
		}
	}
	return nil, p, nil
}

// dialPublic résout le nom par DNS chiffré et refuse le réseau local, à chaque connexion.
func (c *Checker) dialPublic(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			if a := c.resolve(ctx, host, typ); a != nil {
				ips = append(ips, a.addrs...)
			}
		}
	}
	d := net.Dialer{Timeout: 6 * time.Second}
	last := errors.New("aucune adresse publique")
	for _, ip := range ips[:min(len(ips), 4)] {
		if !isPublic(ip) {
			continue
		}
		conn, err := d.DialContext(ctx, network, netip.AddrPortFrom(ip, uint16(p)).String())
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}
