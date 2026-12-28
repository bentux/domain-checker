package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"unicode"

	"golang.org/x/net/dns/dnsmessage"
)

const typeCAA dnsmessage.Type = 257

// Record est un enregistrement DNS tel qu'il est affiché.
type Record struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// dnsAnswer est une réponse DNS décodée.
type dnsAnswer struct {
	rcode     dnsmessage.RCode
	secure    bool // validé par DNSSEC
	authority int
	addrs     []netip.Addr
	records   []Record
}

// values rend les valeurs d'un type donné. Accepte un récepteur nil.
func (a *dnsAnswer) values(typ string) (out []string) {
	if a == nil {
		return nil
	}
	for _, r := range a.records {
		if r.Type == typ {
			out = append(out, r.Value)
		}
	}
	return out
}

// queryDoH pose une question DNS par HTTPS (RFC 8484).
func queryDoH(ctx context.Context, client *http.Client, endpoint, name string, typ dnsmessage.Type) (*dnsAnswer, error) {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true, AuthenticData: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: typ, Class: dnsmessage.ClassINET}},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS : HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	return parseDNS(body)
}

// parseDNS décode une réponse DNS brute, considérée comme non fiable.
func parseDNS(body []byte) (*dnsAnswer, error) {
	var m dnsmessage.Message
	if err := m.Unpack(body); err != nil {
		return nil, err
	}
	if !m.Response {
		return nil, errors.New("DNS : réponse invalide")
	}
	a := &dnsAnswer{rcode: m.RCode, secure: m.AuthenticData, authority: len(m.Authorities)}
	add := func(typ, v string) { a.records = append(a.records, Record{typ, printable(v)}) }
	for _, r := range m.Answers {
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			ip := netip.AddrFrom4(b.A)
			a.addrs = append(a.addrs, ip)
			add("A", ip.String())
		case *dnsmessage.AAAAResource:
			ip := netip.AddrFrom16(b.AAAA)
			a.addrs = append(a.addrs, ip)
			add("AAAA", ip.String())
		case *dnsmessage.CNAMEResource:
			add("CNAME", trimDot(b.CNAME))
		case *dnsmessage.NSResource:
			add("NS", trimDot(b.NS))
		case *dnsmessage.MXResource:
			add("MX", fmt.Sprintf("%d %s", b.Pref, trimDot(b.MX)))
		case *dnsmessage.TXTResource:
			add("TXT", strings.Join(b.TXT, ""))
		case *dnsmessage.UnknownResource:
			if v, ok := parseCAA(b.Data); ok && b.Type == typeCAA {
				add("CAA", v)
			}
		}
	}
	return a, nil
}

// parseCAA décode un enregistrement CAA (RFC 8659) : drapeau, longueur, étiquette, valeur.
func parseCAA(d []byte) (string, bool) {
	if len(d) < 2 || len(d) < 2+int(d[1]) {
		return "", false
	}
	n := 2 + int(d[1])
	return string(d[2:n]) + " " + string(d[n:]), true
}

func trimDot(n dnsmessage.Name) string { return strings.TrimSuffix(n.String(), ".") }

// printable neutralise les caractères de contrôle et d'inversion de texte venant du DNS ou du registre.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '·'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 1000 {
		return string(r[:1000]) + "…"
	}
	return s
}

var reservedNets = func() (out []netip.Prefix) {
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2001:db8::/32", "2002::/16",
		"::/96", "fec0::/10", "2001::/32"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// isPublic empêche un domaine piégé de nous faire contacter le réseau local.
func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range reservedNets {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
