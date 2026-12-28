package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// Hosting is the network that announces the IP address, according to Team Cymru.
type Hosting struct {
	Name    string
	Country Text
}

// lookupHosting goes through encrypted DNS: network number of the address, then name of that network.
func (c *Checker) lookupHosting(ctx context.Context, ip netip.Addr) *Hosting {
	origin := cymruFields(c.resolve(ctx, cymruName(ip), dnsmessage.TypeTXT))
	if len(origin) < 3 {
		return nil
	}
	asn, _, _ := strings.Cut(origin[0], " ")
	as := cymruFields(c.resolve(ctx, "AS"+asn+".asn.cymru.com", dnsmessage.TypeTXT))
	if len(as) < 5 {
		return nil
	}
	// "OVH - OVH SAS, FR": keep the full name without the country.
	name := as[4]
	if _, long, ok := strings.Cut(name, " - "); ok {
		name = long
	}
	if i := strings.LastIndex(name, ", "); i > 0 && len(name)-i == 4 {
		name = name[:i]
	}
	h := &Hosting{Name: name, Country: same(origin[2])}
	if reg, err := language.ParseRegion(origin[2]); err == nil {
		h.Country = Text{display.French.Regions().Name(reg), display.English.Regions().Name(reg)}
	}
	return h
}

func cymruFields(a *dnsAnswer) []string {
	v := a.values("TXT")
	if len(v) == 0 {
		return nil
	}
	f := strings.Split(v[0], "|")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

func cymruName(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b, s := ip.As16(), ""
	for i := 15; i >= 0; i-- {
		s += fmt.Sprintf("%x.%x.", b[i]&15, b[i]>>4)
	}
	return s + "origin6.asn.cymru.com"
}
