package main

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// brand: the first domain gives the watched name. common = everyday word, only compared exactly.
type brand struct {
	name, label string
	domains     []string
	common      bool
}

// shortcut: short list kept by hand, replace with an external source if brands are often missing.
var brands = func() (out []brand) {
	add := func(common bool, name string, domains ...string) {
		label, _, _ := strings.Cut(domains[0], ".")
		out = append(out, brand{name, label, domains, common})
	}
	add(false, "PayPal", "paypal.com", "paypal.fr", "paypal.me", "paypalobjects.com")
	add(false, "Google", "google.com", "google.fr", "youtube.com", "gmail.com", "googleapis.com", "gstatic.com", "google")
	add(false, "Microsoft", "microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "windows.com", "microsoft365.com", "microsoft")
	add(false, "Office 365", "office365.com")
	add(false, "OneDrive", "onedrive.com")
	add(true, "Apple", "apple.com", "icloud.com")
	add(false, "iCloud", "icloud.com")
	add(true, "Amazon", "amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "amazon.es", "amazon.it")
	add(false, "Netflix", "netflix.com")
	add(false, "Facebook", "facebook.com", "fb.com")
	add(false, "Instagram", "instagram.com")
	add(false, "WhatsApp", "whatsapp.com", "whatsapp.net")
	add(false, "LinkedIn", "linkedin.com")
	add(false, "TikTok", "tiktok.com")
	add(false, "Snapchat", "snapchat.com")
	add(false, "Telegram", "telegram.org")
	add(false, "Discord", "discord.com", "discord.gg", "discordapp.com")
	add(true, "Steam", "steampowered.com", "steamcommunity.com")
	add(false, "Steam", "steamcommunity.com")
	add(false, "Spotify", "spotify.com")
	add(true, "Disney+", "disneyplus.com", "disney.com")
	add(false, "GitHub", "github.com", "github.io")
	add(false, "Dropbox", "dropbox.com")
	add(false, "DocuSign", "docusign.com", "docusign.net")
	add(false, "Coinbase", "coinbase.com")
	add(false, "Binance", "binance.com")
	add(false, "MetaMask", "metamask.io")
	add(true, "Ledger", "ledger.com")
	add(false, "Revolut", "revolut.com")
	add(false, "Mastercard", "mastercard.com", "mastercard.fr")
	add(true, "Visa", "visa.com", "visa.fr")
	add(false, "Airbnb", "airbnb.com", "airbnb.fr")
	add(true, "Booking", "booking.com")
	add(false, "eBay", "ebay.com", "ebay.fr", "ebay.co.uk", "ebay.de", "ebay.es", "ebay.it", "ebay.be", "ebay.ch")
	add(false, "AliExpress", "aliexpress.com")
	add(false, "DHL", "dhl.com", "dhl.fr", "dhl.de")
	add(false, "FedEx", "fedex.com")
	add(true, "UPS", "ups.com")
	add(false, "Chronopost", "chronopost.fr")
	add(false, "Colissimo", "colissimo.fr")
	add(false, "Mondial Relay", "mondialrelay.fr", "mondialrelay.com")
	add(false, "La Poste", "laposte.fr", "laposte.net")
	add(false, "La Banque Postale", "labanquepostale.fr")
	add(false, "Crédit Agricole", "credit-agricole.fr", "credit-agricole.com")
	add(false, "Crédit Mutuel", "creditmutuel.fr", "creditmutuel.com")
	add(false, "BNP Paribas", "bnpparibas.com", "bnpparibas.fr", "bnpparibas.net", "bnpparibas")
	add(false, "Société Générale", "societegenerale.fr", "societegenerale.com")
	add(false, "Caisse d'Épargne", "caisse-epargne.fr")
	add(false, "Banque Populaire", "banquepopulaire.fr")
	add(false, "BoursoBank", "boursobank.com", "boursorama.com")
	add(false, "Boursorama", "boursorama.com")
	add(false, "Fortuneo", "fortuneo.fr")
	add(false, "LCL", "lcl.fr")
	add(true, "Orange", "orange.fr", "orange.com", "orange")
	add(true, "Free", "free.fr")
	add(false, "SFR", "sfr.fr", "sfr.com")
	add(false, "Bouygues Telecom", "bouyguestelecom.fr")
	add(false, "OVHcloud", "ovhcloud.com", "ovh.com", "ovh.net")
	add(false, "EDF", "edf.fr", "edf.com")
	add(false, "Engie", "engie.fr", "engie.com")
	add(false, "Ameli", "ameli.fr")
	add(false, "ANTAI (amendes)", "antai.gouv.fr")
	add(false, "Impôts", "impots.gouv.fr")
	add(false, "France Travail", "francetravail.fr")
	add(false, "FranceConnect", "franceconnect.gouv.fr")
	add(false, "SNCF Connect", "sncf-connect.com", "sncf.com")
	add(false, "SNCF", "sncf.com", "sncf-connect.com", "sncf-voyageurs.com", "sncf")
	add(false, "Leboncoin", "leboncoin.fr")
	add(false, "Vinted", "vinted.fr", "vinted.com")
	add(false, "Cdiscount", "cdiscount.com")
	add(false, "Doctolib", "doctolib.fr", "doctolib.com", "doctolib.de", "doctolib.it")
	add(false, "Netatmo", "netatmo.com")
	add(true, "Carrefour", "carrefour.fr", "carrefour.com")
	add(true, "Leclerc", "leclerc.fr", "e.leclerc", "leclercdrive.fr")
	add(false, "Ulys (péages)", "ulys.com")
	return out
}()

// Imitation: strong = even an old domain stays suspicious; otherwise it may be a namesake.
type Imitation struct {
	Brand, Official string
	How             Text
	Strong          bool
	Weak            bool // the brand is also an everyday word
}

func (im *Imitation) text() Text {
	return tr("Ressemble à %s : %s. L'adresse officielle est %s.", "Resembles %s: %s. The official address is %s.", im.Brand, im.How, im.Official)
}

// isOfficial tells whether the address belongs to a listed brand, and which one.
func isOfficial(t Target) (string, bool) {
	if t.Shared != "" {
		return "", false
	}
	for _, b := range brands {
		for _, d := range b.domains {
			if t.Host == d || strings.HasSuffix(t.Host, "."+d) {
				return b.name, true
			}
		}
	}
	return "", false
}

// findImitation looks for an imitated brand in the domain and its subdomains; nil if nothing looks alike.
func findImitation(t Target) *Imitation {
	if _, ok := isOfficial(t); ok || t.Host == t.Shared {
		return nil
	}
	sub := "." + strings.TrimSuffix(t.Host, t.Domain)
	for _, b := range brands {
		for _, d := range b.domains {
			// A brand's own extension (".orange") proves nothing by itself.
			if strings.Contains(d, ".") && strings.Contains(sub, "."+d+".") {
				return &Imitation{Brand: b.name, Official: b.domains[0], How: tr("l'adresse officielle « %s » est placée au début pour tromper", "the official address “%s” is placed at the start to deceive", d), Strong: true}
			}
		}
	}
	own, _, _ := strings.Cut(t.Domain, ".")
	labels := append([]string{own}, strings.Split(strings.Trim(sub, "."), ".")...)
	for i, l := range labels {
		if im := matchLabel(toUnicode(l), i > 0 || t.Shared != ""); im != nil {
			return im
		}
	}
	return nil
}

// matchLabel compares one part of the name with the brands; hosted = subdomain or hosted page.
func matchLabel(label string, hosted bool) *Imitation {
	hit := func(b brand, how Text, strong bool) *Imitation {
		return &Imitation{Brand: b.name, Official: b.domains[0], How: how, Strong: strong, Weak: b.common}
	}
	included := tr("le nom de la marque est inclus dans l'adresse", "the address includes the brand's name")
	skel := skeleton(label)
	for _, b := range brands {
		// With 3 or 4 letters the visual comparison would accuse wrongly (ici.fr and LCL).
		if len(b.label) >= 5 && label != b.label && skel == skeleton(b.label) {
			return hit(b, tr("des caractères trompeurs remplacent ceux du vrai nom", "deceptive characters replace those of the real name"), true)
		}
	}
	joined := strings.ReplaceAll(skel, "-", "")
	for _, b := range brands {
		if label == b.label {
			if hosted {
				return hit(b, included, !b.common)
			}
			return hit(b, tr("le nom est identique mais l'extension est différente", "the name is the same but the extension is different"), false)
		}
		if strings.Contains("-"+label+"-", "-"+b.label+"-") || len(b.label) >= 5 && strings.Contains("-"+skel+"-", "-"+skeleton(b.label)+"-") {
			return hit(b, included, !b.common)
		}
		bj := strings.ReplaceAll(skeleton(b.label), "-", "")
		if !b.common && len(bj) >= 6 && (strings.HasPrefix(joined, bj) || strings.HasSuffix(joined, bj) || strings.Contains(skel, "-"+skeleton(b.label))) {
			return hit(b, included, true)
		}
	}
	for _, b := range brands {
		if !b.common && len(b.label) >= 6 && oneEdit(label, b.label) {
			return hit(b, tr("une seule lettre diffère du vrai nom", "only one letter differs from the real name"), false)
		}
	}
	return nil
}

var lookalikes = strings.NewReplacer(
	"rn", "m", "vv", "w", "0", "o", "1", "l", "3", "e", "5", "s", "i", "l",
	// Cyrillic and Greek letters that look like Latin ones.
	"а", "a", "в", "b", "с", "c", "ԁ", "d", "е", "e", "һ", "h", "і", "l", "ј", "j", "к", "k", "ӏ", "l", "м", "m",
	"н", "h", "о", "o", "р", "p", "ԛ", "q", "ѕ", "s", "т", "t", "у", "y", "ԝ", "w", "х", "x",
	"α", "a", "ε", "e", "ι", "l", "κ", "k", "ν", "v", "ο", "o", "ρ", "p", "τ", "t", "υ", "u", "χ", "x",
	"ı", "l", "ł", "l", "ø", "o", "đ", "d", "ɡ", "g", "ɑ", "a",
)

// skeleton reduces a name to its visual shape: "paypa1" and "paypal" give the same result.
func skeleton(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, norm.NFD.String(s))
	return lookalikes.Replace(s)
}

// mixedScripts spots a part of the name that mixes the Latin alphabet with Cyrillic or Greek.
func mixedScripts(name string) bool {
	for _, label := range strings.Split(name, ".") {
		latin, other := false, false
		for _, r := range label {
			latin = latin || unicode.Is(unicode.Latin, r)
			other = other || unicode.In(r, unicode.Cyrillic, unicode.Greek)
		}
		if latin && other {
			return true
		}
	}
	return false
}

// oneEdit: one letter added, removed or changed, or two neighbors swapped.
func oneEdit(s, t string) bool {
	a, b := []rune(s), []rune(t)
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 || s == t {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return string(a[i:]) == string(b[i+1:])
	}
	return string(a[i+1:]) == string(b[i+1:]) ||
		i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && string(a[i+2:]) == string(b[i+2:])
}
