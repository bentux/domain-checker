package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	ok      = "ok"
	info    = "info"
	warn    = "warn"
	bad     = "bad"
	unknown = "unknown"
)

// Finding est une ligne du résultat. Level vaut ok, info, warn, bad ou unknown.
type Finding struct {
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Report est tout ce que l'interface affiche.
type Report struct {
	Error    string    `json:"error"` // saisie invalide : rien d'autre n'est rempli
	Prefix   string    `json:"prefix"`
	Domain   string    `json:"domain"`
	Ascii    string    `json:"ascii"`   // forme technique, seulement si elle diffère
	Verdict  string    `json:"verdict"` // safe, caution, danger, absent, failed
	Headline string    `json:"headline"`
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings"`
	Lists    []Finding `json:"lists"` // l'avis de chaque liste, une par ligne
	Records  []Record  `json:"records"`
}

const day = 24 * time.Hour

// judge transforme les observations en rapport. Fonction pure : ni réseau, ni horloge.
func judge(f Facts) Report {
	t := f.Target
	r := Report{Domain: toUnicode(t.Domain), Prefix: toUnicode(strings.TrimSuffix(t.Host, t.Domain)), Findings: []Finding{}, Lists: []Finding{}, Records: []Record{}}
	if r.Prefix+r.Domain != t.Host {
		r.Ascii = t.Host
	}
	// La réponse A manquante peut être compensée par AAAA, qui porte le même code d'existence.
	base := f.A
	if base == nil {
		base = f.AAAA
	}
	if base == nil {
		r.Verdict, r.Headline = "failed", "Vérification impossible"
		r.Summary = "Les services DNS n'ont pas répondu. Vérifiez votre connexion Internet ou votre pare-feu, puis relancez."
		return r
	}
	if base.rcode == dnsmessage.RCodeNameError {
		return judgeAbsent(f, r)
	}

	add := func(level, title, detail string) { r.Findings = append(r.Findings, Finding{level, title, detail}) }
	incomplete := false

	// Réputation
	var blockers, past, silent []string
	for _, x := range f.Filters {
		r.Lists = append(r.Lists, listLine(x, f.KeysErr))
		if x.NoKey {
			continue
		}
		if x.Blocked {
			blockers = append(blockers, x.Name)
		} else if x.Past {
			past = append(past, x.Name)
		} else if x.Refused != "" {
			add(info, x.Name+" non consulté", x.Refused+". Les autres contrôles ont eu lieu.")
		} else if !x.Answered {
			silent = append(silent, x.Name)
		}
	}
	switch {
	case len(blockers) > 0:
		add(bad, "Signalé comme malveillant", "Présent dans "+plural(len(blockers), "la liste", "les listes")+" de "+join(blockers)+", qui "+plural(len(blockers), "recense", "recensent")+" les sites d'hameçonnage et de logiciels malveillants."+googleNote(blockers))
	case len(past) > 0:
		add(warn, "Déjà signalé par le passé", join(past)+" y a recensé des fichiers malveillants, qui ne sont plus en ligne.")
	case !slices.ContainsFunc(f.Filters, func(x FilterResult) bool { return x.Answered }) || f.A == nil:
		incomplete = true
		add(unknown, "Réputation non vérifiée", "Les filtres de sécurité n'ont pas répondu. Relancez la vérification.")
	default:
		var names []string
		for _, x := range f.Filters {
			if x.Answered {
				names = append(names, x.Name)
			}
		}
		detail := "Absent des listes de blocage de " + join(names) + "."
		if len(silent) > 0 {
			detail += " Pas de réponse de " + join(silent) + "."
		}
		add(ok, "Aucun signalement connu", detail)
	}

	// Âge et registre
	age := time.Duration(-1)
	if f.Reg != nil && !f.Reg.Created.IsZero() {
		age = f.Now.Sub(f.Reg.Created)
	}
	official, isOff := isOfficial(t)
	if t.Shared != "" {
		add(warn, "Plateforme ouverte à tous", "N'importe qui peut publier une page ou un lien via « "+t.Shared+" ». La réputation de la plateforme ne dit rien de l'auteur.")
	} else if age >= 0 {
		detail := "Créé le " + frDate(f.Reg.Created)
		if f.Reg.Registrar != "" {
			detail += " chez " + strings.TrimSuffix(f.Reg.Registrar, ".")
		}
		switch {
		case age < 90*day:
			add(warn, "Domaine tout récent", detail+". La plupart des sites frauduleux utilisent des domaines de quelques jours ou semaines.")
		case age < 365*day:
			add(info, "Domaine de moins d'un an", detail+". Ce n'est pas anormal, mais il a peu d'historique.")
		default:
			add(ok, "Domaine établi depuis "+years(age), detail+". Les sites frauduleux durent rarement aussi longtemps.")
		}
	} else if errors.Is(f.RegErr, errNotFound) {
		add(warn, "Absent du registre officiel", "Le registre ne connaît pas ce domaine, alors qu'il répond sur Internet.")
	} else if f.Reg != nil && !f.Reg.Created.IsZero() {
		incomplete = true
		add(unknown, "Âge incohérent", "La date de création est dans le futur. Vérifiez l'horloge de votre ordinateur.")
	} else if errors.Is(f.RegErr, errNoRDAP) || f.RegErr == nil {
		add(unknown, "Âge inconnu", "Le registre de cette extension ne publie pas la date de création.")
	} else {
		incomplete = true
		add(unknown, "Âge non vérifié", "Le registre officiel n'a pas répondu. Relancez la vérification.")
	}
	if f.Reg != nil {
		if s := stopped(f.Reg.Status); s != "" {
			add(warn, "Domaine suspendu ou en cours de suppression", "Statut indiqué par le registre : "+s+".")
		}
		if !f.Reg.Expires.IsZero() && f.Reg.Expires.Before(f.Now) {
			add(warn, "Réservation expirée", "Le domaine a expiré le "+frDate(f.Reg.Expires)+" et peut changer de propriétaire.")
		}
	}

	// Imitation
	if isOff {
		add(ok, "Adresse officielle connue", "Ce domaine appartient à "+official+".")
	} else if im := findImitation(t); im != nil {
		level := warn
		if age >= 0 && age < 365*day && !im.Weak {
			level = bad
		} else if !im.Strong && age > 5*365*day {
			level = info
		}
		detail := "Ressemble à " + im.Brand + " : " + im.How + ". L'adresse officielle est " + im.Official + "."
		if level == info {
			detail += " Il peut s'agir d'un site sans rapport."
		}
		add(level, "Nom proche d'une marque connue", detail)
	} else if mixedScripts(r.Prefix + r.Domain) {
		add(warn, "Caractères trompeurs", "Le nom mélange plusieurs alphabets dont les lettres se ressemblent.")
	} else {
		add(ok, "Pas d'imitation repérée", "Le nom ne ressemble à aucune des marques souvent usurpées que l'outil connaît.")
	}

	// DNS
	addrs := f.addrs()
	odd := slices.ContainsFunc(addrs, func(ip netip.Addr) bool { return !isPublic(ip) })
	switch {
	case base.rcode != dnsmessage.RCodeSuccess:
		incomplete = true
		add(warn, "Configuration DNS en erreur", "Les serveurs du domaine répondent mal ou leur signature DNSSEC est invalide.")
	case len(addrs) == 0 && len(f.MX.values("MX")) > 0:
		add(info, "Pas de site à cette adresse", "Le domaine existe et reçoit des e-mails, mais aucun site n'y est associé.")
	case len(addrs) == 0:
		add(warn, "Aucun site à cette adresse", "Le domaine existe mais ne mène à aucun serveur.")
	case odd:
		add(warn, "Adresse réseau anormale", "Le domaine pointe vers une adresse privée ou réservée, inaccessible depuis Internet.")
	default:
		detail := "Le domaine mène bien à un serveur."
		if base.secure {
			detail += " Ses réponses sont signées par DNSSEC, ce qui empêche leur falsification."
		}
		add(ok, "DNS en ordre", detail)
	}

	// Hébergeur
	if f.Hosting != nil {
		detail := "Pays où ce réseau est enregistré : " + f.Hosting.Country + ". Le serveur peut se trouver ailleurs."
		if relay.MatchString(f.Hosting.Name) {
			detail += " Cet intermédiaire masque le véritable hébergeur."
		}
		add(info, "Hébergé par "+f.Hosting.Name, detail)
	}
	if f.KeysErr != nil {
		add(info, "Clés illisibles", "Vos clés enregistrées n'ont pas pu être lues. Saisissez-les à nouveau dans « Listes supplémentaires ».")
	}

	// Certificat
	if f.CertTried {
		var certErr *tls.CertificateVerificationError
		switch {
		case f.Cert != nil:
			who := f.Cert.Issuer.CommonName
			if len(f.Cert.Issuer.Organization) > 0 {
				who = f.Cert.Issuer.Organization[0]
			}
			add(ok, "Connexion sécurisée valide", "Certificat délivré par "+printable(who)+", valable jusqu'au "+frDate(f.Cert.NotAfter)+". Il protège l'échange, mais ne prouve pas l'honnêteté du site.")
		case errors.As(f.CertErr, &certErr):
			add(warn, "Certificat invalide", "Il est expiré, prévu pour un autre nom ou émis par une autorité non reconnue. N'y saisissez aucune information.")
		default:
			add(warn, "Pas de connexion sécurisée", "Le serveur n'a pas établi de connexion HTTPS. N'y saisissez aucune information.")
		}
	}

	// Messagerie
	if t.Shared == "" && f.MX != nil && f.TXT != nil && f.DMARC != nil {
		spf, dmarc := hasPrefix(f.TXT, "v=spf1"), hasPrefix(f.DMARC, "v=dmarc1")
		switch {
		case spf && dmarc:
			add(ok, "E-mails protégés contre l'usurpation", "SPF et DMARC sont en place.")
		case spf || dmarc:
			add(info, "E-mails partiellement protégés", "Il manque "+map[bool]string{true: "DMARC", false: "SPF"}[spf]+" : un fraudeur peut plus facilement écrire au nom de ce domaine.")
		default:
			add(info, "E-mails non protégés", "Ni SPF ni DMARC : un e-mail affichant ce domaine peut être faux.")
		}
	}

	for _, a := range []*dnsAnswer{f.A, f.AAAA, f.NS, f.MX, f.TXT, f.DMARC, f.CAA} {
		if a != nil {
			for _, rec := range a.records {
				if a == f.DMARC {
					if rec.Type != "TXT" {
						continue
					}
					rec.Type = "DMARC"
				}
				if !(rec.Type == "CNAME" && contains(r.Records, rec)) {
					r.Records = append(r.Records, rec)
				}
			}
		}
	}

	conclude(&r, incomplete, age < 0 && !isOff && t.Shared == "")
	return r
}

// conclude choisit le verdict d'après le constat le plus grave. Une donnée importante manquante exclut le vert.
func conclude(r *Report, incomplete, ageUnknown bool) {
	first := map[string]string{}
	for _, x := range r.Findings {
		if first[x.Level] == "" {
			first[x.Level] = x.Title
		}
	}
	switch {
	case first[bad] != "":
		r.Verdict, r.Headline = "danger", "Dangereux, n'y allez pas"
		r.Summary = first[bad] + ". N'ouvrez pas ce site et n'y saisissez ni mot de passe ni coordonnées bancaires."
	case first[warn] != "":
		r.Verdict, r.Headline = "caution", "Prudence"
		r.Summary = first[warn] + ". Rien ne prouve une fraude, mais vérifiez l'adresse par un autre moyen avant de donner une information."
	case incomplete:
		r.Verdict, r.Headline = "caution", "Vérification incomplète"
		r.Summary = "Aucun signal suspect, mais un contrôle important n'a pas abouti. Relancez avant de vous y fier."
	case ageUnknown:
		r.Verdict, r.Headline = "caution", "Rien de suspect, mais âge inconnu"
		r.Summary = "Cette extension ne publie pas la date de création des domaines. Un site frauduleux tout neuf ne se verrait pas ici, donc vérifiez l'adresse par un autre moyen."
	default:
		r.Verdict, r.Headline = "safe", "Ce domaine semble légitime"
		r.Summary = "Les contrôles n'ont rien relevé de suspect. Aucun outil ne garantit l'honnêteté d'un site : restez attentif à ce qu'on vous y demande."
	}
}

// judgeAbsent traite les noms que le DNS déclare inexistants.
func judgeAbsent(f Facts, r Report) Report {
	r.Verdict, r.Headline = "absent", "Ce domaine n'existe pas"
	r.Summary = "Aucune adresse ne correspond à ce nom. Vérifiez l'orthographe, et méfiez-vous d'un message qui l'utilise."
	if f.NS != nil && f.NS.rcode == dnsmessage.RCodeSuccess {
		r.Headline = "Cette adresse n'existe pas"
		r.Summary = "Le domaine " + r.Domain + " existe, mais pas l'adresse complète saisie. Vérifiez l'orthographe."
	} else if f.Reg != nil {
		r.Headline = "Ce domaine est inactif"
		r.Summary = "Il est réservé au registre mais ne fonctionne pas. Il est peut-être suspendu ou pas encore en service."
	}
	if im := findImitation(f.Target); im != nil {
		r.Findings = append(r.Findings, Finding{warn, "Nom proche d'une marque connue", "Ressemble à " + im.Brand + " : " + im.How + ". L'adresse officielle est " + im.Official + "."})
	}
	return r
}

func hasPrefix(a *dnsAnswer, p string) bool {
	for _, v := range a.values("TXT") {
		if strings.HasPrefix(strings.ToLower(v), p) {
			return true
		}
	}
	return false
}

func contains(rs []Record, r Record) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}

var relay = regexp.MustCompile(`(?i)cloudflare|akamai|fastly`)

// join écrit « a, b et c ».
func join(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " et " + s[len(s)-1]
}

func plural(n int, one, many string) string {
	if n > 1 {
		return many
	}
	return one
}

// listLine résume l'avis d'une seule liste, y compris quand elle n'a rien pu dire.
func listLine(x FilterResult, keysErr error) Finding {
	switch {
	case x.Blocked:
		return Finding{bad, x.Name, "Signalé comme malveillant"}
	case x.Past:
		return Finding{warn, x.Name, "Signalé par le passé, plus en ligne"}
	case x.Elsewhere:
		return Finding{info, x.Name, "Des fichiers signalés sur ce site, sans lien établi avec cette adresse"}
	case x.NoKey && keysErr != nil:
		return Finding{unknown, x.Name, "Non consulté : clé enregistrée illisible"}
	case x.NoKey:
		return Finding{unknown, x.Name, "Non consulté : pas de clé enregistrée"}
	case x.Refused != "":
		return Finding{unknown, x.Name, x.Refused}
	case !x.Answered && x.Why != "":
		return Finding{unknown, x.Name, "Pas de réponse : " + x.Why}
	case !x.Answered:
		return Finding{unknown, x.Name, "Pas de réponse"}
	}
	return Finding{ok, x.Name, "Rien trouvé"}
}

// googleNote : mention exigée par les conditions de Safe Browsing.
func googleNote(blockers []string) string {
	if slices.Contains(blockers, "Google Safe Browsing") {
		return " Avis fourni par Google, qui ne garantit pas son exactitude."
	}
	return ""
}

// stopped rend le statut du registre qui indique une suspension ou une suppression, sinon une chaîne vide.
func stopped(status []string) string {
	for _, s := range status {
		switch strings.ToLower(s) {
		case "client hold", "server hold", "redemption period", "pending delete":
			return s
		}
	}
	return ""
}

var months = [...]string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}

func frDate(t time.Time) string {
	d := fmt.Sprint(t.Day())
	if t.Day() == 1 {
		d = "1er"
	}
	return fmt.Sprintf("%s %s %d", d, months[t.Month()-1], t.Year())
}

func years(d time.Duration) string {
	n := int(d / (365*day + 6*time.Hour))
	if n <= 1 {
		return "un an"
	}
	return fmt.Sprintf("%d ans", n)
}
