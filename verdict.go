package main

import (
	"crypto/tls"
	"errors"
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
	Title  Text   `json:"title"`
	Detail Text   `json:"detail"`
}

// Report est tout ce que l'interface affiche.
type Report struct {
	Error    Text      `json:"error"` // saisie invalide : rien d'autre n'est rempli
	Prefix   string    `json:"prefix"`
	Domain   string    `json:"domain"`
	Ascii    string    `json:"ascii"`   // forme technique, seulement si elle diffère
	Verdict  string    `json:"verdict"` // safe, caution, danger, absent, failed
	Headline Text      `json:"headline"`
	Summary  Text      `json:"summary"`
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
		r.Verdict, r.Headline = "failed", tr("Vérification impossible", "Check failed")
		r.Summary = tr("Les services DNS n'ont pas répondu. Vérifiez votre connexion Internet ou votre pare-feu, puis relancez.", "The DNS services did not answer. Check your Internet connection or firewall, then try again.")
		return r
	}
	if base.rcode == dnsmessage.RCodeNameError {
		return judgeAbsent(f, r)
	}

	add := func(level string, title, detail Text) { r.Findings = append(r.Findings, Finding{level, title, detail}) }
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
		} else if x.Refused != (Text{}) {
			add(info, tr("%s non consulté", "%s not checked", x.Name), tr("%s. Les autres contrôles ont eu lieu.", "%s. The other checks were carried out.", x.Refused))
		} else if !x.Answered {
			silent = append(silent, x.Name)
		}
	}
	switch {
	case len(blockers) > 0:
		detail := tr("Présent dans la liste de %s, qui recense les sites d'hameçonnage et de logiciels malveillants.", "Found on the blocklist of %s, which tracks phishing and malware sites.", blockers[0])
		if len(blockers) > 1 {
			detail = tr("Présent dans les listes de %s, qui recensent les sites d'hameçonnage et de logiciels malveillants.", "Found on the blocklists of %s, which track phishing and malware sites.", join(blockers))
		}
		add(bad, tr("Signalé comme malveillant", "Reported as malicious"), detail.plus(googleNote(blockers)))
	case len(past) > 0:
		add(warn, tr("Déjà signalé par le passé", "Reported in the past"), tr("%s y a recensé des fichiers malveillants, qui ne sont plus en ligne.", "%s listed malicious files there, which are no longer online.", join(past)))
	case !slices.ContainsFunc(f.Filters, func(x FilterResult) bool { return x.Answered }) || f.A == nil:
		incomplete = true
		add(unknown, tr("Réputation non vérifiée", "Reputation not checked"), tr("Les filtres de sécurité n'ont pas répondu. Relancez la vérification.", "The security filters did not answer. Run the check again."))
	default:
		var names []string
		for _, x := range f.Filters {
			if x.Answered {
				names = append(names, x.Name)
			}
		}
		detail := tr("Absent des listes de blocage de %s.", "Not on the blocklists of %s.", join(names))
		if len(silent) > 0 {
			detail = detail.plus(tr(" Pas de réponse de %s.", " No answer from %s.", join(silent)))
		}
		add(ok, tr("Aucun signalement connu", "No known reports"), detail)
	}

	// Âge et registre
	age := time.Duration(-1)
	if f.Reg != nil && !f.Reg.Created.IsZero() {
		age = f.Now.Sub(f.Reg.Created)
	}
	official, isOff := isOfficial(t)
	if t.Shared != "" {
		add(warn, tr("Plateforme ouverte à tous", "Platform open to anyone"), tr("N'importe qui peut publier une page ou un lien via « %s ». La réputation de la plateforme ne dit rien de l'auteur.", "Anyone can publish a page or a link through “%s”. The platform's reputation says nothing about the author.", t.Shared))
	} else if age >= 0 {
		detail := tr("Créé le %s", "Registered on %s", date(f.Reg.Created))
		if f.Reg.Registrar != "" {
			detail = detail.plus(tr(" chez %s", " with %s", strings.TrimSuffix(f.Reg.Registrar, ".")))
		}
		switch {
		case age < 90*day:
			add(warn, tr("Domaine tout récent", "Brand new domain"), detail.plus(tr(". La plupart des sites frauduleux utilisent des domaines de quelques jours ou semaines.", ". Most scam sites use domains that are a few days or weeks old.")))
		case age < 365*day:
			add(info, tr("Domaine de moins d'un an", "Domain less than a year old"), detail.plus(tr(". Ce n'est pas anormal, mais il a peu d'historique.", ". This is not unusual, but it has little history.")))
		default:
			add(ok, tr("Domaine établi depuis %s", "Domain established for %s", years(age)), detail.plus(tr(". Les sites frauduleux durent rarement aussi longtemps.", ". Scam sites rarely last this long.")))
		}
	} else if errors.Is(f.RegErr, errNotFound) {
		add(warn, tr("Absent du registre officiel", "Missing from the official registry"), tr("Le registre ne connaît pas ce domaine, alors qu'il répond sur Internet.", "The registry does not know this domain, yet it answers on the Internet."))
	} else if f.Reg != nil && !f.Reg.Created.IsZero() {
		incomplete = true
		add(unknown, tr("Âge incohérent", "Inconsistent age"), tr("La date de création est dans le futur. Vérifiez l'horloge de votre ordinateur.", "The creation date is in the future. Check your computer's clock."))
	} else if errors.Is(f.RegErr, errNoRDAP) || f.RegErr == nil {
		add(unknown, tr("Âge inconnu", "Unknown age"), tr("Le registre de cette extension ne publie pas la date de création.", "The registry for this extension does not publish creation dates."))
	} else {
		incomplete = true
		add(unknown, tr("Âge non vérifié", "Age not checked"), tr("Le registre officiel n'a pas répondu. Relancez la vérification.", "The official registry did not answer. Run the check again."))
	}
	if f.Reg != nil {
		if s := stopped(f.Reg.Status); s != "" {
			add(warn, tr("Domaine suspendu ou en cours de suppression", "Domain suspended or being deleted"), tr("Statut indiqué par le registre : %s.", "Status given by the registry: %s.", s))
		}
		if !f.Reg.Expires.IsZero() && f.Reg.Expires.Before(f.Now) {
			add(warn, tr("Réservation expirée", "Registration expired"), tr("Le domaine a expiré le %s et peut changer de propriétaire.", "The domain expired on %s and may change owner.", date(f.Reg.Expires)))
		}
	}

	// Imitation
	if isOff {
		add(ok, tr("Adresse officielle connue", "Known official address"), tr("Ce domaine appartient à %s.", "This domain belongs to %s.", official))
	} else if im := findImitation(t); im != nil {
		level := warn
		if age >= 0 && age < 365*day && !im.Weak {
			level = bad
		} else if !im.Strong && age > 5*365*day {
			level = info
		}
		detail := im.text()
		if level == info {
			detail = detail.plus(tr(" Il peut s'agir d'un site sans rapport.", " It may be an unrelated site."))
		}
		add(level, tr("Nom proche d'une marque connue", "Name close to a known brand"), detail)
	} else if mixedScripts(r.Prefix + r.Domain) {
		add(warn, tr("Caractères trompeurs", "Deceptive characters"), tr("Le nom mélange plusieurs alphabets dont les lettres se ressemblent.", "The name mixes several alphabets whose letters look alike."))
	} else {
		add(ok, tr("Pas d'imitation repérée", "No imitation found"), tr("Le nom ne ressemble à aucune des marques souvent usurpées que l'outil connaît.", "The name does not resemble any of the often impersonated brands this tool knows."))
	}

	// DNS
	addrs := f.addrs()
	odd := slices.ContainsFunc(addrs, func(ip netip.Addr) bool { return !isPublic(ip) })
	switch {
	case base.rcode != dnsmessage.RCodeSuccess:
		incomplete = true
		add(warn, tr("Configuration DNS en erreur", "Faulty DNS configuration"), tr("Les serveurs du domaine répondent mal ou leur signature DNSSEC est invalide.", "The domain's servers answer incorrectly or their DNSSEC signature is invalid."))
	case len(addrs) == 0 && len(f.MX.values("MX")) > 0:
		add(info, tr("Pas de site à cette adresse", "No website at this address"), tr("Le domaine existe et reçoit des e-mails, mais aucun site n'y est associé.", "The domain exists and receives email, but has no website."))
	case len(addrs) == 0:
		add(warn, tr("Aucun site à cette adresse", "Nothing at this address"), tr("Le domaine existe mais ne mène à aucun serveur.", "The domain exists but does not lead to any server."))
	case odd:
		add(warn, tr("Adresse réseau anormale", "Abnormal network address"), tr("Le domaine pointe vers une adresse privée ou réservée, inaccessible depuis Internet.", "The domain points to a private or reserved address that cannot be reached from the Internet."))
	default:
		detail := tr("Le domaine mène bien à un serveur.", "The domain leads to a server.")
		if base.secure {
			detail = detail.plus(tr(" Ses réponses sont signées par DNSSEC, ce qui empêche leur falsification.", " Its answers are signed with DNSSEC, which prevents tampering."))
		}
		add(ok, tr("DNS en ordre", "DNS in order"), detail)
	}

	// Hébergeur
	if f.Hosting != nil {
		detail := tr("Pays où ce réseau est enregistré : %s. Le serveur peut se trouver ailleurs.", "Country where this network is registered: %s. The server may be elsewhere.", f.Hosting.Country)
		if relay.MatchString(f.Hosting.Name) {
			detail = detail.plus(tr(" Cet intermédiaire masque le véritable hébergeur.", " This intermediary hides the real host."))
		}
		add(info, tr("Hébergé par %s", "Hosted by %s", f.Hosting.Name), detail)
	}
	if f.KeysErr != nil {
		add(info, tr("Clés illisibles", "Unreadable keys"), tr("Vos clés enregistrées n'ont pas pu être lues. Saisissez-les à nouveau dans « Listes supplémentaires ».", "Your saved keys could not be read. Enter them again under “Extra lists”."))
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
			add(ok, tr("Connexion sécurisée valide", "Valid secure connection"), tr("Certificat délivré par %s, valable jusqu'au %s. Il protège l'échange, mais ne prouve pas l'honnêteté du site.", "Certificate issued by %s, valid until %s. It protects the connection, but does not prove that the site is honest.", printable(who), date(f.Cert.NotAfter)))
		case errors.As(f.CertErr, &certErr):
			add(warn, tr("Certificat invalide", "Invalid certificate"), tr("Il est expiré, prévu pour un autre nom ou émis par une autorité non reconnue. N'y saisissez aucune information.", "It has expired, was made for another name, or comes from an untrusted authority. Do not enter any information there."))
		default:
			add(warn, tr("Pas de connexion sécurisée", "No secure connection"), tr("Le serveur n'a pas établi de connexion HTTPS. N'y saisissez aucune information.", "The server did not set up an HTTPS connection. Do not enter any information there."))
		}
	}

	// Messagerie
	if t.Shared == "" && f.MX != nil && f.TXT != nil && f.DMARC != nil {
		spf, dmarc := hasPrefix(f.TXT, "v=spf1"), hasPrefix(f.DMARC, "v=dmarc1")
		switch {
		case spf && dmarc:
			add(ok, tr("E-mails protégés contre l'usurpation", "Email protected against spoofing"), tr("SPF et DMARC sont en place.", "SPF and DMARC are in place."))
		case spf || dmarc:
			add(info, tr("E-mails partiellement protégés", "Email partly protected"), tr("Il manque %s : un fraudeur peut plus facilement écrire au nom de ce domaine.", "%s is missing: a scammer can more easily write in the name of this domain.", map[bool]string{true: "DMARC", false: "SPF"}[spf]))
		default:
			add(info, tr("E-mails non protégés", "Email not protected"), tr("Ni SPF ni DMARC : un e-mail affichant ce domaine peut être faux.", "Neither SPF nor DMARC: an email showing this domain may be fake."))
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
	first := map[string]Text{}
	for _, x := range r.Findings {
		if first[x.Level] == (Text{}) {
			first[x.Level] = x.Title
		}
	}
	switch {
	case first[bad] != (Text{}):
		r.Verdict, r.Headline = "danger", tr("Dangereux, n'y allez pas", "Dangerous, stay away")
		r.Summary = first[bad].plus(tr(". N'ouvrez pas ce site et n'y saisissez ni mot de passe ni coordonnées bancaires.", ". Do not open this site or enter any password or bank details there."))
	case first[warn] != (Text{}):
		r.Verdict, r.Headline = "caution", tr("Prudence", "Be careful")
		r.Summary = first[warn].plus(tr(". Rien ne prouve une fraude, mais vérifiez l'adresse par un autre moyen avant de donner une information.", ". Nothing proves a scam, but confirm the address some other way before giving any information."))
	case incomplete:
		r.Verdict, r.Headline = "caution", tr("Vérification incomplète", "Incomplete check")
		r.Summary = tr("Aucun signal suspect, mais un contrôle important n'a pas abouti. Relancez avant de vous y fier.", "Nothing suspicious, but an important check did not complete. Run it again before you rely on it.")
	case ageUnknown:
		r.Verdict, r.Headline = "caution", tr("Rien de suspect, mais âge inconnu", "Nothing suspicious, but unknown age")
		r.Summary = tr("Cette extension ne publie pas la date de création des domaines. Un site frauduleux tout neuf ne se verrait pas ici, donc vérifiez l'adresse par un autre moyen.", "This extension does not publish domain creation dates. A brand new scam site would not show up here, so confirm the address some other way.")
	default:
		r.Verdict, r.Headline = "safe", tr("Ce domaine semble légitime", "This domain looks legitimate")
		r.Summary = tr("Les contrôles n'ont rien relevé de suspect. Aucun outil ne garantit l'honnêteté d'un site : restez attentif à ce qu'on vous y demande.", "The checks found nothing suspicious. No tool can guarantee that a site is honest, so pay attention to what it asks of you.")
	}
}

// judgeAbsent traite les noms que le DNS déclare inexistants.
func judgeAbsent(f Facts, r Report) Report {
	r.Verdict, r.Headline = "absent", tr("Ce domaine n'existe pas", "This domain does not exist")
	r.Summary = tr("Aucune adresse ne correspond à ce nom. Vérifiez l'orthographe, et méfiez-vous d'un message qui l'utilise.", "No address matches this name. Check the spelling, and be wary of any message that uses it.")
	if f.NS != nil && f.NS.rcode == dnsmessage.RCodeSuccess {
		r.Headline = tr("Cette adresse n'existe pas", "This address does not exist")
		r.Summary = tr("Le domaine %s existe, mais pas l'adresse complète saisie. Vérifiez l'orthographe.", "The domain %s exists, but not the full address you entered. Check the spelling.", r.Domain)
	} else if f.Reg != nil {
		r.Headline = tr("Ce domaine est inactif", "This domain is inactive")
		r.Summary = tr("Il est réservé au registre mais ne fonctionne pas. Il est peut-être suspendu ou pas encore en service.", "It is registered but does not work. It may be suspended or not in service yet.")
	}
	if im := findImitation(f.Target); im != nil {
		r.Findings = append(r.Findings, Finding{warn, tr("Nom proche d'une marque connue", "Name close to a known brand"), im.text()})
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

// listLine résume l'avis d'une seule liste, y compris quand elle n'a rien pu dire.
func listLine(x FilterResult, keysErr error) Finding {
	switch {
	case x.Blocked:
		return Finding{bad, same(x.Name), tr("Signalé comme malveillant", "Reported as malicious")}
	case x.Past:
		return Finding{warn, same(x.Name), tr("Signalé par le passé, plus en ligne", "Reported in the past, no longer online")}
	case x.Elsewhere:
		return Finding{info, same(x.Name), tr("Des fichiers signalés sur ce site, sans lien établi avec cette adresse", "Files reported on this site, with no proven link to this address")}
	case x.NoKey && keysErr != nil:
		return Finding{unknown, same(x.Name), tr("Non consulté : clé enregistrée illisible", "Not checked: saved key unreadable")}
	case x.NoKey:
		return Finding{unknown, same(x.Name), tr("Non consulté : pas de clé enregistrée", "Not checked: no saved key")}
	case x.Refused != (Text{}):
		return Finding{unknown, same(x.Name), x.Refused}
	case !x.Answered && x.Why != (Text{}):
		return Finding{unknown, same(x.Name), tr("Pas d'avis : %s", "No opinion: %s", x.Why)}
	case !x.Answered:
		return Finding{unknown, same(x.Name), tr("Pas de réponse", "No answer")}
	}
	return Finding{ok, same(x.Name), tr("Rien trouvé", "Nothing found")}
}

// googleNote : mention exigée par les conditions de Safe Browsing.
func googleNote(blockers []string) Text {
	if slices.Contains(blockers, "Google Safe Browsing") {
		return tr(" Avis fourni par Google, qui ne garantit pas son exactitude.", " Advisory provided by Google, which does not guarantee its accuracy.")
	}
	return Text{}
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
