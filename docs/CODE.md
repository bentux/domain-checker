# Documentation du code

## Vue d'ensemble

L'application est un exécutable Go unique. Wails affiche `frontend/` dans une fenêtre WebView2 et relie le JavaScript au Go par les méthodes de `App` : `Check`, `Follow`, `Subdomains`, `LoadKeys` et `SaveKeys`.

```mermaid
flowchart LR
  UI[frontend/app.js] -->|saisie| Check[check.go<br>Check]
  Check --> Parse[target.go<br>parseTarget]
  Parse --> Gather[check.go<br>gather]
  Gather --> DNS[dns.go<br>DNS neutre et filtres]
  Gather --> RDAP[rdap.go<br>registre]
  Gather --> TLS[check.go<br>certificat]
  Gather --> Lists[lists.go<br>listes à clé]
  Gather --> Hosting[hosting.go<br>hébergeur]
  DNS & RDAP & TLS & Lists & Hosting -->|Facts| Judge[verdict.go<br>judge]
  Brands[brands.go<br>imitations] --> Judge
  Judge -->|Report| UI
  UI -->|à la demande| Follow[follow.go<br>Follow] --> Page[page.go<br>judgePage] -->|Trail| UI
  UI -->|à la demande| Subs[subdomains.go<br>Subdomains] --> UI
```

La collecte (`gather`) et le jugement (`judge`) sont séparés : `judge` ne fait aucun appel réseau, donc chaque règle se teste sans Internet.

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `main.go` | Fenêtre et liaison avec l'interface |
| `target.go` | Lecture de la saisie, domaine réservé, plateformes ouvertes à tous |
| `check.go` | Requêtes en parallèle, détection des blocages, certificat |
| `dns.go` | DNS par HTTPS (RFC 8484), nettoyage du texte reçu, adresses privées |
| `rdap.go` | Registre officiel : création, expiration, bureau d'enregistrement |
| `brands.go` | Marques surveillées et détection des imitations |
| `follow.go` | Suivi des redirections, connexion limitée aux adresses publiques |
| `page.go` | Lecture de la page d'arrivée et constats |
| `subdomains.go` | Sous-domaines d'après les registres de certificats |
| `lists.go` | URLhaus, Google Safe Browsing et enregistrement des clés |
| `hosting.go` | Réseau et pays de l'adresse IP |
| `verdict.go` | Constats, verdict et textes |
| `frontend/` | Interface en HTML, CSS et JavaScript sans dépendance |
| `winres/` | Icône, manifeste et version de l'exe |

## Services interrogés

| Service | Usage |
| --- | --- |
| `cloudflare-dns.com`, puis `dns.google` en secours | Enregistrements DNS |
| `security.cloudflare-dns.com`, `protective.joindns4.eu`, `freedns.controld.com` | Réputation |
| `urlhaus-api.abuse.ch`, `safebrowsing.googleapis.com` | Réputation, si une clé est enregistrée |
| `origin.asn.cymru.com`, par le DNS neutre | Hébergeur |
| `api.certspotter.com`, `crt.sh` | Sous-domaines, à la demande |
| `data.iana.org`, puis le registre de l'extension | Âge et bureau d'enregistrement |
| Le site vérifié, port 443 | Certificat. La page n'est chargée qu'à la demande |

Cloudflare et Control D signalent un blocage par l'adresse `0.0.0.0`, DNS4EU par celle de sa page d'avertissement (`51.15.69.11`, constatée et non documentée). `blocked` compare ces réponses à celle du DNS neutre.

Quad9 n'est plus interrogé : il refuse toute requête venant de France depuis le 24 novembre 2026.

## Règles du verdict

Le constat le plus grave l'emporte (`conclude`).

| Verdict | Condition |
| --- | --- |
| `danger` | Bloqué par un filtre, ou imitation d'une marque avec un domaine de moins d'un an |
| `caution` | Au moins un avertissement, un contrôle important sans réponse, ou un âge inconnu |
| `safe` | Aucun des cas précédents |
| `absent` | Le DNS répond que le nom n'existe pas |
| `failed` | Aucun DNS n'a répondu |

Avertissements : domaine de moins de 90 jours, imitation, plateforme ouverte à tous, certificat invalide ou HTTPS absent, adresse privée, DNS en erreur, domaine sans site ni messagerie, suspendu, expiré ou absent du registre.

Une marque qui est aussi un mot courant (`common`, comme Orange) ne donne jamais `danger` quand elle est seulement incluse dans le nom. Une simple ressemblance n'est plus signalée comme suspecte après cinq ans d'existence.

L'analyse de la page passe par la même fonction `conclude`, et ne peut qu'aggraver le verdict affiché.

## Sécurité

- `Follow` ne fait que lire : pas de script, pas d'image, pas d'affichage. Taille, durée et nombre de redirections sont limités.
- `dialPublic` contrôle l'adresse IP à chaque connexion, redirections comprises.
- `denied` distingue une clé refusée, une API non activée et une panne ; `listLine` affiche cet état pour chaque liste.
- Les clés voyagent dans un en-tête, jamais dans l'adresse, et les redirections sont refusées pour ces appels.
- Tout ce qui vient du DNS, du registre ou du certificat est non fiable : taille limitée, caractères de contrôle remplacés (`printable`), affichage par `textContent` et CSP stricte.
- `isPublic` empêche un domaine piégé de faire contacter le réseau local.
- Les redirections hors HTTPS sont refusées et les certificats toujours vérifiés.

## Modifier l'outil

- **Ajouter une marque** : une ligne `add(...)` dans `brands.go`, domaine principal en premier.
- **Ajouter une plateforme** : son nom dans `platforms`, dans `target.go`.
- **Ajouter un contrôle** : un champ dans `Facts`, sa collecte dans `gather`, son constat dans `judge`, un cas dans `TestVerdict`.

## Compiler et tester

```sh
go install github.com/tc-hib/go-winres@v0.3.3
./build.sh                                       # Linux, macOS ou Git Bash
go test .                                        # sans Internet
LIVE=laposte.fr,exemple.com go test -run TestLive -v .   # vrais services, PAGES=1 pour ouvrir aussi les pages
go test -run xxx -fuzz FuzzParseTarget -fuzztime 20s .
```
