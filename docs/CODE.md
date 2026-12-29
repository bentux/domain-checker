# Code documentation

## Overview

The application is a single Go executable. The code is in `app/`. Wails displays `frontend/` in a WebView2 window and connects the JavaScript to Go through the methods of `App`: `Check`, `Follow`, `Subdomains`, `LoadKeys` and `SaveKeys`.

```mermaid
flowchart LR
  UI[frontend/app.js] -->|input| Check[check.go<br>Check]
  Check --> Parse[target.go<br>parseTarget]
  Parse --> Gather[check.go<br>gather]
  Gather --> DNS[dns.go<br>neutral DNS and filters]
  Gather --> RDAP[rdap.go<br>registry]
  Gather --> TLS[check.go<br>certificate]
  Gather --> Lists[lists.go<br>lists with a key]
  Gather --> Hosting[hosting.go<br>host]
  DNS & RDAP & TLS & Lists & Hosting -->|Facts| Judge[verdict.go<br>judge]
  Brands[brands.go<br>imitations] --> Judge
  Judge -->|Report| UI
  UI -->|on request| Follow[follow.go<br>Follow] --> Page[page.go<br>judgePage] -->|Trail| UI
  UI -->|on request| Subs[subdomains.go<br>Subdomains] --> UI
```

Collecting (`gather`) and judging (`judge`) are separate: `judge` makes no network call, so every rule can be tested offline.

## Files

Paths are relative to `app/`.

| File | Role |
| --- | --- |
| `main.go` | Window and link with the interface |
| `target.go` | Reading the input, registered domain, platforms open to anyone |
| `check.go` | Parallel requests, block detection, certificate |
| `dns.go` | DNS over HTTPS (RFC 8484), cleaning of received text, private addresses |
| `rdap.go` | Official registry: creation, expiry, registrar |
| `brands.go` | Watched brands and imitation detection |
| `follow.go` | Following redirects, connections limited to public addresses |
| `page.go` | Reading the final page and its findings |
| `subdomains.go` | Subdomains from the certificate logs |
| `lists.go` | URLhaus, Google Safe Browsing and key storage |
| `hosting.go` | Network and country of the IP address |
| `verdict.go` | Findings, verdict and their texts |
| `text.go` | French and English texts |
| `frontend/` | Interface in HTML, CSS and JavaScript, no dependency. `texts.js` holds its fixed texts |
| `winres/` | Icon, manifest and version of the exe |

## Languages

Go always returns every sentence in both languages (`Text`, `{ fr, en }` in JSON) and the interface shows one. Switching language therefore sends no request and keeps the result on screen.

- `tr("français", "English", values...)` fills both sentences with the same values.
- In JavaScript, `say(element, text)` displays a `Text` and remembers it, and `setLang` refreshes everything shown.
- `bilingual`, in the tests, rejects a missing translation.

## Services queried

| Service | Use |
| --- | --- |
| `cloudflare-dns.com`, then `dns.google` as a fallback | DNS records |
| `security.cloudflare-dns.com`, `protective.joindns4.eu`, `freedns.controld.com` | Reputation |
| `urlhaus-api.abuse.ch`, `safebrowsing.googleapis.com` | Reputation, if a key is saved |
| `origin.asn.cymru.com`, through the neutral DNS | Host |
| `api.certspotter.com`, `crt.sh` | Subdomains, on request |
| `data.iana.org`, then the registry of the extension | Age and registrar |
| The checked site, port 443 | Certificate. The page is only loaded on request |

Cloudflare and Control D signal a block with the address `0.0.0.0`, DNS4EU with that of its warning page (`51.15.69.11`, observed and undocumented). `blocked` compares these answers with that of the neutral DNS.

Quad9 is no longer queried: it has refused all requests from France since 24 November 2026.

## Verdict rules

The most serious finding wins (`conclude`).

| Verdict | Condition |
| --- | --- |
| `danger` | Blocked by a filter, or imitation of a brand with a domain less than a year old |
| `caution` | At least one warning, an important check without an answer, or an unknown age |
| `safe` | None of the above |
| `absent` | DNS answers that the name does not exist |
| `failed` | No DNS service answered |

Warnings: domain less than 90 days old, imitation, platform open to anyone, invalid certificate or no HTTPS, private address, faulty DNS, domain with neither website nor email, suspended, expired or missing from the registry.

A brand that is also a common word (`common`, like Orange) never gives `danger` when it is merely included in the name. A simple resemblance is no longer reported as suspicious after five years of existence.

Page analysis goes through the same `conclude` function, and can only make the displayed verdict worse.

## Security

- `Follow` only reads: no script, no image, no display. Size, duration and number of redirects are limited.
- `dialPublic` checks the IP address on every connection, redirects included.
- `denied` tells apart a rejected key, an API that is not enabled and an outage; `listLine` shows this state for each list.
- Keys travel in a header, never in the address, and redirects are refused for these calls.
- Everything that comes from DNS, the registry or the certificate is untrusted: limited size, control characters replaced (`printable`), display through `textContent` and a strict CSP.
- `isPublic` prevents a rigged domain from making the tool contact the local network.
- For service requests, redirects outside HTTPS are refused and certificates are always verified.

## Changing the tool

- **Add a brand**: one `add(...)` line in `brands.go`, main domain first.
- **Add a platform**: its name in `platforms`, in `target.go`.
- **Add a check**: a field in `Facts`, its collection in `gather`, its finding in `judge` with `tr`, a case in `TestVerdict`.
- **Change a text**: `texts.js` for the interface, the matching `tr` call for a result.

## Building and testing

```sh
go install github.com/tc-hib/go-winres@v0.3.3
./build.sh                                       # Linux, macOS or Git Bash
go test ./app                                    # offline
LIVE=laposte.fr,example.com go test -run TestLive -v ./app   # real services, PAGES=1 to open the pages too
go test -run xxx -fuzz FuzzParseTarget -fuzztime 20s ./app
```
