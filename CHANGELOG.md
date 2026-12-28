# Release notes

## 1.3.0 (28 December 2026)

### New

- **French and English interface**: choose the language at the top right of the window. The choice is remembered, and the first launch follows the Windows language.
- Switching language translates the result on screen without running the check again.
- The README, the code documentation and the release notes are now in English.

### SHA-256 checksum

`4635bf9731f25d486d4fae0bde91249345fefd2c6a09a504073ab32ff8066b0a` DomainChecker.exe

## 1.2.0 (28 December 2026)

### New

- **New name**: Domaine checker becomes Domain checker. Keys already saved are carried over.
- **Result from each list**: a section shows the opinion of Cloudflare, DNS4EU, Control D, URLhaus and Google Safe Browsing: nothing found, reported, no opinion, key rejected or no key.
- **Warning** before opening and analyzing the page of a site already rated dangerous.
- A rejected Google key is explained: wrong key, API not enabled or restricted key.
- After a key is saved, the check on screen is run again.

### Fixed

- **Quad9 is removed**: this service has refused all requests from France since 24 November 2026. Versions 1.0.0 and 1.1.0 therefore no longer get its opinion there.
- A filter that does not answer is queried a second time. If it stays silent, the reason is shown.
- An address rejected by Google is no longer presented as a rejected key.

### SHA-256 checksum

`8bad66a1cb63932af1918f1df167568f5ab9296141142d3905afb0d45b3da5c6` DomainChecker.exe

## 1.1.0 (28 December 2026)

Not published as a separate release: its changes are in 1.2.0.

### New

- **Page analysis**, on request: the tool follows redirects to the destination, then looks for requests for a password or card, impersonated brands, forms sent elsewhere and downloads. The page's code is never run.
- **Subdomains**, on request: a list taken from the public certificate logs, with the addresses of each.
- **Two more blocklists**, without a key: DNS4EU and Control D.
- **Two optional lists** with a free key: URLhaus and Google Safe Browsing.
- **Host** of the site and country where its network is registered.

### Known limits

- The list of subdomains is never guaranteed to be complete. Without a key, Cert Spotter accepts only about ten searches per hour.
- A page built by code is only partly analyzed, and some sites refuse automated tools.
- The limits of version 1.0.0 still apply.

### Privacy

The domain is also sent to DNS4EU and Control D, and the site's IP address to Team Cymru. Opening a page may tell the sender that the link was followed: the tool only does so if you click.

### SHA-256 checksum

`6050982b6b66315b9ff2233dcade3872d3802d9a9357ae309ed03e4a3bc07262` DomaineChecker.exe

## 1.0.0 (28 December 2026)

First version of Domain checker, a portable exe for Windows 10 and 11 (64-bit).

### Features

- Checks a domain name or a pasted link, with a color-coded verdict and its explanation.
- Highlights the real domain in the address.
- Reputation from Quad9 and Cloudflare.
- Domain age and registrar, from the official registry.
- Detects imitations of known brands and deceptive characters.
- Checks DNS, the HTTPS certificate and email protection (SPF, DMARC).
- Lists the domain's DNS records.

### Known limits

- The extensions .de, .eu, .be, .ch, .it, .es, .io, .co and .ru, among others, do not give the domain's age. Except for recognized brands, the verdict then stays orange.
- A recent scam may not have been reported yet: a green verdict is not a guarantee.
- The exe is not signed, so Windows may show a warning on first launch.

### Privacy

The domain you enter is sent to Cloudflare, Quad9 and the registry, and to Google as a fallback. No account and no key.

### SHA-256 checksum

`0c9f3f9c11a17d6368db2ba3b87dd47cd3ca14b590413fd477293867833122ce` DomaineChecker.exe
