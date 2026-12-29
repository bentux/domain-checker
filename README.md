# Domain checker

Paste a domain name or a link: the tool tells you whether it looks legitimate, and why.

- **Run**: download `DomainChecker.exe` from the [latest release](https://github.com/bentux/domain-checker/releases/latest) and double-click it (Windows 10 or 11, 64-bit). Nothing to install. The exe is not signed, so Windows may show a warning.
- **Language**: French or English, at the top right of the window. The first launch follows the Windows language.
- **Build**: `./build.sh`. **Test**: `go test ./app`

## What it contacts

For each check, the domain is sent to Cloudflare, Google (as a fallback), DNS4EU, Control D and the registry of its extension.
The site's IP address is sent to Team Cymru, over DNS. The tool also opens an HTTPS connection to the site to read its certificate.

Only if you ask for it:

- **Open and analyze the page** follows the link and reads the final page, without displaying it or running its code. The sender may see that the link was opened.
- **Subdomains** queries Cert Spotter and crt.sh.
- **Extra lists** adds URLhaus and Google Safe Browsing, with your own free keys. They are saved in plain text in `%APPDATA%\DomainChecker\cles.json` and are never in the exe.

WebView2 keeps its files in `%APPDATA%\DomainChecker.exe`, including the chosen language.

The inner workings are described in [docs/CODE.md](docs/CODE.md) and the versions in [docs/CHANGELOG.md](docs/CHANGELOG.md).
Font: Atkinson Hyperlegible Next, OFL license (`app/frontend/atkinson-LICENSE.txt`).

## License

[MIT](LICENSE). The licenses of the libraries included in the exe are in [docs/THIRD_PARTY_LICENSES.txt](docs/THIRD_PARTY_LICENSES.txt).
