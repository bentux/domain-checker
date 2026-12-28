# Domaine checker

Colle un nom de domaine ou un lien : l'outil dit s'il semble légitime, et pourquoi.

- **Lancer** : double-clic sur `DomaineChecker.exe` (Windows 10 ou 11, 64 bits). Rien à installer.
- **Compiler** : `./build.sh`. **Tester** : `go test .`

Le domaine saisi est envoyé à Cloudflare, Google (en secours), Quad9 et au registre de l'extension.
L'outil ouvre aussi une connexion HTTPS vers le site pour lire son certificat, sans charger de page.
WebView2 garde ses fichiers dans `%APPDATA%\DomaineChecker.exe`.

Le fonctionnement interne est décrit dans [docs/CODE.md](docs/CODE.md), les versions dans [CHANGELOG.md](CHANGELOG.md).
Police Atkinson Hyperlegible Next, licence OFL (`frontend/atkinson-LICENSE.txt`).
