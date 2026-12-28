# Domaine checker

Colle un nom de domaine ou un lien : l'outil dit s'il semble légitime, et pourquoi.

- **Lancer** : double-clic sur `DomaineChecker.exe` (Windows 10 ou 11, 64 bits). Rien à installer.
- **Compiler** : `./build.sh`. **Tester** : `go test .`

## Ce qui est contacté

À chaque vérification, le domaine est envoyé à Cloudflare, Google (en secours), Quad9, DNS4EU, Control D et au registre de l'extension.
L'adresse IP du site est envoyée à Team Cymru, par DNS. L'outil ouvre aussi une connexion HTTPS vers le site pour lire son certificat.

Seulement si vous le demandez :

- **Ouvrir et analyser la page** suit le lien et lit la page d'arrivée, sans l'afficher ni exécuter son code. L'expéditeur peut voir que le lien a été ouvert.
- **Sous-domaines** interroge Cert Spotter et crt.sh.
- **Listes supplémentaires** ajoute URLhaus et Google Safe Browsing, avec vos propres clés gratuites. Elles sont enregistrées en clair dans `%APPDATA%\DomaineChecker\cles.json` et ne sont jamais dans l'exe.

WebView2 garde ses fichiers dans `%APPDATA%\DomaineChecker.exe`.

Le fonctionnement interne est décrit dans [docs/CODE.md](docs/CODE.md), les versions dans [CHANGELOG.md](CHANGELOG.md).
Police Atkinson Hyperlegible Next, licence OFL (`frontend/atkinson-LICENSE.txt`).
