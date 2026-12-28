# Notes de version

## 1.2.0 (28 décembre 2026)

### Nouveautés

- **Nouveau nom** : Domaine checker devient Domain checker. Les clés déjà enregistrées sont reprises.
- **Résultat de chaque liste** : une section montre l'avis de Cloudflare, DNS4EU, Control D, URLhaus et Google Safe Browsing : rien trouvé, signalé, pas d'avis, clé refusée ou pas de clé.
- **Avertissement** avant d'ouvrir et d'analyser la page d'un site déjà jugé dangereux.
- Une clé Google refusée est expliquée : clé fausse, API non activée ou clé restreinte.
- Après l'enregistrement d'une clé, la vérification affichée est relancée.

### Corrections

- **Quad9 est retiré** : ce service refuse toute requête venant de France depuis le 24 novembre 2026. Les versions 1.0.0 et 1.1.0 n'y ont donc plus son avis.
- Un filtre qui ne répond pas est interrogé une seconde fois. S'il reste muet, le motif est affiché.
- Une adresse refusée par Google n'est plus présentée comme une clé refusée.

### Empreinte SHA-256

`8bad66a1cb63932af1918f1df167568f5ab9296141142d3905afb0d45b3da5c6` DomainChecker.exe

## 1.1.0 (28 décembre 2026)

### Nouveautés

- **Analyse de la page**, à la demande : l'outil suit les redirections jusqu'à la destination, puis repère les demandes de mot de passe ou de carte, les marques usurpées, les formulaires envoyés ailleurs et les téléchargements. Le code de la page n'est jamais exécuté.
- **Sous-domaines**, à la demande : liste tirée des registres publics de certificats, avec les adresses de chacun.
- **Deux listes de blocage de plus**, sans clé : DNS4EU et Control D.
- **Deux listes facultatives** avec une clé gratuite : URLhaus et Google Safe Browsing.
- **Hébergeur** du site et pays d'enregistrement de son réseau.

### Limites connues

- La liste des sous-domaines n'est jamais garantie complète. Sans clé, Cert Spotter n'accepte qu'une dizaine de recherches par heure.
- Une page construite par du code n'est analysée qu'en partie, et certains sites refusent les outils automatiques.
- Les limites de la version 1.0.0 restent valables.

### Confidentialité

Le domaine est aussi envoyé à DNS4EU et Control D, et l'adresse IP du site à Team Cymru. Ouvrir une page peut signaler à l'expéditeur que son lien a été suivi : l'outil ne le fait que si vous cliquez.

### Empreinte SHA-256

`6050982b6b66315b9ff2233dcade3872d3802d9a9357ae309ed03e4a3bc07262` DomaineChecker.exe

## 1.0.0 (28 décembre 2026)

Première version de Domain checker, un exe portable pour Windows 10 et 11 (64 bits).

### Fonctions

- Vérification d'un nom de domaine ou d'un lien collé, avec un verdict en couleur et son explication.
- Mise en évidence du vrai domaine dans l'adresse.
- Réputation auprès de Quad9 et de Cloudflare.
- Âge du domaine et bureau d'enregistrement, auprès du registre officiel.
- Détection des imitations de marques connues et des caractères trompeurs.
- Contrôle du DNS, du certificat HTTPS et de la protection des e-mails (SPF, DMARC).
- Liste des enregistrements DNS du domaine.

### Limites connues

- Les extensions .de, .eu, .be, .ch, .it, .es, .io, .co et .ru, entre autres, ne donnent pas l'âge du domaine. Hors marques reconnues, le verdict reste alors orange.
- Une arnaque récente peut ne pas encore être signalée : un verdict vert n'est pas une garantie.
- L'exe n'est pas signé, donc Windows peut afficher un avertissement au premier lancement.

### Confidentialité

Le domaine saisi est envoyé à Cloudflare, Quad9 et au registre, et à Google en secours. Aucun compte ni aucune clé.

### Empreinte SHA-256

`0c9f3f9c11a17d6368db2ba3b87dd47cd3ca14b590413fd477293867833122ce` DomaineChecker.exe
