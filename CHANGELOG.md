# Notes de version

## 1.0.0 (28 décembre 2026)

Première version de Domaine checker, un exe portable pour Windows 10 et 11 (64 bits).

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
