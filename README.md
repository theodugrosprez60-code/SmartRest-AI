# SmartRest AI — v2 (audit + authentification complète)

## Démarrer le projet

Aucune installation requise (zéro dépendance npm) — Node.js 18+ suffit.

```bash
node server.js
```

Puis ouvrir **http://localhost:3000** dans un navigateur. Le port peut être changé avec `PORT=4000 node server.js`.

Les comptes créés sont stockés dans `data/users.json` (mots de passe jamais stockés en clair, voir plus bas). Ce dossier se recrée automatiquement au premier lancement.

---

## 1. Audit — ce qui ne fonctionnait pas

| Problème constaté | Cause |
|---|---|
| Le bouton "Se connecter" ne faisait rien | C'était un `<a href="#">` factice : aucune page de connexion n'existait, et aucun backend ne pouvait traiter une tentative de connexion |
| Aucune inscription possible | Aucune page ni API d'inscription n'existait |
| Aucune session | Il n'y avait ni cookie, ni token, ni notion d'utilisateur connecté — la nav ne pouvait donc jamais refléter un état "connecté" |
| Les boutons "Choisir Starter / Growth / Premium" ne menaient nulle part | `href="#"` factices |
| Le CTA final "Réserver une démo avec un conseiller" ne faisait rien | Aucune destination définie |
| Aucun backend | Le site précédent était 100% statique : aucune API, aucune base de données, donc aucune fonctionnalité réelle possible au-delà de l'affichage |
| Pas de gestion d'erreurs utilisateur | Rien n'existait à corriger côté formulaire puisqu'aucun formulaire fonctionnel n'existait |
| CSS et JS dupliqués dans un seul fichier HTML géant | Aucune réutilisation possible entre pages, donc non scalable dès qu'on ajoute des pages (login, register, dashboard) |

## 2. Ce qui a été créé (rien n'existait avant)

**Backend complet** (`server.js`) — Node.js pur, zéro dépendance à installer :
- Serveur HTTP qui sert le frontend et expose une API JSON
- Stockage des utilisateurs en fichier JSON (`data/users.json`) — suffisant pour un MVP ou une démo commerciale, migration vers PostgreSQL recommandée en production réelle (voir section "Aller plus loin")
- Hachage des mots de passe avec **scrypt** (module natif de Node, aucun mot de passe n'est jamais stocké en clair)
- Sessions par **cookie `httpOnly`** (le token de session n'est jamais accessible en JavaScript côté navigateur, ce qui protège contre le vol de session en cas de script malveillant) plutôt que du `localStorage`, qui est une pratique moins sûre
- Limitation des tentatives de connexion (5 essais, puis blocage 15 minutes) contre le brute-force basique
- Message d'erreur volontairement identique en cas d'email inconnu ou de mauvais mot de passe, pour ne pas laisser un attaquant deviner quels emails sont enregistrés
- En-têtes de sécurité de base (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`)
- Protection anti path-traversal sur le service de fichiers statiques

**API réellement fonctionnelle** :
| Endpoint | Rôle |
|---|---|
| `POST /api/auth/register` | Créer un compte (validations : email valide, mot de passe ≥ 8 caractères, email déjà utilisé → erreur 409) |
| `POST /api/auth/login` | Connexion (erreurs 401/429 gérées proprement) |
| `POST /api/auth/logout` | Déconnexion réelle — invalide la session côté serveur, pas seulement côté client |
| `GET /api/auth/me` | Vérifie si une session valide existe (utilisé par toutes les pages protégées) |
| `GET /api/dashboard/summary` | Exemple de route protégée renvoyant de vraies données métier liées à l'utilisateur connecté |

**Pages créées :**
- `login.html` — formulaire de connexion avec validation, messages d'erreur clairs, état de chargement sur le bouton
- `register.html` — inscription avec confirmation de mot de passe, validations complètes
- `dashboard.html` — tableau de bord **protégé** : vérifie la session au chargement, redirige vers `/login.html` si non connecté, affiche les vraies infos de l'utilisateur, bouton de déconnexion fonctionnel
- `index.html` — corrigée (voir section 3)

**Fichiers JS partagés** (`public/js/`) :
- `common.js` — toasts de feedback (succès/erreur/info), wrapper `fetch` avec gestion d'erreur homogène, état de chargement sur les boutons
- `main.js` — logique de la page d'accueil, y compris la détection de session réelle pour adapter la nav
- `dashboard.js` — logique du tableau de bord protégé

## 3. Corrections apportées à l'existant

- **"Se connecter"** pointe maintenant vers `/login.html`, une vraie page connectée à une vraie API.
- **"Essai gratuit"** et tous les CTA de la grille tarifaire pointent vers `/register.html` (avec le plan choisi en paramètre d'URL, prêt à être récupéré pour une future page de facturation).
- **Nav dynamique** : si l'utilisateur a déjà une session active, "Se connecter" devient automatiquement "Mon tableau de bord" — preuve que l'état de connexion est réellement géré, pas juste esthétique.
- **CSS et JS extraits** dans des fichiers partagés (`styles.css`, `js/common.js`, `js/main.js`) au lieu d'un unique fichier HTML géant — chaque nouvelle page réutilise le même design system.
- **Gestion d'erreurs propre partout** : erreurs réseau, erreurs de validation, erreurs serveur affichées à l'utilisateur en français, jamais de page blanche ni de crash silencieux.

## 4. Sécurité — ce qui est couvert et ce qui reste à faire avant une mise en production réelle

Couvert dans cette version :
- Mots de passe hachés (scrypt + sel aléatoire par utilisateur)
- Sessions par cookie `httpOnly` + `SameSite=Lax`
- Limitation des tentatives de connexion
- Validation des entrées côté serveur (jamais seulement côté client)
- Pas de fuite d'information sur l'existence d'un compte

À faire avant une mise en production commerciale réelle (au-delà du périmètre de cette itération) :
- Passer le cookie en `Secure` (nécessite HTTPS, donc un vrai nom de domaine déployé)
- Ajouter une vérification d'email à l'inscription (lien de confirmation)
- Ajouter un flux "mot de passe oublié"
- Passer du fichier JSON à PostgreSQL (voir l'architecture complète fournie précédemment) pour supporter plusieurs restaurants en production avec de vrais volumes
- Ajouter un token CSRF si des formulaires non-JSON sont ajoutés plus tard

## 5. Ce qui reste volontairement en mode "démonstration"

Le module **Avis** dans le dashboard indique clairement qu'il utilise encore des données d'exemple : brancher l'API Google Business Profile / Google Places est une tâche à part entière (identifiants API, OAuth du restaurant, etc.) qui dépasse le périmètre "corriger l'authentification" de cette itération. Le reste des modules du cahier des charges (marketing automation, menu intelligent, automatisations avancées) suit la même logique : l'architecture des specs précédentes reste la feuille de route pour les brancher un par un derrière cette authentification, maintenant fonctionnelle.

## 6. Structure du projet

```
smartrest-app/
├── server.js              # backend (auth, sessions, API, fichiers statiques)
├── package.json
├── data/                  # généré au runtime — comptes et sessions
│   ├── users.json
│   └── sessions.json
└── public/
    ├── index.html          # page d'accueil (marketing)
    ├── login.html
    ├── register.html
    ├── dashboard.html       # protégé par authentification
    ├── styles.css           # design system partagé
    └── js/
        ├── common.js        # toasts + wrapper fetch
        ├── main.js          # logique page d'accueil
        └── dashboard.js      # logique dashboard
```
