# LightWay Authentification

Microservice Spring Boot pour la future authentification de la plateforme
LightWay. Le dépôt contient le socle technique et l'organisation HMVC; les
endpoints et la logique métier d'authentification restent à implémenter.

## Architecture HMVC

Chaque fonctionnalité est organisée en module. Un module contient ses propres
contrôleurs, services, repositories, DTO et modèles, au lieu de regrouper toutes
les classes du même type dans un seul dossier global.

```text
src/
├── main/
│   ├── java/cm/lightway/authentication/
│   │   ├── LightwayAuthenticationApplication.java
│   │   ├── config/                       # Configuration Spring transversale
│   │   ├── common/
│   │   │   └── exception/                # Réponses et erreurs communes
│   │   └── modules/
│   │       ├── auth/
│   │       │   ├── controller/           # Routes login, logout, mot de passe
│   │       │   ├── service/              # Cas d'utilisation d'authentification
│   │       │   ├── repository/           # Accès aux données nécessaires à auth
│   │       │   ├── dto/                  # Contrats HTTP entrée/sortie
│   │       │   └── security/             # Filtres, JWT et principal courant
│   │       └── users/
│   │           ├── entity/               # Modèle User partagé avec le backend
│   │           └── repository/           # Recherche des utilisateurs
│   └── resources/
│       └── application.properties        # PostgreSQL, port, JWT et CORS
└── test/
    └── java/cm/lightway/authentication/
        └── modules/auth/                 # Tests unitaires et d'intégration
```

## Socle technique

- Java 25 et Spring Boot (version déclarée dans `pom.xml`)
- Spring Web MVC, Spring Security, Bean Validation et Spring Data JPA
- PostgreSQL, partagé avec le backend existant
- Dépendances JJWT prévues pour les jetons; leur implémentation appartient au
  module `auth`
- `ddl-auto=validate`: le service valide le schéma existant et ne crée ni ne
  modifie automatiquement les tables

## Configuration locale

1. Copier `.env.example` vers `.env` et adapter les valeurs PostgreSQL.
2. S'assurer que la base `lightway_cameroon` est déjà initialisée par le
   backend principal.
3. Démarrer PostgreSQL avec `docker compose up -d postgres`, si nécessaire.
4. Lancer l'application avec `.\mvnw.cmd spring-boot:run`.

Les variables peuvent aussi être définies dans l'environnement du système.
Ne jamais committer `.env` ni un vrai secret JWT.

## Contrat existant à préserver

Le backend actuel expose notamment `POST /auth/login` avec `{ "email",
"password" }` et retourne `accessToken`, `tokenType`, `expiresIn` et
`mustChangePassword`. Le frontend admin attend un jeton Bearer. Avant de
remplacer l'ancien service, le coéquipier doit confirmer le contrat complet,
les règles de changement de mot de passe et la stratégie de rôles avec l'équipe.

## Commandes

```powershell
.\mvnw.cmd test
.\mvnw.cmd spring-boot:run
```
