# TrustService — Processus d’authentification, de signature et de vérification

# Objet et état du document

Ce document explique la migration des processus de confiance de l’application actuelle PORT-IMEX vers une architecture de microservices. Dans la cible, les microservices métier utilisent TrustService pour l’authentification et les opérations de signature et de vérification ; l’interface utilisateur s’appuie sur Pknet2 pour les opérations locales.

**État au 16 décembre 2026 : intégration en cours.** Les mécanismes de challenge, le pont de vérification et le module d’appel Pknet2 ont été ajoutés et contrôlés localement. L’identité métier, la signature distante et la recette avec une PKBox réelle restent à terminer. Les parcours présentés comme « cible » décrivent le fonctionnement attendu, sans prétendre qu’ils sont déjà déployés.

Le périmètre demandé couvre la reprise de l’authentification et des fonctions de confiance de GSMS, ainsi que les signatures PDF/PAdES et XML/XAdES. Le choix entre une conservation transitoire des habilitations GSMS et leur reprise directe par le service Acteurs reste ouvert.

# Rôle des composants

**PORT-IMEX** est l’application métier actuelle. Son code sert de référence pour comprendre les processus existants et les règles à reprendre lors de la migration.

**Les microservices métier** constituent la cible. Ils portent les règles propres aux dossiers, autorisent les opérations sur les documents et utilisent les services de confiance de TrustService. L’interface de la nouvelle solution présente les documents et sollicite Pknet2 lorsque la signature nécessite le poste utilisateur.

**Pknet2** est la bibliothèque d’intégration côté poste utilisateur. Son API JavaScript dialogue avec les composants locaux du fournisseur pour utiliser un certificat ou un token et produire une signature. Le paquet fourni contient aussi des composants Java : il ne s’agit pas d’une bibliothèque entièrement autonome dans le navigateur. Son installation, sa licence et son fonctionnement sur les postes restent à valider.

**PKBox** est le composant de confiance utilisé pour les opérations cryptographiques et les contrôles de certificats. Les fonctions réellement disponibles dépendent de la version et des environnements configurés sur l’installation.

**GSMS** est l’ensemble historique de services qui relie les applications métier à PKBox et aux données d’utilisateurs, cartes et habilitations. Son rôle dépasse la seule cryptographie : ses sources contiennent aussi des règles d’accès et des traitements d’enveloppes métier.

**TrustService** est le service .NET 10 destiné à orchestrer les parcours de confiance et à émettre les JWT. Il vérifie la preuve cryptographique, demande l’identité métier au référentiel retenu, puis émet un jeton si les conditions sont remplies.

**Le service Acteurs** doit fournir le rattachement entre le certificat, l’utilisateur et l’acteur métier, leur état actif et les permissions applicables. Son adaptateur n’est pas encore raccordé.

**Le pont historique** est une petite application ASP.NET Framework 4.8 qui charge le SDK PKBox fourni. Ce SDK dépend de `System.Net.ICertificatePolicy`, absent de .NET 10. Le pont isole cette dépendance ; il n’est pas GSMS et ne reprend pas à lui seul toutes ses règles.

**Ocelot et les API métier** sont les consommateurs cibles des JWT de TrustService. Leur configuration doit être migrée et validée ; l’émission d’un JWT ne suffit pas à effectuer cette migration.

```mermaid
flowchart LR
    U["Utilisateur"] --> F["Interface de la nouvelle solution"]
    F --> N["Pknet2 et composants locaux"]
    N --> K["Certificat / token utilisateur"]
    F --> T["TrustService : authentification"]
    F --> G["Ocelot / API Gateway"]
    G --> M["Microservices métier cibles"]
    M -->|"Signature et vérification"| T
    T --> B["Pont .NET Framework 4.8"]
    B --> P["PKBox"]
    T -. "À raccorder" .-> A["Référentiel métier : Acteurs ou transition GSMS"]
    M -. "Validation JWT à intégrer" .-> J["Clé publique de TrustService / JWKS"]
```

# Fonctionnement historique de GSMS

Dans les sources étudiées, GSMS utilise notamment `Authenticate.generateChallenge`, `Authenticate.authenticate` et les opérations de `Envelope` du client PKBox.

Le parcours d’authentification historique comprend les étapes suivantes :

1. L’application demande un challenge à GSMS, qui le demande à PKBox.
2. Le poste produit une réponse signée avec le certificat de l’utilisateur.
3. GSMS transmet cette réponse à PKBox pour authentification.
4. Le résultat fournit des informations sur le signataire et l’état de son certificat.
5. GSMS exploite ces informations pour retrouver la carte et l’utilisateur.
6. Les contrôles métier portent ensuite sur l’état et les dates de la carte, ainsi que sur les rattachements et habilitations applicables.

L’interface historique expose aussi des opérations de signature et de vérification d’enveloppes et de messages, ainsi que des opérations de déchiffrement et liées aux codes de révocation. Leur présence dans les sources ne signifie pas qu’elles sont déjà reprises par TrustService.

La migration doit conserver les règles métier nécessaires, même si les opérations cryptographiques sont déplacées vers une nouvelle architecture. Une signature de certificat valide ne prouve pas, à elle seule, que la personne peut agir sur un dossier métier. Dans la cible, le microservice responsable du dossier applique cette autorisation.

# Authentification avec TrustService

## Parcours implémenté et raccordements attendus

Le nouveau parcours utilise un challenge produit par TrustService et signé sous forme d’enveloppe CMS attachée. Il diffère du protocole propriétaire historique `Authenticate.generateChallenge/authenticate`.

1. L’interface appelle `POST /api/auth/challenge`.
2. TrustService crée un identifiant aléatoire, un texte `payload` et une expiration à deux minutes.
3. Pknet2 demande l’accès au certificat ou au token et signe les **octets UTF-8 du texte `payload`**. Ce texte ressemble à du Base64, mais il ne doit pas être décodé avant signature.
4. Le module JavaScript construit la preuve avec `challengeId` et `response`. Le champ `response` contient l’enveloppe signée encodée en Base64. Le PIN ne figure pas dans cette preuve.
5. L’interface transmet la preuve à `POST /api/auth/login`.
6. TrustService retire le challenge du stockage avant de vérifier la réponse. Un deuxième essai avec le même identifiant est refusé, y compris après une première tentative échouée.
7. Le pont demande à PKBox de vérifier l’enveloppe CMS. Il contrôle aussi la chaîne et la révocation des certificats à l’aide du magasin Windows.
8. TrustService exige un résultat valide, un seul signataire et un contenu signé exactement égal au challenge attendu.
9. L’adaptateur du référentiel métier doit retrouver un utilisateur et un acteur actifs, liés au certificat vérifié.
10. Si ces contrôles réussissent, TrustService émet un JWT signé avec sa propre clé.

**Le raccordement de l’étape 9 reste absent : aucun login complet avec identité métier réelle n’est donc validé à ce stade.**

```mermaid
sequenceDiagram
    participant W as Interface de la nouvelle solution
    participant N as Pknet2
    participant T as TrustService
    participant B as Pont historique
    participant P as PKBox
    participant A as Référentiel métier
    W->>T: POST /api/auth/challenge
    T-->>W: id, payload, expiresAt
    W->>N: Signer le texte payload
    N-->>W: Enveloppe CMS signée
    W->>T: POST /api/auth/login
    Note over T: Consommer le challenge une seule fois
    T->>B: Vérifier l’enveloppe
    B->>P: Envelope.verify
    P-->>B: Résultat et signataires
    Note over B: Contrôle supplémentaire de chaîne et révocation
    B-->>T: Contenu et certificats vérifiés
    Note over T: Vérifier le contenu exact et un signataire unique
    T->>A: Résoudre certificat, utilisateur et acteur — à raccorder
    A-->>T: Identité, états et permissions attendus
    T-->>W: JWT si tous les contrôles réussissent
```

## Ce que contient le JWT

Le code d’émission prévoit une durée de cinq minutes et une signature RS256. Le jeton contient notamment l’identifiant utilisateur `sub`, l’acteur `acteur_id`, les permissions et un identifiant de jeton `jti`.

La clé qui signe les JWT appartient à TrustService. Elle est distincte de la clé du certificat utilisateur qui a signé le challenge.

Les consommateurs doivent vérifier la signature du JWT, son émetteur, son audience et son expiration, puis appliquer leurs règles métier. La clé publique est exposée par `/.well-known/jwks.json` ; la clé privée n’y est jamais publiée.

## Refus et limites actuelles

Une preuve invalide, expirée, rejouée ou liée à un autre challenge ne permet pas d’authentifier l’utilisateur. Une intégration indisponible entraîne une réponse d’indisponibilité, sans utilisateur simulé.

Le stockage des challenges est actuellement en mémoire et convient à une seule instance. Un redémarrage les perd ; plusieurs instances nécessitent un stockage partagé avec consommation atomique. La liaison du parcours à son initiateur côté application web reste à finaliser.

Les routes de renouvellement et de déconnexion renvoient actuellement 501. Elles ne réalisent pas encore la rotation des refresh tokens ni une révocation durable des sessions.

# Signature locale avec Pknet2

## Principe

La signature est effectuée à partir du certificat ou du token accessible sur le poste. Le module `client/pknet2-client.mjs` adapte les appels fournisseur ; il ne constitue pas encore un parcours métier complet de signature.

Le déroulement cible est le suivant :

1. Le microservice métier responsable du document vérifie que l’utilisateur peut le signer et fournit une version déterminée à l’interface de la nouvelle solution.
2. L’utilisateur consulte le document et confirme son intention de signer.
3. L’application initialise Pknet2 avec ses fichiers de configuration et de licence.
4. Pknet2 utilise le certificat et le PIN pour produire le fichier signé.
5. L’application récupère le fichier résultant et le soumet à vérification.
6. Le serveur doit contrôler le signataire attendu et le lien avec le document autorisé avant d’enregistrer l’opération métier.
7. L’application termine la session Pknet2 avec `finalize()`, y compris en cas d’erreur.

Le module ajouté sait appeler `pdfsign` pour un PDF et `xmlsign` pour un XML. Le parcours XML utilise une signature enveloppée et une référence couvrant le document XML. Les fichiers d’entrée et de sortie sont distincts et manipulés par le composant local Pknet2 ; le navigateur n’obtient pas pour autant un accès libre au système de fichiers.

Le PIN est transmis au composant local du fournisseur. Il ne doit pas être conservé par l’application, journalisé ou envoyé à TrustService dans la preuve d’authentification.

## PDF/PAdES et XML/XAdES

Pour les PDF, le contenu signé reste dans un fichier PDF. Pour les XML, la signature et ses références sont représentées dans une structure XML.

Les appels fournisseur disponibles permettent d’engager ces parcours. **Ils ne prouvent pas que les fichiers produits atteignent un profil PAdES ou XAdES précis.** Les paramètres de profil, l’horodatage et les éléments nécessaires aux niveaux avancés doivent être confirmés avec les versions déployées et des fichiers de recette.

L’authentification par certificat et la signature d’un document sont deux opérations distinctes. Se connecter ne vaut pas consentement à signer chaque document ultérieur.

# Signature distante avec PKBox

**Ce parcours est une cible à implémenter.** La route `POST /api/signatures/requests` existe, mais une requête autorisée et correctement formée atteint actuellement un adaptateur qui renvoie 503. Le pont ajouté prend en charge la vérification, pas la création de signatures distantes.

Le parcours attendu comprend les étapes suivantes :

1. Le service métier autorise la signature et désigne une version figée du document.
2. TrustService récupère le document par un canal serveur de confiance et vérifie son empreinte.
3. Une transaction lie l’utilisateur, l’acteur, le document, le format demandé et le consentement.
4. Le mécanisme d’autorisation propre au moyen de signature est exécuté, selon les capacités de PKBox et le contrat fournisseur.
5. PKBox réalise la signature.
6. Le résultat est vérifié avant enregistrement et restitution au microservice métier demandeur.
7. La transaction est clôturée et auditée, avec une gestion des répétitions et des erreurs réseau.

Le contrat provisoire de requête contient `documentId`, `documentSha256` et `format`. Ces champs ne suffisent pas à autoriser une signature. Le serveur doit retrouver le document réellement autorisé et vérifier son état métier.

La politique d’accès exige la permission `SIGNATURE.CREATE`. Cette permission est un premier contrôle d’accès à l’API ; elle ne remplace pas le consentement sur le document ni les contrôles propres au dossier.

Les profils CAdES, PAdES et XAdES, les moyens d’autorisation et les éventuelles opérations d’horodatage doivent être définis avant de finaliser ce parcours.

# Vérification CAdES, PAdES et XAdES

## Échanges et contrôles

L’application appelle `POST /api/signatures/verify` avec un JWT valide et la permission `SIGNATURE.VERIFY`.

La requête contient le fichier signé en Base64 dans `encodedSignature` et le format dans `format`. Le champ facultatif `documentBase64` sert au contenu détaché lorsque ce mode est pris en charge. Le format par défaut est `CAdES`.

TrustService valide l’entrée puis appelle le pont historique en HTTPS, avec un secret d’authentification de service. Le pont choisit l’opération correspondante :

- `CAdES` : `Envelope.verify`, pour une enveloppe CMS, avec contenu détaché éventuel.
- `PAdES` : `Envelope.pdfverify`, pour un fichier PDF signé complet. Le contenu détaché est refusé.
- `XAdES` : `XMLEnvelope.xmlverify`, après contrôle préalable des structures XML autorisées.

Le pont refuse les résultats sans signataire ou signalés invalides par PKBox. Il exige aussi un statut de certificat acceptable, puis vérifie la chaîne et la révocation en ligne avec le magasin Windows. La disponibilité des autorités, des intermédiaires et des services de révocation conditionne donc le résultat.

Pour les XML, les DTD, XInclude, références externes et transformations non autorisées sont refusés. Les signatures détachées nécessitant une URI externe ne sont pas prises en charge par cette première version.

```mermaid
flowchart TD
    A["Fichier signé et format"] --> B["TrustService : accès et validation"]
    B --> C["Pont historique authentifié en HTTPS"]
    C --> D{"Format"}
    D --> E["CMS : Envelope.verify"]
    D --> F["PDF : Envelope.pdfverify"]
    D --> G["XML : contrôles puis xmlverify"]
    E --> H["Résultat PKBox et certificats"]
    F --> H
    G --> H
    H --> I["Contrôle de chaîne et révocation Windows"]
    I --> J["Résultat cryptographique"]
```

## Interpréter le résultat

`SIGNATURE_VALID_PROFILE_NOT_ASSESSED` signifie que le parcours de vérification a accepté la signature et les certificats au moment du contrôle. **Il ne certifie pas un niveau ETSI B, T, LT ou LTA**, ni la conformité juridique du document.

`SIGNATURE_INVALID` désigne un résultat de vérification refusé. `INVALID_INPUT` et `UNSUPPORTED_FORMAT` indiquent une entrée ou un format non accepté. Certaines erreurs de validation sont refusées directement par l’API. Une panne du pont ou de PKBox est une indisponibilité du service, pas la preuve que le document est falsifié.

La réponse actuelle ne constitue pas un rapport détaillé de validation. Elle ne démontre pas non plus que le signataire était autorisé à signer ce dossier précis. Le microservice métier responsable du dossier doit encore effectuer ce rapprochement.

Les niveaux avancés et la validation à long terme nécessitent un travail distinct sur les profils, les horodatages et les éléments de validation conservés.

# Déploiement et exploitation

## Séparation des environnements

TrustService fonctionne sous .NET 10. Le pont historique fonctionne sous ASP.NET Framework 4.8, sur IIS et Windows. Cette séparation permet de conserver le service moderne tout en isolant le SDK ancien.

Le pont doit être déployé dans une application IIS dédiée en HTTPS, accessible uniquement depuis les services internes autorisés. Le script `legacy-bridge/build.ps1` produit les DLL à installer avec `Verify.ashx` et `Web.config`. Les exécutables de contrôle ne sont pas à déployer.

Aucun déploiement ni appel à une PKBox réelle n’a encore été effectué dans les travaux décrits ici.

## Configuration nécessaire

Le pont lit l’URL de l’environnement PKBox dans `TRUSTSERVICE_PKBOX_URL` et son secret d’accès dans `TRUSTSERVICE_BRIDGE_TOKEN`.

TrustService utilise `PkBox__Enabled`, `PkBox__BridgeUrl`, `PkBox__BridgeToken` et `PkBox__TimeoutMilliseconds`. Le connecteur est désactivé par défaut. Le secret partagé doit être aléatoire, comporter au moins 32 caractères et provenir du gestionnaire de secrets.

Les certificats TLS doivent être reconnus par les machines concernées. Les autorités et certificats intermédiaires nécessaires à la confiance des signataires doivent être installés sur le serveur du pont.

Une clé JWT persistante dédiée doit être fournie hors développement, avec un émetteur et une audience définis. Le JWKS expose uniquement les éléments publics de cette clé.

## Gestion des erreurs et des traces

Les traces doivent permettre de suivre une transaction et son résultat sans enregistrer PIN, OTP, preuves complètes, secrets de service ou JWT.

L’audit métier durable reste à ajouter : utilisateur et acteur concernés, document et version, opération demandée, résultat et date. La présence d’un fichier signé ne remplace pas cet historique.

La route `/health/live` indique que le processus fonctionne. Elle ne garantit pas que PKBox, le pont ou le référentiel métier sont disponibles.

Les JWT émis restent utilisables jusqu’à leur expiration en l’absence d’un mécanisme additionnel de révocation. La rotation des clés, la persistance des sessions et le renouvellement des jetons restent à terminer.

# État de réalisation et étapes restantes

## Réalisé et contrôlé localement

- Création, expiration et consommation atomique des challenges ; rejet du rejeu et des preuves liées à un autre challenge.
- Vérification d’un signataire unique et du contenu exact pour l’authentification.
- Client HTTPS du pont et gestion de ses réponses et indisponibilités.
- Pont Framework compilé, initialisation du vrai SDK historique et contrôles préalables XML.
- Routage CMS, PDF et XML.
- Module JavaScript Pknet2 pour les challenges et les signatures locales PDF/XML, testé avec des doublures du fournisseur.

Ces contrôles ne valident pas encore les échanges cryptographiques de bout en bout avec les cartes, Pknet2 et PKBox réels.

## Non terminé

L’adaptateur du référentiel métier reste indisponible. La source des utilisateurs, cartes et habilitations doit être arrêtée : maintien transitoire de GSMS ou raccordement direct à Acteurs.

La signature distante, le consentement lié au document, le stockage documentaire de confiance et l’enregistrement métier du résultat restent à implémenter. Les traitements GSMS d’enveloppes métier, de déchiffrement et de révocation de cartes ne sont pas encore repris.

La conformité des profils PAdES/XAdES avancés reste à définir et à tester. Les contrôles de session, la révocation durable, le stockage partagé et l’intégration Ocelot/API restent aussi à compléter.

La compilation complète de la solution a rencontré une erreur TLS de restauration NuGet `NU1301`. Le scan Snyk n’a pas pu être réalisé car Snyk Code n’est pas activé pour l’organisation connectée. Ces limites s’ajoutent à l’absence de recette réelle.

## Ordre de réalisation proposé

1. Décider du référentiel métier et confirmer le rattachement certificat–utilisateur–acteur.
2. Confirmer la version PKBox, les environnements, le WSDL et les capacités de Pknet2 sur les postes.
3. Valider l’authentification de bout en bout avec certificats valides, expirés et révoqués.
4. Raccorder les documents métier et le consentement, puis réaliser les parcours de signature locale et distante.
5. Fixer et tester les profils CAdES/PAdES/XAdES requis avec des fichiers de référence.
6. Compléter la persistance, l’audit, les sessions, la supervision et la configuration des clés.
7. Migrer Ocelot et les API dans un environnement de recette, puis retirer progressivement l’ancien parcours après validation.

# Références du projet

Le projet local se trouve dans `D:\dev_netcore\microservice\TrustService`.

Les explications reposent sur les sources fournies et les ajouts du projet :

- `docs/PORT-IMEX` : application actuelle, utilisée comme référence pour les processus et règles à migrer vers les microservices.
- `docs/GSMS/GUMA-GSMS-AV3/GUMA-GSMS-AV-LIB/IGsmsAvService.cs` et `GSMSAVService.cs` : fonctions historiques et contrôles métier.
- `docs/GSMS/GUMA-GSMS-AV2/GSMSCryptoManagerPKBOXGumar.cs` : appels historiques au SDK PKBox.
- `docs/pknet2-pack_208141/js-example-scripts` : exemples fournisseur d’authentification et de signature.
- `docs/DOC PKBOX` : documentation fournisseur à rapprocher de la version réellement déployée.
- `src/TrustService.Infrastructure/PKBox` : challenges et client du pont.
- `src/TrustService.Application/AuthenticationService.cs` : orchestration de l’identité et de l’émission des jetons.
- `src/TrustService.Infrastructure/Tokens/JwtIssuer.cs` : JWT et JWKS.
- `legacy-bridge/VerifyHandler.cs` : vérification via le SDK historique.
- `client/pknet2-client.mjs` : appels JavaScript vers Pknet2.
- `README.md` et `tests` : configuration, limites et contrôles locaux.

Les chemins sont des références au dépôt local ; ils ne constituent pas des pièces jointes au présent document.
