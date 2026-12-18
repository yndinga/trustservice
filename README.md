# TrustService

Service de confiance .NET 10 pour une architecture de microservices. PORT-IMEX est l’application actuelle utilisée comme référence de migration. Les microservices cibles utilisent TrustService pour l’identité et les opérations de confiance.

## État actuel

Le parcours de développement a été validé avec un vrai certificat de test et le référentiel Acteurs réel, via un relais Gateway exécuté localement : preuve cryptographique, utilisateur actif, acteur actif, permissions et émission JWT RS256. Les validations Gateway RS256 et HS256 ont également été testées.

Ce résultat ne constitue pas une recette PKBox/Pknet2. La création de signatures côté serveur reste indisponible (503), et refresh/logout restent non implémentés (501). Les profils avancés PAdES/XAdES et la reprise complète des traitements GSMS restent à terminer.

## Démarrage

### Connexion navigateur en HTTPS (développement)

Le parcours HTTPS du portail utilise le certificat client de la connexion TLS. La Gateway transmet à TrustService une preuve HMAC horodatée et à usage unique ; elle ne lit jamais un certificat fourni dans le corps ou un en-tête navigateur. TrustService vérifie à nouveau la CA de test et le rattachement utilisateur/acteur avant d'émettre le JWT. Cette délégation est activable uniquement en Development.

Après génération des certificats utilisateur, scripts/New-DevelopmentHttps.ps1 prépare le certificat serveur (SAN localhost, loopback et nom DNS choisi), la Gateway HTTPS sur le port interne 5001 et les origines CORS explicites. Dans Portainer, remplacer la publication 5000:8080 par 5000:5001 : l'URL publique reste https://srv-guot-cont.gumar.local:5000. Ne pas conserver les deux publications du port hôte 5000. scripts/Export-PortainerDevelopmentBundle.ps1 -Update rafraîchit le bundle privé à transférer sur le serveur. Le portail écoute en HTTPS sur 8443. Les clés privées et mots de passe restent exclus de Git et des images.

Sur le poste de test, exécuter explicitement scripts/Install-DevelopmentBrowserCertificates.ps1, puis relancer Chrome ou Edge et ouvrir https://srv-guot-cont.gumar.local:8443. Le bouton Connexion par certificat utilise le certificat « TrustService Development User ». Le script installe les autorités de test pour CurrentUser et le certificat utilisateur dans CurrentUser/My ; ne pas l'exécuter sur des postes de production. Retirer ces éléments après les essais. Le mot de passe PFX est lu localement sans affichage.

Mettre à jour les trois services et les montages Portainer avant utilisation. Les tests vérifient une vraie connexion TLS avec et sans certificat, le contrat Angular, les origines CORS et le refus des preuves de délégation falsifiées ou rejouées. Ils ne remplacent pas la sélection manuelle du certificat dans le navigateur ni la recette PKBox/Pknet2.

SDK .NET 10 et Node.js pour les tests JavaScript. Depuis ce dépôt :

    dotnet restore TrustService.slnx
    dotnet build TrustService.slnx
    dotnet run --project tests/TrustService.Checks
    node --test tests/pknet2-client.test.mjs

Pour démarrer l’API sous PowerShell :

    $env:ASPNETCORE_ENVIRONMENT = 'Development'
    dotnet run --project src/TrustService.API --urls http://localhost:5080

Endpoints : /health/live, /.well-known/jwks.json, /api/auth/challenge, /api/auth/login et /api/auth/me. OpenAPI : /openapi/v1.json uniquement en développement. Le health live vérifie le processus, pas toutes ses dépendances.

Sans configuration locale, aucun faux utilisateur n’est créé. Une clé JWT éphémère est autorisée seulement en développement ; une clé persistante est obligatoire hors développement.

## Certificats de développement

Le script scripts/New-DevelopmentCertificates.ps1 crée une autorité de test et un certificat utilisateur RSA valable 30 jours, une clé JWT distincte et un secret de service. Il ne modifie aucun magasin de certificats Windows.

Les identifiants doivent être fournis explicitement. Exemple entièrement fictif, adapté aux contrôles automatisés :

    ./scripts/New-DevelopmentCertificates.ps1 -UserId 11111111-1111-4111-8111-111111111111 -ActorId 22222222-2222-4222-8222-222222222222 -OrganisationId 33333333-3333-4333-8333-333333333333

Pour des essais métier, fournir les identifiants réellement validés, ainsi que GatewayUrl et ActorsBaseUrl selon l’environnement.

Les fichiers sensibles restent dans .local et dans les configurations locales exclues de Git, des images et du publish. Ils sont protégés par ACL sous Windows. Le script conserve les fichiers existants et refuse de les écraser.

Le mode DevelopmentCertificate utilise une vraie signature RSA et une chaîne fondée sur la seule autorité de test. Il ne réalise pas de contrôle CRL/OCSP : cette CA de développement n’en fournit pas. Ce mode est interdit hors Development et marque les JWT avec auth_method=DEVELOPMENT_CERTIFICATE. Il n’accepte pas le format CMS de Pknet2 ; scripts/Test-DevelopmentLogin.ps1 construit la preuve de développement et affiche seulement l’identité obtenue, sans afficher le JWT.

Pour une installation autonome de ce dépôt, la configuration du relais Gateway est générée dans .local/gateway-development.json. Si le dépôt ApiGateway se trouve au même niveau, le script prépare sa configuration locale directement.

## Rattachement certificat, utilisateur et acteur

CertificateUsers:Bindings associe l’empreinte SHA-256 du certificat vérifié à un objet contenant UserId, ActorId et OrganisationId. Ce rattachement est explicite ; aucun nom, CN ou identifiant envoyé par le navigateur n’est utilisé pour sélectionner arbitrairement un compte.

Le client lit les utilisateurs via la Gateway, cherche un identifiant exact et contrôle son état actif ainsi que son organisation attendue. Il vérifie ensuite l’acteur par l’API.

Le contrat réel observé distingue organisationId de acteur.id. Le détail acteur contient succeeded et data.acteur, dont id et actif (Oui/Non). Le code refuse un acteur absent, inactif, incohérent ou dont le statut est manquant. Les rattachements de test ont été établis explicitement à partir des données de référence, puis les identités et états ont été vérifiés par l’API. Avant production, leur gestion doit être intégrée au processus officiel d’enrôlement et de changement de rattachement.

Les permissions métier sont conservées telles quelles (consulter, approuver, etc.). Aucun droit SIGNATURE.CREATE ou SIGNATURE.VERIFY n’en est déduit automatiquement.

## Accès de service dans la Gateway

Les sources d’intégration reproductibles sont dans integration/gateway. Les mêmes composants ont été ajoutés au dépôt GuotApiGateway. Ce sont des instantanés de code pour les tests autonomes ; les changements doivent rester synchronisés avec la Gateway déployée.

Le relais réserve seulement deux routes GET :

- /internal/trust/acteurs/utilisateurs, avec pageNumber et pageSize bornés.
- /internal/trust/acteurs/acteurs/{id}, avec un GUID exact.

Ces routes exigent Authorization: Service suivi d’un secret de service aléatoire. Ce secret n’authentifie pas les routes utilisateur ordinaires et n’est jamais transmis au microservice aval. Aucun JWT utilisateur n’est nécessaire avant l’émission du JWT de connexion.

La Gateway conserve les anciens JWT HS256 et peut accepter les JWT RS256 de TrustService via un validateur distinct, limité à un émetteur, une audience, une clé publique et l’algorithme RS256. Le choix du validateur d’après l’émetteur non vérifié ne confère aucun accès avant validation cryptographique. La rotation automatique des clés via JWKS n’est pas encore intégrée à cette configuration Gateway : changer la clé publique nécessite une mise à jour et un redémarrage.

Le client utilisateurs borne pagination, volume, durée et doublons. Les redirections HTTP sont désactivées. HTTPS est requis hors développement ; HTTP doit être explicitement autorisé en Development. Les secrets de service se révoquent par rotation de configuration.

## Tests d’intégration

Après génération des éléments locaux :

    dotnet run --project tests/TrustService.IntegrationChecks

Le contrôle lance la véritable API TrustService, les composants Gateway et un référentiel de test local. Il vérifie le JWT réel, les anciens jetons, les permissions et les refus : rejeu, utilisateur/acteur inactif, statut acteur manquant, certificat expiré ou inconnu, fausse signature, mauvais secret et accès de service hors périmètre.

Un relais local vers le référentiel réel peut être lancé explicitement :

    dotnet run --project tests/TrustService.IntegrationChecks -- --serve-live

Il écoute uniquement sur localhost:5081 et utilise l’URL aval configurée. Arrêter ce relais après les essais. Le serveur Gateway distant n’est pas modifié par ces commandes.

## Vérification PKBox et signatures

Le SDK fournisseur historique dépend de System.Net.ICertificatePolicy et ne peut pas être chargé directement par .NET 10. Le pont ASP.NET Framework 4.8, dans legacy-bridge, l’isole sur Windows/IIS. Il doit être déployé séparément du conteneur Linux TrustService.

Le pont utilise Envelope.verify pour CMS/CAdES, Envelope.pdfverify pour PDF/PAdES et XMLEnvelope.xmlverify pour XML/XAdES. Il contrôle le statut fourni par PKBox, puis la chaîne et la révocation via Windows. Les DTD, XInclude, références XML externes et transformations non autorisées sont refusés.

POST /api/signatures/verify exige SIGNATURE.VERIFY. La requête porte encodedSignature en Base64, format (CAdES par défaut, PAdES ou XAdES) et éventuellement documentBase64 pour un contenu détaché. PDF détaché et références XML externes sont refusés. Un résultat SIGNATURE_VALID_PROFILE_NOT_ASSESSED indique une acceptation cryptographique sans certifier un profil ETSI ni un niveau B/T/LT/LTA.

client/pknet2-client.mjs initialise le composant local Pknet2, signe les challenges CMS et appelle les signatures PDF/XML du fournisseur. Le PIN reste dans l’appel au composant local. L’application doit terminer la session avec finalize, y compris en cas d’erreur. L’installation fournisseur, la licence et la recette réelle restent nécessaires.

Les archives métier, manuels et bibliothèques fournisseur reçus dans docs sont volontairement exclus de ce dépôt public. Pour compiler le pont en interne, fournir le SDK licencié à l’emplacement attendu par legacy-bridge/build.ps1 ; ne pas le publier.

## GitHub, image et Portainer

Le workflow .github/workflows/publish-ghcr.yml compile et exécute les contrôles sous Windows, puis construit l’image Linux et publie les tags latest et SHA dans ghcr.io/yndinga/trustservice. La publication de l’image dépend du succès des contrôles. Aucun certificat ni secret de développement n’entre dans l’image.

La stack docker-compose.portainer.yml démarre TrustService en Development sur le port 5080, sur le réseau externe microservices-network. La Gateway existante doit être mise à jour avec son image correspondante et les montages décrits dans deploy/gateway.portainer.override.yml. Ne pas créer un deuxième conteneur apigateway avec le même nom.

Préparer séparément les fichiers sensibles pour le serveur :

    ./scripts/Export-PortainerDevelopmentBundle.ps1

Le résultat reste dans .local/portainer. Il contient la configuration et la clé JWT serveur, la clé publique destinée à la Gateway et le certificat public de la CA. Il ne contient pas la clé privée du certificat utilisateur. Transférer ce dossier par un canal administratif sécurisé vers /opt/guot/trustservice sur l’hôte Docker, jamais via Git.

La clé privée JWT et la configuration TrustService doivent être lisibles par l’UID du conteneur (1654 dans l’image .NET utilisée), sans être lisibles par tous. Le conteneur Gateway reçoit seulement la clé publique et sa configuration de service ; il ne doit pas recevoir la clé privée JWT. Adapter les permissions à l’installation Docker réelle.

Dans Portainer, utiliser le dépôt Git et docker-compose.portainer.yml après réussite de la construction GitHub Actions. Choisir de préférence le tag SHA testé via TRUST_IMAGE_TAG. TRUST_CONFIG_DIRECTORY permet de changer le répertoire serveur. Si le package GHCR est privé, configurer les identifiants de lecture du registre dans Portainer.

Cette stack est destinée au développement. Les fichiers liés à PKBox ne sont pas déployés par cette stack, et les paramètres de confiance de test ne doivent pas être repris en production.

## Tests par certificat (développement)


### Autorité stable et registre SQLite des certificats de test

Ce parcours évite de modifier le JSON ou de transférer une nouvelle CA à chaque utilisateur. L'autorité reste sur un poste administrateur Windows avec PowerShell 7 ; son PFX est chiffré et son mot de passe est conservé dans `issuer.json`, dans le même dossier à ACL restreintes. Il s'agit d'un dispositif de développement, pas d'un HSM ni d'une PKI de production. Sauvegarder ce dossier séparément et le réserver aux administrateurs ; ne jamais distribuer ses fichiers d'administration aux utilisateurs.

**Configuration initiale, une seule fois :**

1. Exécuter `pwsh -File scripts/New-StableDevelopmentAuthority.ps1`. Le script refuse de remplacer une autorité existante. Le dossier `.local/stable-authority` contient la clé privée administrative et le sous-dossier `server` à transférer. Le sous-dossier `server` contient le certificat CA public, un patch de configuration avec le secret d'administration et le script Python d'application. Aucun PFX ni mot de passe de CA n'est transféré au serveur.
2. Copier uniquement le contenu de `.local/stable-authority/server` vers `/opt/guot/trustservice` par un canal administratif sécurisé. Protéger `setup-registry.patch.json` en mode `600` ; le certificat `stable-development-ca.cer` peut être en mode `644`.
3. Arrêter TrustService, puis exécuter sur l'hôte Docker :

   ```bash
   sudo install -d -o 1654 -g 1654 -m 700 /opt/guot/trustservice/data
   sudo python3 /opt/guot/trustservice/Apply-DevelopmentCertificatePatch.py \
     --config /opt/guot/trustservice/trustservice-development.json \
     --patch /opt/guot/trustservice/setup-registry.patch.json
   ```

   Le script sauvegarde le JSON, conserve ses droits et son propriétaire, les anciennes associations, les secrets JWT et les autorités déjà configurées. Il ajoute l'autorité stable et active le registre. Il ne remplace pas une configuration de registre différente.
4. Mettre à jour les images TrustService et Gateway et recréer leurs conteneurs dans Portainer. Utiliser pour TrustService `deploy/trustservice.registry.portainer.yml`, qui ajoute la CA stable et le répertoire persistant. Conserver tout montage CA supplémentaire déjà utilisé. La Gateway conserve son port HTTPS 5000 ; aucune clé de CA ni secret d'administration n'est à ajouter au portail.

**À chaque nouvel utilisateur, après cette configuration initiale :**

```powershell
pwsh -File .\scripts\New-StableDevelopmentCertificate.ps1 -UserCode FRI-43-2026-001
```

Le script trouve le compte dans le référentiel local, émet son PFX avec l'autorité existante et enregistre automatiquement le certificat public et son association via `POST /bff/admin/development-certificates` sur la Gateway HTTPS. TrustService vérifie la CA, la validité du certificat et l'état réel du compte et de l'acteur avant d'écrire dans SQLite. Le PFX et son mot de passe restent dans le dossier individuel `clients/<nom et code>/<date>`. Seul ce dossier individuel est remis au testeur ; il sélectionne `user.pfx` dans le portail. Aucun fichier serveur, aucune image et aucune stack ne change à cette étape.

L'option `-Offline` permet de préparer un certificat sans réseau ; elle n'active pas sa connexion. En cas de serveur indisponible, le PFX créé est conservé. Relancer ensuite `Register-StableDevelopmentCertificate.ps1 -ClientDirectory <dossier>` sans régénérer le certificat. Maintenir le référentiel `OrganisationService/data/acteurs-snapshot.json` à jour, ou fournir `-SnapshotPath` vers un export vérifié. Le compte est également revérifié à chaque connexion.

Le secret d'administration se trouve dans `.local/stable-authority/management.json`. L'API refuse les JWT métier ordinaires : elle exige `Authorization: Service <secret-d'administration>` et reste réservée à Development. Les opérations `GET` et `DELETE /bff/admin/development-certificates/{empreinteSHA256}` permettent de consulter ou révoquer un certificat enregistré. La révocation interdit une nouvelle connexion ; les JWT déjà émis restent valides jusqu'à expiration. Une réinscription identique est idempotente, mais ne réactive pas un certificat révoqué et ne change pas silencieusement son utilisateur.

Le registre contient uniquement des certificats publics, identifiants et états ; aucune clé privée ni mot de passe PFX. Il réside dans `/var/lib/trustservice/certificates.db`, dans le volume hôte `data`, et survit à la recréation du conteneur. Les anciennes associations JSON restent prises en charge. Sauvegarder la base, la configuration et le dossier administrateur avec des droits restreints ; faire une copie cohérente de la base lorsque le service est arrêté. Ce montage SQLite est prévu pour une seule instance de TrustService, pas pour plusieurs réplicas.

L'autorité est valable un an et les certificats utilisateurs 30 jours par défaut. Son renouvellement nécessite une opération administrative planifiée, pas une modification à chaque certificat. Les réglages HTTPS et JWT sont indépendants de cette autorité utilisateurs.

### Détails du parcours de connexion par fichier

Pour ajouter un lot de test signé par une autre CA sans remplacer les certificats existants, conserver `DevelopmentCertificate:RootCertificatePath` et ajouter le chemin du certificat CA public dans `DevelopmentCertificate:AdditionalRootCertificatePaths` (tableau, huit autorités au maximum au total). Ajouter les associations du nouveau lot dans `CertificateUsers:Bindings` sans retirer les anciennes. Monter chaque CA supplémentaire en lecture seule dans TrustService et recréer son conteneur après modification du JSON. Cette possibilité reste limitée aux parcours de développement. Avec le parcours PFX, la Gateway n'a pas besoin d'une nouvelle CA client TLS.

Le portail propose de choisir un fichier `.pfx` ou `.p12` et son mot de passe. Un worker local ouvre le PKCS#12 avec node-forge 1.4.5, vérifie son intégrité et la correspondance clé/certificat, puis importe la clé RSA dans WebCrypto comme clé non exportable. Il signe le texte exact du challenge avec RSA PKCS#1 v1.5 / SHA-256. Aucun PFX, mot de passe ou clé privée n'est envoyé au serveur ni conservé dans le stockage du portail. Le worker est détruit après utilisation ou expiration du délai ; JavaScript ne garantit pas l'effacement immédiat de toutes les copies mémoire.

Les deux routes HTTPS Gateway sont `POST /bff/auth/file-certificate/challenge` et `POST /bff/auth/file-certificate/login`. Elles délèguent aux routes existantes TrustService `/api/auth/challenge` et `/api/auth/login`. TrustService contrôle la CA de test, l'usage clientAuth, la signature, l'expiration et l'utilisation unique du challenge, puis résout l'utilisateur par empreinte et vérifie son compte et son acteur. La Gateway refuse les champs supplémentaires tels que PFX ou mot de passe et limite la taille de la preuve. Ce parcours reste réservé au développement ; il ne constitue pas la recette du parcours PKBox/Pknet2 réel.

Déployer les nouvelles images du portail, de la Gateway et de TrustService. Dans la stack Gateway, ajouter `GatewayCertificateLogin__RequestTlsClientCertificate: "false"` pour utiliser la sélection par fichier sans demande native de certificat TLS. La valeur par défaut reste `true` pour conserver le parcours TLS existant ; `false` désactive ce dernier et ne désactive pas HTTPS. Les nouveaux lots utilisateurs incluent déjà cette option dans leur configuration Gateway. Les montages et ports restent inchangés. La confiance HTTPS du serveur doit toujours être établie sur les postes ; seul le certificat utilisateur n'a plus besoin d'installation.

Choisir `clients/<Prénom Nom - Code utilisateur>/user.pfx`. Le mot de passe de test se trouve dans le `client.json` privé du même dossier ; distribuer ce dossier uniquement au testeur autorisé à utiliser ce compte. Aucun script d'installation des certificats utilisateurs n'est nécessaire pour ce parcours.

### Plusieurs certificats de test

Utiliser PowerShell 7. `scripts/Export-PartnerCertificateUsers.ps1 -SnapshotPath <référentiel.json>` extrait les utilisateurs et acteurs actifs dont le type est PARTENAIRE, à partir d'un export contenant `users` et `actors` avec un rattachement `actorId` explicite. Aucun rapprochement par nom n'est effectué. Le référentiel doit être à jour ; les comptes seront également revérifiés par les services à chaque connexion.

Exécuter ensuite `scripts/New-DevelopmentUserCertificates.ps1 -UsersPath .local/partner-certificate-users.json`. Le script crée un dossier `.local/users-<date>` protégé, sans modifier les configurations actives ni les magasins Windows. Les noms affichés des certificats contiennent le nom du compte et son code. Les certificats sont valides 30 jours et réservés aux tests. Ajouter `-PfxPassword <mot de passe>` pour donner le même mot de passe à tous les PFX du lot ; sans ce paramètre, chaque PFX reçoit un mot de passe aléatoire.

Le sous-dossier `server` contient uniquement la nouvelle CA publique et les configurations Gateway/TrustService avec les associations par empreinte. Copier ces trois fichiers vers `/opt/guot/trustservice`, conteneurs arrêtés, avec les permissions précédemment décrites, puis recréer les conteneurs Gateway et TrustService. Les clés JWT, certificats HTTPS et secrets de service existants sont conservés. Cette activation remplace la CA utilisateur de test précédente : les anciens certificats utilisateurs ne seront plus acceptés. La clé privée de CA n'est pas conservée : une nouvelle génération constitue un nouveau lot à activer.

Chaque sous-dossier `clients/<Prénom Nom - Code utilisateur>` contient un seul PFX, son manifeste privé et le script `Install-DevelopmentUserCertificate.ps1`. Les caractères interdits dans les noms de dossiers sont remplacés ; en cas de doublon, l'identifiant est ajouté. Le UserId reste dans le manifeste et dans les associations serveur. `scripts/Rename-DevelopmentUserCertificateFolders.ps1` renomme un ancien lot sans régénérer les certificats. Distribuer seulement le dossier du compte concerné ; pour un poste de recette autorisé à tester tous les comptes, installer les dossiers souhaités. Ne pas envoyer le dossier `server` aux utilisateurs. Ne rien publier de `.local` dans Git ni dans une image. Le manifeste contient le mot de passe PFX : protéger le dossier comme une clé privée.

L'installation est manuelle sur le PC de test, via `Install-DevelopmentUserCertificate.ps1` du dossier du compte. Le navigateur propose les certificats personnels installés. Il peut mémoriser le choix pour la connexion TLS : se déconnecter du portail ne garantit pas une nouvelle sélection ; fermer complètement le navigateur et le rouvrir pour changer de compte si nécessaire. Le portail ne peut pas forcer cette boîte de sélection native.

## Certificats et connexion de développement

## Avant production

Restent notamment : recette réelle PKBox/Pknet2, consentement documentaire, création de signatures, validation des profils avancés, audit durable, sessions et refresh tokens, révocation, stockage partagé des challenges, rotation des clés, TLS de bout en bout et validation dans chaque API métier.

Le projet n’est pas un serveur OAuth/OIDC complet. Les JWT déjà émis restent valides jusqu’à expiration en l’absence d’un mécanisme additionnel de révocation. Le SDK historique et ses environnements restent à valider avec le fournisseur.

Les deux dépendances signalées pendant la préparation ont été corrigées vers Microsoft.Bcl.Cryptography 10.0.16 et Microsoft.OpenApi 2.7.5, conformément aux avis [Cryptography](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) et [OpenApi](https://github.com/advisories/GHSA-v5pm-xwqc-g5wc). Le scan Snyk n’a pas pu être exécuté car Snyk Code n’est pas disponible dans l’organisation connectée.
