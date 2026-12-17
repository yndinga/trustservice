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

## Avant production

Restent notamment : recette réelle PKBox/Pknet2, consentement documentaire, création de signatures, validation des profils avancés, audit durable, sessions et refresh tokens, révocation, stockage partagé des challenges, rotation des clés, TLS de bout en bout et validation dans chaque API métier.

Le projet n’est pas un serveur OAuth/OIDC complet. Les JWT déjà émis restent valides jusqu’à expiration en l’absence d’un mécanisme additionnel de révocation. Le SDK historique et ses environnements restent à valider avec le fournisseur.

Les deux dépendances signalées pendant la préparation ont été corrigées vers Microsoft.Bcl.Cryptography 10.0.16 et Microsoft.OpenApi 2.7.5, conformément aux avis [Cryptography](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) et [OpenApi](https://github.com/advisories/GHSA-v5pm-xwqc-g5wc). Le scan Snyk n’a pas pu être exécuté car Snyk Code n’est pas disponible dans l’organisation connectée.
