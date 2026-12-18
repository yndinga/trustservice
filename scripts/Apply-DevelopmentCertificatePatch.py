"""Linux host helper: add a development CA and bindings without replacing existing ones."""
import argparse
import datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
import uuid

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--config', required=True, type=Path)
parser.add_argument('--patch', required=True, type=Path)
args = parser.parse_args()
original = args.config.read_bytes()
config = json.loads(original.decode('utf-8-sig'))
patch = json.loads(args.patch.read_text(encoding='utf-8-sig'))
development = config.get('DevelopmentCertificate', {})
if development.get('Enabled') is not True:
    raise SystemExit('Refus : la configuration ne permet pas les certificats de développement.')
if not isinstance(development.get('RootCertificatePath'), str) or not development['RootCertificatePath'].strip():
    raise SystemExit('Autorité principale absente ; la configuration existante doit être conservée.')
roots = development.get('AdditionalRootCertificatePaths', [])
incoming = patch.get('DevelopmentCertificate', {}).get('AdditionalRootCertificatePaths', [])
if not isinstance(roots, list) or not isinstance(incoming, list):
    raise SystemExit('Liste des autorités invalide.')
roots = list(roots)
for entry in incoming:
    if not isinstance(entry, str) or PurePosixPath(entry).parent != PurePosixPath('/run/trust'):
        raise SystemExit('Chemin CA inattendu : utiliser /run/trust/<fichier>.')
    if not (args.config.parent / PurePosixPath(entry).name).is_file():
        raise SystemExit('Copier le fichier CA dans le dossier serveur avant de modifier la configuration.')
    if entry not in roots:
        roots.append(entry)
if len(set([development.get('RootCertificatePath', '')] + roots)) > 8:
    raise SystemExit('Huit autorités de test au maximum.')
bindings = config.setdefault('CertificateUsers', {}).setdefault('Bindings', {})
additions = patch.get('CertificateUsers', {}).get('Bindings', {})
registry = patch.get('CertificateRegistry')
if not isinstance(bindings, dict) or not isinstance(additions, dict) or (not additions and registry is None):
    raise SystemExit('Associations utilisateurs invalides.')
if registry is not None:
    if not isinstance(registry, dict) or set(registry) != {'Enabled', 'DatabasePath', 'ManagementToken', 'AllowHttpInDevelopment'} or registry['Enabled'] is not True or registry['AllowHttpInDevelopment'] is not True:
        raise SystemExit('Configuration du registre de développement invalide.')
    if registry['DatabasePath'] != '/var/lib/trustservice/certificates.db' or not isinstance(registry['ManagementToken'], str) or not 32 <= len(registry['ManagementToken']) <= 256:
        raise SystemExit('Chemin de base ou secret de registre invalide.')
    if config.get('CertificateRegistry') and config['CertificateRegistry'] != registry:
        raise SystemExit('Le registre existe avec une autre configuration ; examiner les paramètres sans les remplacer automatiquement.')
    config['CertificateRegistry'] = registry
for fingerprint, binding in additions.items():
    if not re.fullmatch(r'[0-9A-Fa-f]{64}', fingerprint):
        raise SystemExit('Empreinte SHA256 invalide.')
    for field in ('UserId', 'ActorId', 'OrganisationId'):
        if uuid.UUID(binding[field]).int == 0:
            raise SystemExit('Identifiant utilisateur vide.')
    existing = next((key for key in bindings if key.upper() == fingerprint.upper()), None)
    if existing is not None and bindings[existing] != binding:
        raise SystemExit('Refus de remplacer une association existante différente.')
    if existing is None:
        bindings[fingerprint.upper()] = binding
development['AdditionalRootCertificatePaths'] = roots
config['DevelopmentCertificate'] = development
metadata = args.config.stat()
stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S-%f')
backup = args.config.with_name(args.config.name + '.backup-' + stamp)
descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, 'wb') as stream:
    stream.write(original)
temporary = None
try:
    with tempfile.NamedTemporaryFile(dir=args.config.parent, delete=False) as stream:
        temporary = Path(stream.name)
        os.fchmod(stream.fileno(), (metadata.st_mode & 0o600) or 0o600)
        os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
        stream.write((json.dumps(config, indent=2, ensure_ascii=False) + '\n').encode('utf-8'))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, args.config)
finally:
    if temporary is not None and temporary.exists():
        temporary.unlink()
print(f'Configuration mise à jour : {len(additions)} association(s) traitée(s) ; anciennes associations conservées.')
print('Recréer TrustService avec le montage CA supplémentaire et la nouvelle image. Sauvegarde :', backup)
