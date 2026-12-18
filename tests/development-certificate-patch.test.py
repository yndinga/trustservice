import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'Apply-DevelopmentCertificatePatch.py'
BINDING = {'UserId': '11111111-1111-4111-8111-111111111111',
           'ActorId': '22222222-2222-4222-8222-222222222222',
           'OrganisationId': '33333333-3333-4333-8333-333333333333'}


class DevelopmentPatchChecks(unittest.TestCase):
    def apply(self, config, changes):
        with patch.object(sys, 'argv', [str(SCRIPT), '--config', str(config), '--patch', str(changes)]), \
             patch.object(os, 'fchmod', create=True), patch.object(os, 'fchown', create=True), \
             contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(str(SCRIPT), run_name='__main__')

    def test_preserves_existing_users_roots_and_secrets_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            config = folder / 'config.json'
            changes = folder / 'patch.json'
            (folder / 'extra.cer').write_bytes(b'public-root-fixture')
            original = {'DevelopmentCertificate': {'Enabled': True, 'RootCertificatePath': '/run/trust/original.cer'},
                        'CertificateUsers': {'Bindings': {'A' * 64: BINDING}},
                        'Jwt': {'PrivateKeyPath': '/run/trust/jwt-private.pem'}, 'GatewayMtls': {'ServiceSecret': 'unchanged-fixture'}}
            addition = {'DevelopmentCertificate': {'AdditionalRootCertificatePaths': ['/run/trust/extra.cer']},
                        'CertificateUsers': {'Bindings': {'B' * 64: BINDING}}}
            config.write_text(json.dumps(original), encoding='utf-8')
            changes.write_text(json.dumps(addition), encoding='utf-8')
            self.apply(config, changes)
            result = json.loads(config.read_text(encoding='utf-8'))
            self.assertEqual(result['Jwt'], original['Jwt'])
            self.assertEqual(result['GatewayMtls'], original['GatewayMtls'])
            self.assertEqual(result['CertificateUsers']['Bindings']['A' * 64], BINDING)
            self.assertEqual(len(result['CertificateUsers']['Bindings']), 2)
            self.assertEqual(result['DevelopmentCertificate']['RootCertificatePath'], '/run/trust/original.cer')
            self.apply(config, changes)
            self.assertEqual(json.loads(config.read_text(encoding='utf-8')), result)
            self.assertTrue(list(folder.glob('config.json.backup-*')))

    def test_missing_ca_file_leaves_configuration_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            config = folder / 'config.json'
            changes = folder / 'patch.json'
            content = json.dumps({'DevelopmentCertificate': {'Enabled': True, 'RootCertificatePath': '/run/trust/original.cer'}})
            config.write_text(content, encoding='utf-8')
            changes.write_text(json.dumps({'DevelopmentCertificate': {'AdditionalRootCertificatePaths': ['/run/trust/missing.cer']}}), encoding='utf-8')
            with self.assertRaises(SystemExit):
                self.apply(config, changes)
            self.assertEqual(config.read_text(encoding='utf-8'), content)

    def test_stable_registry_setup_preserves_bindings_and_refuses_secret_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            config = folder / 'config.json'
            changes = folder / 'patch.json'
            (folder / 'stable-development-ca.cer').write_bytes(b'public-ca-fixture')
            initial = {'DevelopmentCertificate': {'Enabled': True, 'RootCertificatePath': '/run/trust/old.cer'},
                       'CertificateUsers': {'Bindings': {'A' * 64: BINDING}}, 'Jwt': {'PrivateKeyPath': '/run/trust/existing.pem'}}
            registry = {'Enabled': True, 'DatabasePath': '/var/lib/trustservice/certificates.db',
                        'ManagementToken': 'T' * 48, 'AllowHttpInDevelopment': True}
            change = {'DevelopmentCertificate': {'AdditionalRootCertificatePaths': ['/run/trust/stable-development-ca.cer']},
                      'CertificateRegistry': registry}
            config.write_text(json.dumps(initial), encoding='utf-8')
            changes.write_text(json.dumps(change), encoding='utf-8')
            self.apply(config, changes)
            actual = json.loads(config.read_text(encoding='utf-8'))
            self.assertEqual(actual['CertificateUsers'], initial['CertificateUsers'])
            self.assertEqual(actual['Jwt'], initial['Jwt'])
            self.assertEqual(actual['CertificateRegistry'], registry)
            saved = config.read_bytes()
            change['CertificateRegistry']['ManagementToken'] = 'Z' * 48
            changes.write_text(json.dumps(change), encoding='utf-8')
            with self.assertRaises(SystemExit):
                self.apply(config, changes)
            self.assertEqual(config.read_bytes(), saved)


if __name__ == '__main__':
    unittest.main()
