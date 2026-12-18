import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'claude_settings_audit.py'
spec = importlib.util.spec_from_file_location('audit', SCRIPT)
audit = importlib.util.module_from_spec(spec)
sys.modules['audit'] = audit
spec.loader.exec_module(audit)


class DetectionTests(unittest.TestCase):
    def test_inline_passwords_and_tokens(self):
        samples = [
            'Bash(PGPASSWORD=hello psql -h db.example)',
            'Bash(PGPASSWORD=${DB_PASSWORD:-plaintext_password} psql)',
            'Bash(sshpass -p "short and simple" ssh root@host)',
            'Bash(mysql -pexamplepass -h db.example)',
            'Bash(curl -H "Authorization: Bearer abcdef" https://example.test)',
            'Bash(curl --token hello https://example.test)',
            'Bash(psql postgres://admin:hello@db.example/app)',
            'Bash(curl -u admin:hello https://example.test)',
            'Bash(export AWS_SECRET_ACCESS_KEY=hello)',
            'Bash(curl "https://example.test/?api_key=hello")',
            'Bash(echo \'{"password": "hello"}\')',
            'Bash(echo ghp_abcdefghijklmnopqrstuvwxyz0123456789)',
            'Bash(echo eyJabcdefgh.abcdefghi.abcdefghijk)',
            '-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----',
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertTrue(audit.secret_reasons(sample))

    def test_reference_not_literal(self):
        for sample in [
            'Bash(PGPASSWORD="$DB_PASSWORD" psql)',
            'Bash(curl --token ${API_TOKEN} https://example.test)',
            'Bash(curl -H "Authorization: Bearer $API_TOKEN" https://example.test)',
            'Bash(sshpass -p "$SSH_PASSWORD" ssh host)',
            'Bash(npm test:*)', 'Read(./.env)', 'WebFetch(domain:example.test)',
        ]:
            with self.subTest(sample=sample):
                self.assertFalse(audit.secret_reasons(sample))

    def test_recursive_fields_and_legitimate_settings(self):
        data = {'model': 'sonnet', 'env': {'API_TOKEN': 'hello', 'OTHER_TOKEN': '$TOKEN'},
                'permissions': {'allow': ['Bash(npm test:*)', 'Read(./.env)', 'unstructured text', 123],
                                'deny': ['Read(./.env)']},
                'hooks': {'PreToolUse': [{'hooks': [{'type': 'command', 'command': 'echo hello'}]}]}}
        findings = audit.inspect_settings(data)
        by_path = {f.path: f for f in findings}
        self.assertEqual(by_path[('env', 'API_TOKEN')].level, 'SECRET')
        self.assertEqual(by_path[('model',)].level, 'INFO')
        self.assertNotIn(('permissions', 'allow', 0), by_path)
        self.assertNotIn(('permissions', 'allow', 1), by_path)
        self.assertNotIn(('permissions', 'deny', 0), by_path)
        self.assertEqual(by_path[('permissions', 'allow', 2)].level, 'REVIEW')
        self.assertEqual(by_path[('permissions', 'allow', 3)].level, 'REVIEW')
        self.assertFalse(any(f.path[-1] == 'command' for f in findings))
        self.assertFalse(any(f.level == 'INFO' for f in audit.inspect_settings(data, False)))

    def test_malformed_permission_list(self):
        findings = audit.inspect_settings({'permissions': {'allow': 'Bash(ls)'}})
        self.assertEqual(findings[0].level, 'REVIEW')

    def test_secret_in_hook_and_helper(self):
        data = {'apiKeyHelper': 'echo sk-ant-' + 'a' * 30,
                'hooks': {'Event': [{'command': 'PGPASSWORD=hello psql'}]}}
        self.assertEqual(len(audit.inspect_settings(data, False)), 2)


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.file = self.root / 'project' / '.claude' / 'settings.local.json'
        self.file.parent.mkdir(parents=True)
        self.data = {'permissions': {'allow': ['Bash(PGPASSWORD=hello psql)', 'Bash(ls)', 'Bash(mysql -pabc)']},
                     'env': {'API_TOKEN': 'test-secret'}}
        self.file.write_text(json.dumps(self.data), encoding='utf-8')

    def tearDown(self):
        self.tmp.cleanup()

    def test_recursive_hidden_and_deduplicate(self):
        shared = self.file.with_name('settings.json')
        shared.write_text('{}')
        errors = []
        files = list(audit.discover([self.root, self.file], False, lambda *x: errors.append(x)))
        self.assertEqual(files, [self.file])
        self.assertFalse(errors)
        self.assertEqual(set(audit.discover([self.root], True, lambda *x: None)), {self.file, shared})

    def test_symlink_and_hardlink_refused(self):
        link = self.root / 'linked'
        link.symlink_to(self.file.parent, target_is_directory=True)
        with self.assertRaises(audit.AuditError):
            audit.load(link / self.file.name)
        hard = self.file.with_name('hard.json')
        os.link(self.file, hard)
        with self.assertRaises(audit.AuditError):
            audit.load(self.file)

    def test_invalid_duplicate_nonobject_json(self):
        for bad in ['{bad', '{"a": 1, "a": 2}', '[1,2]', '{"a": NaN}']:
            self.file.write_text(bad)
            with self.assertRaises(audit.AuditError):
                audit.load(self.file)

    def test_atomic_edit_delete_preserves_other_values(self):
        document, fingerprint = audit.load(self.file)
        result = audit.apply_changes(document, [
            (('permissions', 'allow', 0), 'delete', None),
            (('permissions', 'allow', 2), 'delete', None),
            (('env', 'API_TOKEN'), 'edit', '$API_TOKEN'),
        ])
        self.assertEqual(result['permissions']['allow'], ['Bash(ls)'])
        self.assertEqual(document, self.data)
        audit.save(self.file, result, fingerprint)
        self.assertEqual(json.loads(self.file.read_text()), result)
        self.assertEqual(list(self.file.parent.glob('.claude-audit-*')), [])
        self.assertEqual(list(self.root.rglob('*.bak')), [])
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)

    def test_concurrent_modification_refused(self):
        document, fingerprint = audit.load(self.file)
        self.file.write_text('{"model":"changed"}')
        with self.assertRaises(audit.AuditError):
            audit.save(self.file, {}, fingerprint)
        self.assertEqual(json.loads(self.file.read_text()), {'model': 'changed'})

    def test_explicit_backup(self):
        document, fingerprint = audit.load(self.file)
        original = self.file.read_bytes()
        backup = self.root / 'private-backups'
        with contextlib.redirect_stdout(io.StringIO()):
            audit.save(self.file, {}, fingerprint, backup)
        copies = list(backup.glob('*.bak'))
        self.assertEqual(len(copies), 1)
        self.assertEqual(copies[0].read_bytes(), original)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(copies[0].stat().st_mode), 0o600)

    def test_scan_only_no_leak_no_changes(self):
        original = self.file.read_bytes()
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            result = audit.main(['--root', str(self.root), '--scan-only'])
        self.assertEqual(result, 1)
        self.assertNotIn('hello', captured.getvalue())
        self.assertNotIn('test-secret', captured.getvalue())
        self.assertEqual(self.file.read_bytes(), original)

    def test_interactive_delete_confirmed_twice(self):
        self.file.write_text('{"env":{"API_TOKEN":"test-secret"},"model":"sonnet"}')
        document, fingerprint = audit.load(self.file)
        findings = audit.inspect_settings(document, False)
        with patch('builtins.input', side_effect=['d', 'DELETE', 'SAVE']), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(audit.review(self.file, document, findings, fingerprint, None))
        self.assertEqual(json.loads(self.file.read_text()), {'env': {}, 'model': 'sonnet'})

    def test_interactive_edit(self):
        document, fingerprint = audit.load(self.file)
        findings = audit.inspect_settings(document, False)
        inputs = ['e', 'EDIT', '', '', 'SAVE']
        with patch('builtins.input', side_effect=inputs), patch('getpass.getpass', return_value='Bash(psql --version)'), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(audit.review(self.file, document, findings, fingerprint, None))
        self.assertEqual(json.loads(self.file.read_text())['permissions']['allow'][0], 'Bash(psql --version)')

    def test_final_cancel_no_changes(self):
        document, fingerprint = audit.load(self.file)
        original = self.file.read_bytes()
        findings = audit.inspect_settings(document, False)
        with patch('builtins.input', side_effect=['d', 'DELETE', '', '', 'no']), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(audit.review(self.file, document, findings, fingerprint, None))
        self.assertEqual(self.file.read_bytes(), original)

    def test_discovery_error_exit_2(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(audit.main(['--root', str(self.root / 'missing'), '--scan-only']), 2)

    def test_control_characters_escaped(self):
        self.assertNotIn('\x1b', audit.display('\x1b[2J'))


if __name__ == '__main__':
    unittest.main()
