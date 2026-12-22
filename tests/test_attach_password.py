from pathlib import Path
import subprocess
import unittest


class AttachPasswordTest(unittest.TestCase):
    def run_prompt(self, entry):
        script = (Path(__file__).resolve().parents[1] / 'attach-ui.sh').read_text()
        section = script[script.index('read_admin_password()'):script.index('read -r -p "Install panel')]
        return subprocess.run(['bash', '-c', '''
set -Eeuo pipefail
fail() { exit 1; }
mock_hash() { cat; }
bin=mock_hash
''' + section.replace('</dev/tty', '') + 'printf "RESULT=%s" "$hash"'],
                              text=True, input=entry, capture_output=True, timeout=4)

    def test_retry(self):
        for value in ('abcdefgh', 'абвгдежз', ' abcd\\e '):
            with self.subTest(value=value):
                r = self.run_prompt('\n1234567\nабвгдеж\nabcdefgh\nmismatch\n' + (value+'\n')*2)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stderr.count('Password too short'), 3)
                self.assertEqual(r.stderr.count('Passwords differ'), 1)
                self.assertTrue(r.stdout.endswith('RESULT='+value))

    def test_eof_stops(self):
        self.assertNotEqual(self.run_prompt('short\n').returncode, 0)
