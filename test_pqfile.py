import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pqfile as p


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = [p.Identity.generate() for _ in range(3)]
        cls.message = os.urandom(8192)
        cls.box = p.encrypt(cls.message, cls.a, cls.b.public())

    def test_round_trip(self):
        for data in [b'', b'\x00', self.message, os.urandom(1024**2)]:
            box = p.encrypt(data, self.a, self.b.public())
            self.assertEqual(p.decrypt(box, self.b, self.a.public()), data)
            self.assertNotEqual(box, p.encrypt(data, self.a, self.b.public()))

    def test_wrong_sender(self):
        with self.assertRaises(p.InvalidSignature):
            p.decrypt(self.box, self.b, self.c.public())

    def test_wrong_recipient(self):
        with self.assertRaises(p.InvalidTag):
            p.decrypt(self.box, self.c, self.a.public())

    def test_resigning(self):
        body = self.box[:-p.SIG]
        with self.assertRaises(p.InvalidTag):
            p.decrypt(body + self.c.signing.sign(body), self.b, self.c.public())

    def test_tamper(self):
        for index in [0, 8, 40, p.HEADER-1, p.HEADER, -p.SIG-1, -1]:
            bad = bytearray(self.box)
            bad[index] ^= 1
            with self.assertRaises((ValueError, p.InvalidSignature)):
                p.decrypt(bytes(bad), self.b, self.a.public())
        for bad in [b'', self.box[:-1], self.box + b'x']:
            with self.assertRaises((ValueError, p.InvalidSignature)):
                p.decrypt(bad, self.b, self.a.public())

    def test_both_secrets_required(self):
        header = self.box[:p.HEADER]
        dh = self.b.dh.exchange(p.X25519PublicKey.from_public_bytes(header[8:40]))
        kem = self.b.kem.decapsulate(header[40:-12])
        for x, y in [(dh, bytes(32)), (bytes(32), kem)]:
            cipher = p.file_cipher(x, y, header, self.a.public(), self.b.public())
            with self.assertRaises(p.InvalidTag):
                cipher.decrypt(header[-12:], self.box[p.HEADER:-p.SIG], header)

    def test_wrong_password(self):
        with self.assertRaises(p.InvalidTag):
            p.Identity.unlock(self.a.lock(b'example'), b'wrong')

    def test_cli(self):
        def run(*args):
            with patch('sys.argv', ['pqfile', *map(str, args)]), patch(
                    'getpass.getpass', return_value='test passphrase'):
                p.main()
        with tempfile.TemporaryDirectory() as root:
            a, b, src, box, dst = [Path(root)/name for name in 'absxd']
            run('keygen', a)
            run('keygen', b)
            self.assertEqual((a/'private.key').stat().st_mode & 0o777, 0o600)
            src.write_bytes(self.message)
            run('encrypt', '--key', a/'private.key', '--to', b/'public.key', src, box)
            args = ['decrypt', '--key', b/'private.key', '--sender', a/'public.key', box, dst]
            good = box.read_bytes()
            box.write_bytes(good[:-1])
            with self.assertRaises(p.InvalidSignature):
                run(*args)
            self.assertFalse(dst.exists())
            box.write_bytes(good)
            run(*args)
            self.assertEqual(dst.read_bytes(), self.message)
            dst.write_bytes(b'keep')
            with self.assertRaises(FileExistsError):
                run(*args)
            self.assertEqual(dst.read_bytes(), b'keep')
