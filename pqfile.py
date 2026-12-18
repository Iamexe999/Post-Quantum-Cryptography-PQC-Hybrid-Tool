"""Signed hybrid file encryption for Linux. See README.md for the format."""
import argparse
import getpass
import hashlib
import os
import sys
import tempfile
import warnings
from pathlib import Path
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PUB, SEC, FILE = b'PQFPUB01', b'PQFSEC01', b'PQFDAT01'
LIMIT = 64 * 1024**2
HEADER = 8 + 32 + 1088 + 12
SIG = 3309
OVERHEAD = HEADER + 16 + SIG


class Public(NamedTuple):
    dh: X25519PublicKey
    kem: MLKEM768PublicKey
    signing: MLDSA65PublicKey

    def encode(self):
        return PUB + b''.join(k.public_bytes_raw() for k in self)

    @classmethod
    def parse(cls, data):
        if len(data) != 3176 or not data.startswith(PUB):
            raise ValueError("Invalid public key")
        return cls(X25519PublicKey.from_public_bytes(data[8:40]),
                   MLKEM768PublicKey.from_public_bytes(data[40:1224]),
                   MLDSA65PublicKey.from_public_bytes(data[1224:]))


def wrapping_key(password, salt):
    return AESGCM(Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password))


class Identity(NamedTuple):
    dh: X25519PrivateKey
    kem: MLKEM768PrivateKey
    signing: MLDSA65PrivateKey

    @classmethod
    def generate(cls):
        return cls(X25519PrivateKey.generate(), MLKEM768PrivateKey.generate(),
                   MLDSA65PrivateKey.generate())

    def public(self):
        return Public(*(k.public_key() for k in self))

    def lock(self, password):
        salt, nonce = os.urandom(16), os.urandom(12)
        header = SEC + salt + nonce
        raw = b''.join(k.private_bytes_raw() for k in self)
        return header + wrapping_key(password, salt).encrypt(nonce, raw, header)

    @classmethod
    def unlock(cls, data, password):
        if len(data) != 180 or not data.startswith(SEC):
            raise ValueError("Invalid private key")
        raw = wrapping_key(password, data[8:24]).decrypt(data[24:36], data[36:], data[:36])
        return cls(X25519PrivateKey.from_private_bytes(raw[:32]),
                   MLKEM768PrivateKey.from_seed_bytes(raw[32:96]),
                   MLDSA65PrivateKey.from_seed_bytes(raw[96:]))


def file_cipher(dh_secret, kem_secret, header, sender, recipient):
    # All fields have fixed lengths. Bind both identities to prevent re-signing.
    context = b'pqfile/v1/key' + header + sender.encode() + recipient.encode()
    key = HKDF(algorithm=hashes.SHA384(), length=32, salt=None,
               info=context).derive(dh_secret + kem_secret)
    return AESGCM(key)


def encrypt(data, sender, recipient):
    if len(data) > LIMIT:
        raise ValueError("Input exceeds 64 MiB")
    ephemeral = X25519PrivateKey.generate()
    kem_secret, capsule = recipient.kem.encapsulate()
    nonce = os.urandom(12)
    header = FILE + ephemeral.public_key().public_bytes_raw() + capsule + nonce
    cipher = file_cipher(ephemeral.exchange(recipient.dh), kem_secret, header,
                         sender.public(), recipient)
    body = header + cipher.encrypt(nonce, data, header)
    return body + sender.signing.sign(body)


def decrypt(data, recipient, sender):
    if not OVERHEAD <= len(data) <= LIMIT + OVERHEAD or not data.startswith(FILE):
        raise ValueError("Invalid envelope")
    body, signature = data[:-SIG], data[-SIG:]
    sender.signing.verify(signature, body)
    header = body[:HEADER]
    ephemeral = X25519PublicKey.from_public_bytes(header[8:40])
    cipher = file_cipher(recipient.dh.exchange(ephemeral),
                         recipient.kem.decapsulate(header[40:-12]),
                         header, sender, recipient.public())
    return cipher.decrypt(header[-12:], body[HEADER:], header)


def read(path, limit):
    with path.open('rb') as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds the {limit} byte limit")
    return data


def publish(path, data):
    # Link a complete, owner-only file into place without replacing an existing name.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, path)
        finally:
            os.unlink(temp.name)


def prompt(confirm=False):
    warnings.simplefilter("error", getpass.GetPassWarning)
    password = getpass.getpass('Private key passphrase: ')
    if confirm:
        if len(password) < 12:
            raise ValueError("Use at least 12 characters")
        if password != getpass.getpass('Confirm passphrase: '):
            raise ValueError("Passphrases differ")
    return password.encode('utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('keygen', help='create a new identity directory').add_argument('directory', type=Path)
    commands.add_parser('fingerprint', help='show SHA-256 of a public key').add_argument('public', type=Path)
    for action, peer in [('encrypt', 'to'), ('decrypt', 'sender')]:
        cmd = commands.add_parser(action, help=f'{action} one file')
        cmd.add_argument('--key', required=True, type=Path, help='your private key')
        cmd.add_argument('--' + peer, dest='peer', required=True, type=Path, help='peer public key')
        cmd.add_argument('source', type=Path)
        cmd.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.command == 'keygen':
        identity = Identity.generate()
        locked = identity.lock(prompt(True))
        args.directory.mkdir(mode=0o700)
        publish(args.directory / 'private.key', locked)
        publish(args.directory / 'public.key', identity.public().encode())
    elif args.command == 'fingerprint':
        key = Public.parse(read(args.public, 3176))
        print(hashlib.sha256(key.encode()).hexdigest())
    else:
        peer = Public.parse(read(args.peer, 3176))
        sealing = args.command == 'encrypt'
        data = read(args.source, LIMIT if sealing else LIMIT + OVERHEAD)
        me = Identity.unlock(read(args.key, 180), prompt())
        result = (encrypt if sealing else decrypt)(data, me, peer)
        publish(args.output, result)


if __name__ == '__main__':
    try:
        main()
    except (InvalidSignature, InvalidTag):
        sys.exit('Authentication failed. Check passphrase, keys and file integrity.')
    except (OSError, ValueError, UnsupportedAlgorithm) as error:
        sys.exit(f'pqfile: {error}')
    except getpass.GetPassWarning:
        sys.exit("Use an interactive terminal with hidden password input.")
    except (EOFError, KeyboardInterrupt):
        sys.exit('Cancelled')
