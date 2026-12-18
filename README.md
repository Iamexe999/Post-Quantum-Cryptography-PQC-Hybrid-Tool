# PQFile

PQFile encrypts a file for one recipient and verifies the sender's signature before decryption. It combines X25519 and ML-KEM-768 for key establishment, AES-256-GCM for file encryption, and ML-DSA-65 for signatures.

This experimental format has no independent security review or FIPS validation.

## Setup

Use Python 3.12, pip, and an interactive terminal. Extract the archive and open the directory containing `pqfile.py`. Choose a private folder on a local filesystem that supports hard links.

| Environment | How to run the commands below |
| --- | --- |
| Linux | Open a terminal in the project directory. |
| macOS | Open Terminal in the project directory. The demo uses the same commands as Linux. |
| Windows | Use Windows Subsystem for Linux (WSL). Extract the project inside your WSL home directory and run the commands in the WSL terminal. |
| Other systems | Use a POSIX-compatible environment with hard links and owner-only file permissions. |

The test suite was run on Linux with Python 3.12 and `cryptography` 50.0.0. Native Windows is unsupported in this version. The output writer removes an open temporary file, which can fail on Windows, and the tests check POSIX permissions.

### Install and test

Run each line separately. If your Python 3.12 launcher is named `python`, use it in the first command. The examples call the virtual environment's interpreter directly, so shell activation is optional.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest -v
```

All eight tests should pass. The installed cryptography library must support both ML-KEM and ML-DSA.

## Local demo

### 1. Create two identities

Choose a different strong passphrase of at least 12 characters for each identity. Use new directory names. Each directory will contain a shareable `public.key` and a passphrase-protected `private.key`.

```sh
.venv/bin/python pqfile.py keygen alice
.venv/bin/python pqfile.py keygen bob
.venv/bin/python pqfile.py fingerprint alice/public.key
.venv/bin/python pqfile.py fingerprint bob/public.key
```

### 2. Encrypt as Alice

Use the included README as the sample file. Enter Alice's passphrase when prompted. PQFile leaves the original intact and refuses to overwrite existing outputs.

```sh
.venv/bin/python pqfile.py encrypt --key alice/private.key --to bob/public.key README.md message.pqf
```

### 3. Decrypt as Bob and compare the files

Enter Bob's passphrase. The comparison prints `Exact match` if the recovered bytes equal the original.

```sh
.venv/bin/python pqfile.py decrypt --key bob/private.key --sender alice/public.key message.pqf restored.md
.venv/bin/python -c "import filecmp; print('Exact match' if filecmp.cmp('README.md', 'restored.md', shallow=False) else 'Files differ')"
```

## Exchanging files

Generate each identity on its owner's machine. Exchange only public.key files and confirm their full SHA-256 fingerprints over an authenticated channel before trusting them. Alice needs Bob's public key and Bob needs Alice's public key. Send the .pqf file to Bob. For personal storage use your own identity on both sides. Keep secure backups of both public keys and your private key and passphrase. There is no recovery service.

## Version 1 format

All offsets are implicit and sizes are in bytes. Each magic value is eight ASCII bytes.

* PQFPUB01 precedes raw X25519 (32), ML-KEM-768 (1184) and ML-DSA-65 (1952) public keys.
* PQFSEC01 precedes a random salt (16), nonce (12) and AES-256-GCM ciphertext with tag (144). The first 36 bytes are associated data. The plaintext holds X25519 private bytes (32), an ML-KEM seed (64) and an ML-DSA seed (32). Scrypt derives the wrapping key from the UTF-8 passphrase with N=131072, r=8 and p=1.
* PQFDAT01 precedes a fresh ephemeral X25519 public key (32), ML-KEM encapsulation (1088) and random nonce (12). This entire header is AES-GCM associated data. HKDF-SHA384 derives 32 bytes from the concatenated X25519 and ML-KEM shared secrets with default salt. Its info field concatenates ASCII pqfile/v1/key, the header, sender public bundle and recipient public bundle in that order.
* The header is followed by AES-256-GCM ciphertext, its tag (16) and an ML-DSA-65 signature (3309) covering the header, ciphertext and tag. Verification uses the supplied sender key before decapsulation. The output is written only after both authentication checks pass.

## Limits

Plaintext is limited to 64 MiB. Allow several hundred MiB of free memory for buffers and scrypt. Use a trusted local directory with hard-link support. Outputs use owner-only permissions. Abrupt termination can leave a temporary file. Python does not guarantee memory erasure.

File size is visible and anyone with the sender public key can verify the signature. There is no replay protection or forward secrecy against later compromise of the recipient private bundle. A single passphrase protects all private components. The signature is post-quantum only. The hybrid construction applies to key establishment.

Standards [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specify the post-quantum primitives. The envelope and combiner are project-specific.
