# Security Policy

SafeVault ("Сейф") is a small local desktop tool (Python + Tkinter) that encrypts files and text notes
with a master password. It has no network code. This document describes what the code in `sejf.py`
actually does, and what it does not do.

## What SafeVault protects, and how

- **Cipher:** AES-256-GCM (`cryptography` library, `AESGCM`). GCM provides confidentiality and integrity:
  a wrong password or modified ciphertext fails with an authentication error instead of producing garbage.
- **Key derivation:** scrypt (`cryptography` library) with `N = 2^17`, `r = 8`, `p = 1`, a 32-byte key and a random
  16-byte salt per encryption. The password is encoded as UTF-8 and is not stored anywhere.
- **Nonce:** a random 12-byte nonce per encryption (`secrets.token_bytes`). Because the salt is also fresh each
  time, every encryption uses a different key.
- **File format:** `SEJF1\0` (6-byte magic) + salt + nonce + AES-GCM ciphertext (which includes the 16-byte tag).
  The original file name is placed inside the encrypted payload, so it is not visible in the `.sejf` file
  (the `.sejf` file name itself is original name + `.sejf`, which is visible on disk).
- **Notes:** the same format, base64-encoded into a string you can copy and store anywhere.

## Threat model: what it does NOT protect against

- **Malware or an attacker on your PC.** Keyloggers, screen capture, memory inspection, or a compromised
  OS can read your password and plaintext. The password and decrypted data live in ordinary process memory
  and are not wiped after use.
- **A weak master password.** scrypt slows down guessing but cannot save a short or common password.
  If an attacker gets a `.sejf` file, they can try passwords offline. Use a long, unique passphrase.
- **A lost password.** There is no recovery mechanism. Without the password the data cannot be restored.
- **Plaintext left on disk.** Decryption writes the plaintext file to disk. The optional "delete the original
  after encryption" uses a plain `os.remove`: it is not a secure wipe, and the data may be recoverable from
  the disk, from backups, or from SSD/filesystem remnants.
- **Metadata.** File size (approximately), modification time of the `.sejf` file and the fact that it is
  a SafeVault file (the magic bytes) are not hidden. There is no padding.
- **Unauthenticated header.** The magic, salt and nonce are not passed as AAD; tampering with them makes
  decryption fail, but this is a design simplification, not an additional guarantee.
- **Malicious `.sejf` files made by someone who knows your password** can still hold any content. The stored
  file name, though, is treated as untrusted: only its last component is used (no `..`, drive or absolute
  path, no Windows device name; characters Windows cannot use are replaced, length is capped), so a decrypted
  file is always written next to the `.sejf` file, and an existing file is never overwritten.
- **No independent audit.** The project is a personal tool and has not been audited. Do not rely on it as
  the only protection for high-value secrets.

## Supported versions

There are no tagged releases yet. Only the latest commit on the default branch (`master`) is supported;
fixes are made there.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub private vulnerability reporting:
open the [Security tab](https://github.com/Vobank/SafeVault/security) of this repository and choose
"Report a vulnerability". Reports are handled on a best-effort basis by the maintainer.
