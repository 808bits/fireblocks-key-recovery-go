# Test fixtures

Every key and passphrase in this directory is test material and protects
nothing.

## Backups from upstream

Copied unchanged from `test/` in
[fireblocks-key-recovery-tool](https://github.com/fireblocks/fireblocks-key-recovery-tool)
(MIT license, Copyright (c) 2018-2019 Fireblocks Ltd., see [LICENSE](LICENSE)).

| Backup | Recovery key | Mobile passphrase | Key passphrase |
|---|---|---|---|
| `backup.zip` | `priv.pem` | `Thefireblocks1!` | |
| `backup_new.zip` | `priv2.pem` | `Thefireblocks1!` | |
| `backup_old_format.zip` | `priv.pem` | `Thefireblocks1!` | |
| `backup_cmp.zip` | `priv.pem` | `Fireblocks1!` | |
| `backup_with_one_custom_chaincode.zip` | `priv2.pem` | `Thefireblocks1!` | |
| `backup_with_two_custom_chaincode.zip` | `priv2.pem` | `Thefireblocks1!` | |
| `json_share.zip` | `priv.pem` | `Fireblocks1!` | |
| `backup_with_master_key.zip` | `priv_ncw.pem` | `2#0Iw0Qov@&QP09p` | `SECRET` |

## Encrypted PKCS#8 keys

`pkcs8/` holds `priv2.pem` encrypted with the passphrase `Pkcs8Key1!` by
OpenSSL 3.0.13. Each file was made with
`openssl pkcs8 -topk8 -in priv2.pem -out pkcs8/FILE` and these options:

| File | Options |
|---|---|
| `aes256-sha256.pem` | none, this is OpenSSL's default |
| `aes128-sha224.pem` | `-v2 aes-128-cbc -v2prf hmacWithSHA224` |
| `aes192-sha384.pem` | `-v2 aes-192-cbc -v2prf hmacWithSHA384` |
| `aes256-sha512.pem` | `-v2 aes-256-cbc -v2prf hmacWithSHA512` |
| `des3-sha1.pem` | `-v2 des3 -v2prf hmacWithSHA1` |
| `scrypt.pem` | `-scrypt`, which the tool does not support and has to report |

## Mobile RSA key

`backup_mobile_rsa.zip` is `backup_new.zip` with its two mobile shares
decrypted with the passphrase `Thefireblocks1!` and encrypted again with the
mobile RSA key `mobile_priv_enc.pem` (RSA-OAEP with SHA-256). All other
entries are unchanged, so it recovers the same keys as `backup_new.zip`.
`mobile_priv_enc.pem` is a 2048-bit key made with
`openssl genrsa -traditional -aes256`. Its passphrase is `MobileKey1!`.
