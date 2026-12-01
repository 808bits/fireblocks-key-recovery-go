# fireblocks-key-recovery-go

`fb_recover_keys` checks that a Fireblocks workspace key backup can really be
recovered. It rebuilds the keys in memory from the backup ZIP, compares them
with the public keys stored in the backup, prints the extended public keys,
and signs a message with a Bitcoin and a Solana key derived from them. It
never prints or stores a private key.

It is a Go port of `fb_recover_keys.py` from Fireblocks'
[fireblocks-key-recovery-tool](https://github.com/fireblocks/fireblocks-key-recovery-tool).

## Why this exists

The only way to know that a key backup works is to run a recovery, and a
recovery drill should not expose the keys it is testing. The upstream tool
either prints the extended public keys, which shows that the shares fit
together, or reveals the private keys. Signing a message sits in between: it
proves control of real addresses and reveals nothing.

A drill runs on an offline machine in front of several people, and each of
them should be able to check what is being run. Upstream is a Python program
with about 80 pinned packages and no released binary, so every offline machine
gets an environment of its own. This tool is about 1,400 lines of Go with four
small dependencies. It builds into one static binary, and anyone can rebuild a
release from source and get the same bytes.

The background is in the article
[A reproducible Fireblocks recovery check that leaves a signed proof](https://808bits.com/articles/fireblocks-key-recovery-go-reproducible-build/):
what the signature proves, and what a single-file build of the Python tool
packs on five different build machines.

## Usage

```
fb_recover_keys [--mobile_key MOBILE_KEY] backup key
```

`backup` is the backup ZIP and `key` the RSA recovery private key. The tool
asks for the owner's mobile recovery passphrase (or, with `--mobile_key`, uses
that RSA key for the mobile shares), for the passphrase of an encrypted key
file, and for the message to sign. Passphrases are read without echo. Prompts
go to stderr and results to stdout.

With the test backup in this repository (passphrase `Thefireblocks1!`):

```
$ ./fb_recover_keys testdata/backup_new.zip testdata/priv2.pem
Please enter mobile recovery passphrase:
Message to sign [Signed during a key recovery ceremony on 2026-12-01]: Key recovery drill, 2026-12-01

MPC_EdDSA_ED25519 extended public key (Fireblocks format) - Key Set 1:
fpub8sZZXw2wbqVpURAAA9cCBpv2256rejFtCayHuRAzcYN1qciBxMVmB6UgiDAQTUZh5EP9JZciPQPjKAHyqPYHELqEHWkvo1sxreEJgLyfCJj	Verified!
Derivation Path: m/44/501/0/0/0
Solana Address: Es8cMivoZYEsCfKBYvZEkgeyYN3saNpzfkoagUBCLy5p
Message Signature: 62rGukYhatiF4hdMpYchqg9tCrteoDJMNR4GjATpq5XKga6wPEhCPJisc6MmxJZzpyGn2D6FqiAG5MwBfjJ8hE7G

MPC_ECDSA_SECP256K1 XPUB - Key Set 1:
xpub661MyMwAqRbcFUTqYcrDh3pBvXu1uQeJZR9rizkNCiWZnddTAgnz7UMejwX7u4xLmh2JMTtL7DdZmBWGUKa7v836UarassQ3DVFATMzRycV	Verified!
Derivation Path: m/44/0/0/0/0
Bitcoin Address: bc1q9dttlwuva9xrvsz98tk8x7c6u9snf25yxs6t6s
Message Signature: H2iRzlFyMdCuLoppB03G/20wHTQpqVMl/oJtxmHdFVsBRTkN7WWvXaYzVmZ11W/TcidmI0/CxiF6Of4Q7Ff4z6U=
```

Signatures are deterministic, so the same backup and message always give
exactly this output, and two runs of a drill can be compared line by line.

Pressing Enter signs the default message, which carries the UTC date from the
system clock. Offline machines often have a wrong clock, so check it, or type
your own message. A recent block hash in it proves that the signature is not
older than that block. The message must be valid UTF-8, at most 65515 bytes.

The exit status is 0 when every key matched its public key and signed, 1 on
any failure (including a key that does not match, while the others are still
printed), and 2 for a mistake on the command line.

Key files are PEM, PKCS#1 or PKCS#8. Encrypted keys are read in the legacy
OpenSSL form that the Fireblocks key generator writes, and as the encrypted
PKCS#8 that OpenSSL 3 writes (PBES2 with PBKDF2 and AES or 3DES).

## Checking the signatures

Anyone can check the result from the address, the message and the signature.

**Bitcoin.** The address is the P2WPKH address of the key at `m/44/0/0/0/0`.
The signature is in the Bitcoin signed message format with the header of a
compressed key (first byte 31 to 34), which is what Electrum produces for a
segwit address. Electrum (Tools, Sign/verify message) and Sparrow verify it.
Bitcoin Core's `verifymessage` only accepts legacy P2PKH addresses.

**Solana.** The address is the ed25519 key at `m/44/501/0/0/0`, derived the
Fireblocks way. The signature covers a version 0 off-chain message: the bytes
`\xffsolana offchain`, a zero version byte, a format byte (0 for printable
ASCII, 1 for other UTF-8, 2 above 1212 bytes), the length as two little-endian
bytes, and the message. The Solana CLI checks it with
`solana verify-offchain-signature "MESSAGE" SIGNATURE --signer ADDRESS`.

## Build

`make` needs Go and make, builds `fb_recover_keys` and prints its sha256. The
binary is the same for everyone who builds the same commit:

- The Go version is pinned in `go.mod` and the dependencies by hash in
  `go.sum`. Go downloads the pinned toolchain if needed and checks it against
  its checksum database, and the build fails if a module does not match its
  hash.
- The target is always 64-bit x86 Linux with cgo off, cross-compiled on other
  hosts, so the result is one static binary that uses no system libraries.
- `-trimpath`, `-buildvcs=false` and `-buildid=` keep build paths and git state
  out of it, and the Makefile ignores `GOFLAGS` and `go env -w` settings.

CI builds every push to master and every pull request on an x86-64 and an
arm64 runner and fails if the two binaries differ. A `v*` tag also publishes
the binary as a GitHub release. To check a release, run
`git checkout v0.1.0 && make` and compare the printed sha256 with the digest
shown on the release page.

## Differences from the Python tool

- No private key output. There is no `--prv`, so this tool shows that a backup
  works but cannot be used to move funds. That still takes upstream.
- Only `fb_recover_keys` is ported, not the interactive menu, key pair
  generation, non-custodial wallet master keys or the per-chain helpers.
- It signs a message with each recovered key and checks every signature
  before printing it.
- A key that does not match its public key makes the exit status 1. Upstream
  can print "Verification failed" and still exit with 0.
- Keys are printed in a fixed order (key set, EdDSA before ECDSA, key ID),
  not in ZIP order.
- Input is checked more strictly: a ZIP with a duplicate entry, two shares for
  one player, or an entry above 1 MiB is rejected.
- Key IDs, public keys and algorithm names from the backup are validated
  before they are printed, and error messages are escaped, so a crafted backup
  cannot fake a line of output.
- Key files encrypted with scrypt or the old PBES1 schemes are not read. The
  error message gives the `openssl` command that converts them.

## Security notes

- Run it on an offline machine, as you would run the upstream tool.
- Private keys exist only in the memory of the process. Go gives no way to
  wipe them reliably, so treat the machine as having held the keys.
- Share arithmetic uses `math/big`, which is not constant time. That is fine
  for one run on an offline machine. Do not turn this into a service.
- Bitcoin signatures use the RFC 6979 nonce. The Solana nonce is
  SHA-512(private scalar, message), where the Python code adds random bytes.

## Tests

`make check` runs gofmt, vet and the tests. They recover every backup from the
upstream test suite and compare the keys with upstream's expected values.
Addresses and Bitcoin signatures are checked against the output of a Python
implementation of the same signing, and the encodings against published
vectors (BIP32, BIP173, Bitcoin Core's base58 set, RFC 8032, the Solana SDK's
off-chain message tests). Encrypted key files come from OpenSSL. Failure paths
run against backups built by the tests, and three fuzz targets cover the
parsers. [testdata/README.md](testdata/README.md) describes the fixtures.

## Dependencies

- `filippo.io/edwards25519`: ed25519 scalar and point arithmetic
- `github.com/decred/dcrd/dcrec/secp256k1/v4`: secp256k1 and recoverable ECDSA
  signatures
- `golang.org/x/crypto/ripemd160`: RIPEMD-160 for Bitcoin addresses
- `golang.org/x/term`, with `golang.org/x/sys`: reading passphrases without
  echo

Everything else is the Go standard library or code in this repository.

## License

GPLv3, see [LICENSE](LICENSE). The recovery logic is a port of
[fireblocks-key-recovery-tool](https://github.com/fireblocks/fireblocks-key-recovery-tool),
which is MIT licensed, Copyright (c) 2018-2019 Fireblocks Ltd. The test
backups in `testdata/` are copied from it. Its license text is kept in
[testdata/LICENSE](testdata/LICENSE).
