package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
)

var errBadPassphrase = errors.New("incorrect passphrase or corrupt key")

// parseRSAKey reads a PEM RSA private key in PKCS#1 or PKCS#8 form. It calls
// passphrase only when the key is encrypted, either with the legacy OpenSSL
// PEM encryption (a Proc-Type header) or as PKCS#8 with PBES2.
func parseRSAKey(data []byte, passphrase func() (string, error)) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM data found")
	}
	if block.Type != "RSA PRIVATE KEY" && block.Type != "PRIVATE KEY" && block.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, fmt.Errorf("PEM block is %q, expected an RSA private key", block.Type)
	}

	der, encrypted := block.Bytes, false
	//lint:ignore SA1019 legacy PEM encryption is what the Fireblocks key generator writes
	if block.Type == "ENCRYPTED PRIVATE KEY" || x509.IsEncryptedPEMBlock(block) {
		encrypted = true
		pass, err := passphrase()
		if err != nil {
			return nil, err
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" {
			der, err = decryptPKCS8(der, pass)
		} else {
			//lint:ignore SA1019 see above
			der, err = x509.DecryptPEMBlock(block, []byte(pass))
		}
		if err != nil {
			return nil, err
		}
	}

	key, err := parseRSADER(block.Type, der)
	if err != nil && encrypted {
		// A wrong passphrase can leave well-formed padding by chance and
		// only show up as DER that does not parse.
		return nil, fmt.Errorf("%w (%v)", errBadPassphrase, err)
	}
	return key, err
}

func parseRSADER(blockType string, der []byte) (*rsa.PrivateKey, error) {
	if blockType == "RSA PRIVATE KEY" {
		return x509.ParsePKCS1PrivateKey(der)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return key, nil
}

// Encrypted PKCS#8 (RFC 5958) with PBES2 (RFC 8018): PBKDF2 and a CBC cipher.
// This is what OpenSSL 3 writes for `genrsa -aes256` and `pkcs8 -topk8`.

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}

	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA224 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	oidDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// convertHint tells the user how to get a key this tool can read. OpenSSL 3
// writes PBES2 with PBKDF2 and AES-256-CBC by default.
const convertHint = "convert the key with: openssl pkcs8 -topk8 -in KEY.pem -out NEW.pem"

// maxPBKDF2Iterations stops a malformed key file from stalling the tool. It
// is a variable so that the fuzz test can lower it.
var maxPBKDF2Iterations = 10_000_000

type encryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"` // HMAC-SHA1 when absent
}

// unmarshalDER decodes exactly one DER value into v.
func unmarshalDER(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err == nil && len(rest) != 0 {
		err = errors.New("trailing data")
	}
	return err
}

// decryptPKCS8 returns the PrivateKeyInfo DER inside an EncryptedPrivateKeyInfo.
func decryptPKCS8(der []byte, passphrase string) ([]byte, error) {
	malformed := func(err error) ([]byte, error) {
		return nil, fmt.Errorf("malformed encrypted PKCS#8 key: %v", err)
	}
	var info encryptedPrivateKeyInfo
	if err := unmarshalDER(der, &info); err != nil {
		return malformed(err)
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("unsupported PKCS#8 encryption scheme %v, only PBES2 is supported (%s)", info.Algorithm.Algorithm, convertHint)
	}
	var params pbes2Params
	if err := unmarshalDER(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return malformed(err)
	}

	switch {
	case params.KDF.Algorithm.Equal(oidPBKDF2):
	case params.KDF.Algorithm.Equal(oidScrypt):
		return nil, fmt.Errorf("unsupported PKCS#8 key derivation scrypt, only PBKDF2 is supported (%s)", convertHint)
	default:
		return nil, fmt.Errorf("unsupported PKCS#8 key derivation %v, only PBKDF2 is supported (%s)", params.KDF.Algorithm, convertHint)
	}
	var kdf pbkdf2Params
	if err := unmarshalDER(params.KDF.Parameters.FullBytes, &kdf); err != nil {
		return malformed(err)
	}
	var prf func() hash.Hash
	switch oid := kdf.PRF.Algorithm; {
	case len(oid) == 0, oid.Equal(oidHMACSHA1):
		prf = sha1.New
	case oid.Equal(oidHMACSHA224):
		prf = sha256.New224
	case oid.Equal(oidHMACSHA256):
		prf = sha256.New
	case oid.Equal(oidHMACSHA384):
		prf = sha512.New384
	case oid.Equal(oidHMACSHA512):
		prf = sha512.New
	default:
		return nil, fmt.Errorf("unsupported PBKDF2 hash %v (%s)", oid, convertHint)
	}

	var newCipher func([]byte) (cipher.Block, error)
	var keyLen int
	switch oid := params.Cipher.Algorithm; {
	case oid.Equal(oidAES128CBC):
		newCipher, keyLen = aes.NewCipher, 16
	case oid.Equal(oidAES192CBC):
		newCipher, keyLen = aes.NewCipher, 24
	case oid.Equal(oidAES256CBC):
		newCipher, keyLen = aes.NewCipher, 32
	case oid.Equal(oidDESEDE3CBC):
		newCipher, keyLen = des.NewTripleDESCipher, 24
	default:
		return nil, fmt.Errorf("unsupported PKCS#8 cipher %v (%s)", oid, convertHint)
	}
	var iv []byte
	if err := unmarshalDER(params.Cipher.Parameters.FullBytes, &iv); err != nil {
		return malformed(err)
	}

	if kdf.KeyLength != 0 && kdf.KeyLength != keyLen {
		return malformed(fmt.Errorf("key length %d does not fit the cipher", kdf.KeyLength))
	}
	if kdf.Iterations < 1 || kdf.Iterations > maxPBKDF2Iterations {
		return malformed(fmt.Errorf("iteration count %d", kdf.Iterations))
	}
	key, err := pbkdf2.Key(prf, passphrase, kdf.Salt, kdf.Iterations, keyLen)
	if err != nil {
		return nil, err
	}
	block, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	data := info.EncryptedData
	if len(iv) != size || len(data) == 0 || len(data)%size != 0 {
		return malformed(errors.New("bad IV or ciphertext length"))
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)

	// Strict PKCS#7 padding. With a wrong passphrase it is almost always broken.
	n := int(plain[len(plain)-1])
	if n < 1 || n > size {
		return nil, errBadPassphrase
	}
	for _, c := range plain[len(plain)-n:] {
		if int(c) != n {
			return nil, errBadPassphrase
		}
	}
	return plain[:len(plain)-n], nil
}
