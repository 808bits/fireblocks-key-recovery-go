package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testDir = "testdata"

// pkcs8Passphrase protects every key in testdata/pkcs8.
const pkcs8Passphrase = "Pkcs8Key1!"

func readTestFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixedPass(pass string) func() (string, error) {
	return func() (string, error) { return pass, nil }
}

func loadTestKey(t *testing.T, name, pass string) *rsa.PrivateKey {
	t.Helper()
	key, err := parseRSAKey(readTestFile(t, name), fixedPass(pass))
	if err != nil {
		t.Fatalf("loading %s: %v", name, err)
	}
	return key
}

func TestParseRSAKeyUnencrypted(t *testing.T) {
	noPass := func() (string, error) {
		t.Error("asked for a passphrase for an unencrypted key")
		return "", nil
	}
	want, err := parseRSAKey(readTestFile(t, "priv2.pem"), noPass) // PKCS#1
	if err != nil {
		t.Fatal(err)
	}
	if want.N.BitLen() != 2048 {
		t.Errorf("priv2.pem has a %d-bit modulus, want 2048", want.N.BitLen())
	}

	der, err := x509.MarshalPKCS8PrivateKey(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseRSAKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), noPass)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(want) {
		t.Error("PKCS#8 key differs from the PKCS#1 key it was made from")
	}
}

// priv_ncw.pem was written by the Python tool's key generator.
func TestParseRSAKeyLegacyEncryption(t *testing.T) {
	data := readTestFile(t, "priv_ncw.pem")
	key, err := parseRSAKey(data, fixedPass("SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	if key.N.BitLen() != 4096 {
		t.Errorf("%d-bit modulus, want 4096", key.N.BitLen())
	}
	if _, err := parseRSAKey(data, fixedPass("NOT SECRET")); err == nil {
		t.Error("key loaded with a wrong passphrase")
	}
	wantErr := errors.New("no terminal")
	if _, err := parseRSAKey(data, func() (string, error) { return "", wantErr }); !errors.Is(err, wantErr) {
		t.Errorf("passphrase error not returned: %v", err)
	}

	// About one wrong passphrase in 256 leaves valid padding behind, and
	// the result is then rejected because it is not a key.
	for i := 0; ; i++ {
		_, err := parseRSAKey(data, fixedPass(fmt.Sprint("wrong ", i)))
		if err == nil {
			t.Fatalf("key loaded with passphrase %q", fmt.Sprint("wrong ", i))
		}
		if errors.Is(err, errBadPassphrase) {
			break
		}
		if i == 10000 {
			t.Fatal("no wrong passphrase got past the padding check")
		}
	}
}

// The keys in testdata/pkcs8 are priv2.pem encrypted by OpenSSL.
func TestParseRSAKeyPKCS8(t *testing.T) {
	want := loadTestKey(t, "priv2.pem", "")
	for _, name := range []string{
		"aes256-sha256.pem", // what OpenSSL 3 writes by default
		"aes128-sha224.pem",
		"aes192-sha384.pem",
		"aes256-sha512.pem",
		"des3-sha1.pem", // PBKDF2 parameters without a PRF, so HMAC-SHA1
	} {
		t.Run(name, func(t *testing.T) {
			data := readTestFile(t, filepath.Join("pkcs8", name))
			got, err := parseRSAKey(data, fixedPass(pkcs8Passphrase))
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(want) {
				t.Error("decrypted key differs from priv2.pem")
			}
			if _, err := parseRSAKey(data, fixedPass("wrong")); !errors.Is(err, errBadPassphrase) {
				t.Errorf("wrong passphrase: got %v, want %v", err, errBadPassphrase)
			}
		})
	}
}

func TestParseRSAKeyUnsupported(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pbes1, err := asn1.Marshal(encryptedPrivateKeyInfo{
		// pbeWithSHA1AndDES-CBC
		Algorithm:     pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10}},
		EncryptedData: make([]byte, 16),
	})
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		pem  []byte
		want string // part of the error
	}{
		"empty":       {nil, "no PEM data"},
		"not PEM":     {[]byte("not a key\n"), "no PEM data"},
		"public key":  {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}}), `"PUBLIC KEY"`},
		"EC key":      {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}), "not an RSA private key"},
		"bad PKCS#1":  {pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{0x30, 0x00}}), "asn1"},
		"bad PKCS#8":  {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x00}}), "asn1"},
		"scrypt":      {readTestFile(t, "pkcs8/scrypt.pem"), "scrypt"},
		"PBES1":       {pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: pbes1}), "only PBES2 is supported"},
		"not PKCS#8":  {pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1, 2, 3}}), "malformed"},
		"legacy junk": {[]byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"), "x509"},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := parseRSAKey(tc.pem, fixedPass(pkcs8Passphrase))
			if err == nil || key != nil {
				t.Fatalf("got key %v, error %v", key != nil, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// Malformed PBES2 parameters are reported, not passed to the cipher.
func TestDecryptPKCS8Malformed(t *testing.T) {
	block, _ := pem.Decode(readTestFile(t, "pkcs8/aes256-sha256.pem"))
	var info encryptedPrivateKeyInfo
	var params pbes2Params
	var kdf pbkdf2Params
	var iv []byte
	unmarshal := func(der []byte, v any) {
		t.Helper()
		if err := unmarshalDER(der, v); err != nil {
			t.Fatal(err)
		}
	}
	unmarshal(block.Bytes, &info)
	unmarshal(info.Algorithm.Parameters.FullBytes, &params)
	unmarshal(params.KDF.Parameters.FullBytes, &kdf)
	unmarshal(params.Cipher.Parameters.FullBytes, &iv)
	marshal := func(v any) []byte {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	// rebuild encodes the fixture again after the parameters were changed.
	rebuild := func(kdf pbkdf2Params, cipher pkix.AlgorithmIdentifier, iv, data []byte) []byte {
		p := params
		p.KDF.Parameters = asn1.RawValue{FullBytes: marshal(kdf)}
		p.Cipher = cipher
		p.Cipher.Parameters = asn1.RawValue{FullBytes: marshal(iv)}
		i := info
		i.Algorithm.Parameters = asn1.RawValue{FullBytes: marshal(p)}
		i.EncryptedData = data
		return marshal(i)
	}

	// The unchanged parameters still decrypt, so the cases below fail for
	// the reason they name.
	if _, err := decryptPKCS8(rebuild(kdf, params.Cipher, iv, info.EncryptedData), pkcs8Passphrase); err != nil {
		t.Fatalf("rebuilt key does not decrypt: %v", err)
	}

	with := func(change func(*pbkdf2Params)) pbkdf2Params {
		k := kdf
		change(&k)
		return k
	}
	unknown := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}}
	integer := asn1.RawValue{FullBytes: []byte{2, 1, 5}} // where a SEQUENCE or OCTET STRING belongs

	// badPBES2 keeps the outer structure and replaces the PBES2 parameters.
	badPBES2 := func(change func(p *pbes2Params)) []byte {
		p := params
		change(&p)
		i := info
		i.Algorithm.Parameters = asn1.RawValue{FullBytes: marshal(p)}
		return marshal(i)
	}
	noParams := info
	noParams.Algorithm.Parameters = integer

	// Flipping bits in the last byte of the block before the last flips the
	// same bits in the last byte of the plaintext. This turns the padding
	// byte into another valid length that the bytes before it do not match.
	plain, err := decryptPKCS8(block.Bytes, pkcs8Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	padding := byte(len(info.EncryptedData) - len(plain))
	target := byte(2)
	if padding == target {
		target = 3
	}
	badPadding := bytes.Clone(info.EncryptedData)
	badPadding[len(badPadding)-17] ^= padding ^ target
	for name, tc := range map[string]struct {
		der  []byte
		want string
	}{
		"no iterations":      {rebuild(with(func(k *pbkdf2Params) { k.Iterations = 0 }), params.Cipher, iv, info.EncryptedData), "iteration count"},
		"too many":           {rebuild(with(func(k *pbkdf2Params) { k.Iterations = maxPBKDF2Iterations + 1 }), params.Cipher, iv, info.EncryptedData), "iteration count"},
		"key length":         {rebuild(with(func(k *pbkdf2Params) { k.KeyLength = 16 }), params.Cipher, iv, info.EncryptedData), "key length"},
		"unknown hash":       {rebuild(with(func(k *pbkdf2Params) { k.PRF = unknown }), params.Cipher, iv, info.EncryptedData), "unsupported PBKDF2 hash"},
		"unknown cipher":     {rebuild(kdf, unknown, iv, info.EncryptedData), "unsupported PKCS#8 cipher"},
		"short IV":           {rebuild(kdf, params.Cipher, iv[:8], info.EncryptedData), "bad IV"},
		"partial block":      {rebuild(kdf, params.Cipher, iv, info.EncryptedData[:len(info.EncryptedData)-1]), "ciphertext length"},
		"no ciphertext":      {rebuild(kdf, params.Cipher, iv, nil), "ciphertext length"},
		"trailing data":      {append(rebuild(kdf, params.Cipher, iv, info.EncryptedData), 0), "malformed"},
		"corrupt last block": {rebuild(kdf, params.Cipher, iv, append(info.EncryptedData[:len(info.EncryptedData)-16:len(info.EncryptedData)-16], make([]byte, 16)...)), errBadPassphrase.Error()},
		"uneven padding":     {rebuild(kdf, params.Cipher, iv, badPadding), errBadPassphrase.Error()},
		"PBES2 parameters":   {marshal(noParams), "malformed"},
		"PBKDF2 parameters":  {badPBES2(func(p *pbes2Params) { p.KDF.Parameters = integer }), "malformed"},
		"IV":                 {badPBES2(func(p *pbes2Params) { p.Cipher.Parameters = integer }), "malformed"},
		"unknown derivation": {badPBES2(func(p *pbes2Params) { p.KDF = unknown }), "unsupported PKCS#8 key derivation 1.2.3"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decryptPKCS8(tc.der, pkcs8Passphrase)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got error %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}
