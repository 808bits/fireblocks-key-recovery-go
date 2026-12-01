package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
)

// The Solana address of each upstream backup that has an EdDSA key, as
// printed by the Python version of this tool.
var solanaFixtures = map[string]string{
	"backup_new.zip":                       "Es8cMivoZYEsCfKBYvZEkgeyYN3saNpzfkoagUBCLy5p",
	"backup_cmp.zip":                       "A1i1TgrBPNbE4fCuSszi5RAEkVSH8fs21qG5ssbrgHBi",
	"backup_with_one_custom_chaincode.zip": "Es8cMivoZYEsCfKBYvZEkgeyYN3saNpzfkoagUBCLy5p",
	"backup_with_two_custom_chaincode.zip": "CKTaotzd5viw8qyrDxL1D8WYmtsy8JHtuDq3zSKc2Azt",
	"json_share.zip":                       "FswAjgm46RZhb7swsvhPCYRWaNFTSMLcThFENdqJUmu7",
	"backup_with_master_key.zip":           "HZUqYuh9dQxYewnnMmdCXHQT7dZr2FBQMr6nJcQX1SoY",
}

// solanaFrame builds a version 0 off-chain message by hand.
func solanaFrame(format byte, message string) []byte {
	b := []byte("\xffsolana offchain")
	b = append(b, 0, format)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(message)))
	return append(b, message...)
}

func TestSolanaFixtures(t *testing.T) {
	for _, tc := range recoveryCases {
		want, ok := solanaFixtures[tc.zip]
		if _, hasEdDSA := tc.keys[algoEdDSA]; !hasEdDSA {
			if _, hasEdDSA = tc.keys[algoCMPEdDSA]; !hasEdDSA {
				continue
			}
		}
		t.Run(tc.zip, func(t *testing.T) {
			if !ok {
				t.Fatal("no expected address")
			}
			for algo, k := range recoverFixture(t, tc) {
				if !isEdDSA(algo) {
					continue
				}
				address, signature, err := SignSolanaMessage(k.PrivateKey, k.ChainCode, pythonMessage)
				if err != nil {
					t.Fatal(err)
				}
				if address != want {
					t.Errorf("address %s, want %s", address, want)
				}
				// Check with the standard library, over message bytes
				// framed here and not by the code under test.
				pub, sig := base58Decode(t, want), base58Decode(t, signature)
				if !ed25519.Verify(pub, solanaFrame(0, pythonMessage), sig) {
					t.Error("signature does not verify")
				}
				if ed25519.Verify(pub, []byte(pythonMessage), sig) {
					t.Error("signature verifies for the bare message")
				}
				if _, again, _ := SignSolanaMessage(k.PrivateKey, k.ChainCode, pythonMessage); again != signature {
					t.Error("signature is not deterministic")
				}
				if _, other, _ := SignSolanaMessage(k.PrivateKey, k.ChainCode, pythonMessage+"."); other == signature {
					t.Error("two messages got the same signature")
				}
			}
		})
	}
}

// The serialized messages and their hashes are the Solana SDK's own test
// vectors (offchain-message/src/lib.rs).
func TestSolanaOffchainMessageVectors(t *testing.T) {
	for _, tc := range []struct {
		message    string
		serialized []byte
		hash       string // base58 of SHA-256
	}{
		{
			"Test Message",
			[]byte{
				255, 115, 111, 108, 97, 110, 97, 32, 111, 102, 102, 99, 104, 97, 105, 110, 0, 0, 12, 0,
				84, 101, 115, 116, 32, 77, 101, 115, 115, 97, 103, 101,
			},
			"HG5JydBGjtjTfD3sSn21ys5NTWPpXzmqifiGC2BVUjkD",
		},
		{
			"Тестовое сообщение",
			[]byte{
				255, 115, 111, 108, 97, 110, 97, 32, 111, 102, 102, 99, 104, 97, 105, 110, 0, 1, 35, 0,
				208, 162, 208, 181, 209, 129, 209, 130, 208, 190, 208, 178, 208, 190, 208, 181, 32,
				209, 129, 208, 190, 208, 190, 208, 177, 209, 137, 208, 181, 208, 189, 208, 184, 208,
				181,
			},
			"6GXTveatZQLexkX4WeTpJ3E7uk1UojRXpKp43c4ArSun",
		},
	} {
		got, err := solanaOffchainMessage([]byte(tc.message))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, tc.serialized) {
			t.Errorf("%q serialized as %v, want %v", tc.message, got, tc.serialized)
		}
		sum := sha256.Sum256(got)
		if hash := base58Encode(sum[:]); hash != tc.hash {
			t.Errorf("%q hashes to %s, want %s", tc.message, hash, tc.hash)
		}
	}
}

// The format byte and the length limits follow OffchainMessage::new in the
// Solana SDK.
func TestSolanaOffchainMessageFormat(t *testing.T) {
	ascii := func(n int) string { return strings.Repeat("a", n) }
	for name, tc := range map[string]struct {
		message string
		format  int // -1 for an error
	}{
		"ASCII":                {"hello, world ~", 0},
		"ASCII at the limit":   {ascii(1212), 0},
		"ASCII over the limit": {ascii(1213), 2},
		"tab":                  {"a\tb", 1},
		"newline":              {"a\nb", 1},
		"DEL":                  {"a\x7fb", 1},
		"UTF-8":                {"Michał", 1},
		"UTF-8 at the limit":   {ascii(1210) + "ł", 1},
		"UTF-8 over the limit": {ascii(1211) + "ł", 2},
		"longest":              {ascii(65515), 2},
		"too long":             {ascii(65516), -1},
		"empty":                {"", -1},
		"invalid UTF-8":        {"a\xffb", -1},
		"long invalid UTF-8":   {ascii(2000) + "\xff", -1},
		"truncated UTF-8":      {"Micha\xc5", -1},
		"UTF-16 surrogate":     {"\xed\xa0\x80", -1},
	} {
		got, err := solanaOffchainMessage([]byte(tc.message))
		switch {
		case tc.format < 0:
			if err == nil {
				t.Errorf("%s: framed with format %d, want an error", name, got[17])
			}
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case !bytes.Equal(got, solanaFrame(byte(tc.format), tc.message)):
			t.Errorf("%s: format %d, want %d", name, got[17], tc.format)
		}
	}
	if _, _, err := SignSolanaMessage(big.NewInt(1), make([]byte, 32), ""); err == nil {
		t.Error("signed an empty message")
	}
}

// rfc8032Scalar is the private scalar of RFC 8032 test 1 and its public key.
func rfc8032Scalar(t *testing.T) (*big.Int, ed25519.PublicKey) {
	t.Helper()
	seed := mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return new(big.Int).SetBytes(reverse(h[:32])), ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// eddsaSign takes a bare scalar, so its signatures differ from RFC 8032's,
// but they have to verify under the same public key.
func TestEdDSASign(t *testing.T) {
	scalar, pub := rfc8032Scalar(t)
	for _, message := range []string{"", "a", strings.Repeat("message ", 100)} {
		sig := eddsaSign(scalar, []byte(message))
		if !ed25519.Verify(pub, []byte(message), sig) {
			t.Errorf("signature of a %d byte message does not verify", len(message))
		}
		if !bytes.Equal(sig, eddsaSign(scalar, []byte(message))) {
			t.Error("signature is not deterministic")
		}
		if ed25519.Verify(pub, []byte(message+"x"), sig) {
			t.Error("signature verifies for another message")
		}
	}
}

// Derivation works on the public key alone, so the private and the public
// result have to agree at every depth.
func TestEdDSADerive(t *testing.T) {
	scalar, pub := rfc8032Scalar(t)
	chainCode := bytes.Repeat([]byte{7}, 32)
	for _, path := range [][]uint32{nil, {0}, {44, 501, 0, 0, 0}, {44, 501, 1, 0, 0}} {
		priv, point := eddsaDerive(scalar, chainCode, path)
		if !bytes.Equal(point.Bytes(), edPublicKey(priv).Bytes()) {
			t.Errorf("path %v: private and public key disagree", path)
		}
		if (len(path) == 0) != bytes.Equal(point.Bytes(), pub) {
			t.Errorf("path %v: unexpected relation to the root key", path)
		}
		sig := eddsaSign(priv, []byte("derived"))
		if !ed25519.Verify(point.Bytes(), []byte("derived"), sig) {
			t.Errorf("path %v: signature does not verify", path)
		}
	}
	a, _ := eddsaDerive(scalar, chainCode, []uint32{44, 501, 0, 0, 0})
	b, _ := eddsaDerive(scalar, chainCode, []uint32{44, 501, 1, 0, 0})
	c, _ := eddsaDerive(scalar, bytes.Repeat([]byte{8}, 32), []uint32{44, 501, 0, 0, 0})
	if a.Cmp(b) == 0 || a.Cmp(c) == 0 {
		t.Error("different paths or chain codes gave the same key")
	}
}
