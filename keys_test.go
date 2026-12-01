package main

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// Version prefixes of extended private keys. The tool never prints one, so
// this encoding exists only here, to compare recovered keys with the xprv and
// fprv strings the Python tool's tests expect.
const (
	xprvPrefix = 0x0488ADE4
	fprvPrefix = 0x03273a10
)

func extendedPrivateKey(algo string, priv *big.Int, chainCode []byte) string {
	prefix := uint32(fprvPrefix)
	if isECDSA(algo) {
		prefix = xprvPrefix
	}
	return encodeExtendedKey(prefix, chainCode, append([]byte{0}, to32(priv)...))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// base58Decode is the inverse of base58Encode.
func base58Decode(t *testing.T, s string) []byte {
	t.Helper()
	num := new(big.Int)
	for _, c := range s {
		i := strings.IndexRune(base58Alphabet, c)
		if i < 0 {
			t.Fatalf("%q is not base58", s)
		}
		num.Mul(num, big.NewInt(58)).Add(num, big.NewInt(int64(i)))
	}
	zeros := len(s) - len(strings.TrimLeft(s, "1"))
	return append(make([]byte, zeros), num.Bytes()...)
}

// Vectors from Bitcoin Core's base58_encode_decode.json.
func TestBase58(t *testing.T) {
	for _, tc := range []struct{ hex, want string }{
		{"", ""},
		{"61", "2g"},
		{"626262", "a3gV"},
		{"636363", "aPEr"},
		{"73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"},
		{"00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"},
		{"516b6fcd0f", "ABnLTmg"},
		{"bf4f89001e670274dd", "3SEo3LWLoPntC"},
		{"572e4794", "3EFU7m"},
		{"ecac89cad93923c02321", "EJDM8drfXA6uyA"},
		{"10c8511e", "Rt5zm"},
		{"00000000000000000000", "1111111111"},
	} {
		if got := base58Encode(mustHex(t, tc.hex)); got != tc.want {
			t.Errorf("base58Encode(%s) = %s, want %s", tc.hex, got, tc.want)
		}
		if got := hex.EncodeToString(base58Decode(t, tc.want)); got != tc.hex {
			t.Errorf("base58Decode(%s) = %s, want %s", tc.want, got, tc.hex)
		}
	}
}

// Vectors from BIP173: a P2WPKH and a P2WSH program.
func TestSegwitV0Address(t *testing.T) {
	for _, tc := range []struct{ hrp, program, want string }{
		{"bc", "751e76e8199196d454941c45d1b3a323f1433bd6", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"},
		{"tb", "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"},
		{"tb", "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy"},
	} {
		if got := segwitV0Address(tc.hrp, mustHex(t, tc.program)); got != tc.want {
			t.Errorf("segwitV0Address(%s, %s) = %s, want %s", tc.hrp, tc.program, got, tc.want)
		}
	}
}

// bip32Master derives the master key and chain code from a BIP32 seed.
func bip32Master(t *testing.T, seedHex string) (priv *big.Int, chainCode []byte) {
	t.Helper()
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(mustHex(t, seedHex))
	sum := mac.Sum(nil)
	return new(big.Int).SetBytes(sum[:32]), sum[32:]
}

// The master keys of BIP32 test vectors 1 and 2.
func TestExtendedKeyEncoding(t *testing.T) {
	for _, tc := range []struct{ seed, xpub, xprv string }{
		{
			"000102030405060708090a0b0c0d0e0f",
			"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
			"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
		},
		{
			"fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			"xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
			"xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
		},
	} {
		priv, chainCode := bip32Master(t, tc.seed)
		if got := ExtendedPublicKey(algoECDSA, priv, chainCode); got != tc.xpub {
			t.Errorf("xpub = %s, want %s", got, tc.xpub)
		}
		if got := extendedPrivateKey(algoECDSA, priv, chainCode); got != tc.xprv {
			t.Errorf("xprv = %s, want %s", got, tc.xprv)
		}
	}
}

// RFC 8032 test 1: the public key of a known ed25519 scalar. The scalar is the
// clamped first half of SHA-512(seed).
func TestEd25519PublicKey(t *testing.T) {
	h := sha512.Sum512(mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	scalar := new(big.Int).SetBytes(reverse(h[:32]))
	const want = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	if got := publicKeyHex(algoEdDSA, scalar); got != want {
		t.Errorf("public key %s, want %s", got, want)
	}
	if got := publicKeyHex(algoCMPEdDSA, new(big.Int).Add(scalar, ed25519Order)); got != want {
		t.Errorf("public key of unreduced scalar %s, want %s", got, want)
	}
}

func TestCurveOrder(t *testing.T) {
	for algo, want := range map[string]string{
		algoECDSA:    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		algoCMPECDSA: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		algoEdDSA:    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
		algoCMPEdDSA: "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
	} {
		if got := curveOrder(algo).Text(16); got != want {
			t.Errorf("curveOrder(%s) = %s, want %s", algo, got, want)
		}
	}
}
