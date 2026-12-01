package main

import (
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// pythonMessage was signed with the Python tool for the signatures below.
const pythonMessage = "Signed during a key recovery ceremony on 2026-11-03"

// The Bitcoin address of each upstream backup, and a signature of
// pythonMessage by it. Both were printed by the Python version of this tool,
// a fork of fireblocks-key-recovery-tool with message signing. Its
// signatures use a random nonce, so they are verified here, not compared.
var bitcoinFixtures = map[string]struct{ address, pythonSignature string }{
	"backup.zip":                           {"bc1qaldtyu26ezat8wxw63yz9nnugyyr6nlmkjekaq", "IEzE3MQfmCDWUkYaIXk0cIGeBPUuX10xbLzp4zAWszOgc3YKewUv91qYerstkav9PD2VWW1ZdDKPV4xqqkzQm9c="},
	"backup_new.zip":                       {"bc1q9dttlwuva9xrvsz98tk8x7c6u9snf25yxs6t6s", "IJwZR3WheDLIBVsLRgwrx790ShoeWeP1roeAKc02C2MVfgcbaBof2tu7RqwaEeCrNCrXeJBCYbBgL0ZBFeT6fec="},
	"backup_old_format.zip":                {"bc1qaldtyu26ezat8wxw63yz9nnugyyr6nlmkjekaq", "IF+kH0vju3zaIDxhEFMSWi5GS5LiXinbcPIS+8I8Bn7fGnJEaNnHpAInJ5eBXkftW7etgE26xnlyS4LaNnlpW8E="},
	"backup_cmp.zip":                       {"bc1q5zgjm9h9et7cvutlq3f3rscer9vrppnl83lp8d", "IAR02zigSEDVGKL7xq24uX8wY3QgA8jAgQ4ve1wWfTQ2YuWyk6X3iwn9J5zrO7Z2JI+LdXhQEL5DP1CcCSfr2oM="},
	"backup_with_one_custom_chaincode.zip": {"bc1qy7tw2pnyur5d48t8e5qy8dfqexttekzy39lpgh", "H173SEZAfYLLSewOYos75kjE5jrVg4Z7h3onBV3W0uCbNsc86CHXjFNBG1JgbwNzlc+qRKfLEtq9+ndOp462TSQ="},
	"backup_with_two_custom_chaincode.zip": {"bc1qy7tw2pnyur5d48t8e5qy8dfqexttekzy39lpgh", "IN0V3AKkBS5Ig5+TkRf7lHlwBIzvmclYJhKbvdJnGOjbVhIujMx4wwgzepwNXL7wjiGLotqDmld72/9cmKdp8Yw="},
	"json_share.zip":                       {"bc1qu8ux8dfn6nwz3pdapk8yq0h2tfugcllc7ajahp", "HxvFxpqxmyo7EEHokqnkPab6TKQzi0PN394MqpyU1LGCV9rQBYZk+ieb+nHDQ+8xHEeMycDR9wJysUVfyE8NqAg="},
	"backup_with_master_key.zip":           {"bc1qc7ahhyrsa677ejquvu2jz00f4qwcj77aeu7xrp", "IIOMkrT7JN12+2ksp2rUlKuzLd3KnPz1QdsVEp5QOUf2RvQl+ZNe77gvU0GyLLP2sg6bmErNhLn0TNAQcIB2kLI="},
}

func TestBitcoinFixtures(t *testing.T) {
	for _, tc := range recoveryCases {
		t.Run(tc.zip, func(t *testing.T) {
			want, ok := bitcoinFixtures[tc.zip]
			if !ok {
				t.Fatal("no expected address")
			}
			for algo, k := range recoverFixture(t, tc) {
				if !isECDSA(algo) {
					continue
				}
				address, signature, err := SignBitcoinMessage(k.PrivateKey, k.ChainCode, pythonMessage)
				if err != nil {
					t.Fatal(err)
				}
				if address != want.address {
					t.Errorf("address %s, want %s", address, want.address)
				}
				for name, sig := range map[string]string{"Python": want.pythonSignature, "own": signature} {
					if ok, err := VerifyBitcoinMessage(want.address, sig, pythonMessage); !ok || err != nil {
						t.Errorf("%s signature does not verify: %v", name, err)
					}
					if ok, _ := VerifyBitcoinMessage(want.address, sig, pythonMessage+"."); ok {
						t.Errorf("%s signature verifies for another message", name)
					}
				}
				if _, again, _ := SignBitcoinMessage(k.PrivateKey, k.ChainCode, pythonMessage); again != signature {
					t.Error("signature is not deterministic")
				}
				if _, other, _ := SignBitcoinMessage(k.PrivateKey, k.ChainCode, pythonMessage+"."); other == signature {
					t.Error("two messages got the same signature")
				}
			}
		})
	}
}

// Hashes computed with Python's hashlib over magic and message, each with
// a Bitcoin variable-length prefix. Lengths 253 and 65536 change its size.
func TestBitcoinMessageHash(t *testing.T) {
	for _, tc := range []struct {
		message string
		want    string
	}{
		{"", "80e795d4a4caadd7047af389d9f7f220562feb6196032e2131e10563352c4bcc"},
		{"hello", "cf0447ec85f0ce7150a257db32ebfcb7523dae17c36dbd1be598779fec0484f4"},
		{strings.Repeat("a", 252), "b7b164ef991d52735c6bb888642ad7eb6b6939dc984a7fceff4376be041d142f"},
		{strings.Repeat("a", 253), "df167ad249ff5837e6acada677118b2ecc6757ab4cdade39caead99ef0220230"},
		{strings.Repeat("a", 65535), "fade4e6ebe191b9dcf869e37c4ab6a2d5f9ffc1160fbfb84370afb579af7de8d"},
		{strings.Repeat("a", 65536), "d5db7ae9446693355e5674d5d17e7b0a29f13fc174055077d9613e9ab2b462fe"},
	} {
		if got := hex.EncodeToString(bitcoinMessageHash(tc.message)); got != tc.want {
			t.Errorf("hash of a %d byte message is %s, want %s", len(tc.message), got, tc.want)
		}
	}
}

// BIP32 test vector 2: m/0 is a non-hardened child of the master key.
func TestBIP32Derive(t *testing.T) {
	const (
		seed = "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
		xprv = "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt"
		xpub = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"
	)
	priv, chainCode := bip32Master(t, seed)
	child, err := bip32DerivePrivate(priv, chainCode, []uint32{0})
	if err != nil {
		t.Fatal(err)
	}
	// An extended key ends with a 33 byte key and a 4 byte checksum.
	wantPriv := base58Decode(t, xprv)[46:78]
	wantPub := base58Decode(t, xpub)[45:78]
	if got := child.Serialize(); hex.EncodeToString(got) != hex.EncodeToString(wantPriv) {
		t.Errorf("private key %x, want %x", got, wantPriv)
	}
	if got := child.PubKey().SerializeCompressed(); hex.EncodeToString(got) != hex.EncodeToString(wantPub) {
		t.Errorf("public key %x, want %x", got, wantPub)
	}

	same, err := bip32DerivePrivate(priv, chainCode, nil)
	if err != nil || hex.EncodeToString(same.Serialize()) != hex.EncodeToString(to32(priv)) {
		t.Errorf("empty path changed the key: %v", err)
	}
	if _, err := bip32DerivePrivate(secp256k1.Params().N, chainCode, []uint32{0}); err == nil {
		t.Error("derived from a private key outside the group")
	}
}

func TestVerifyBitcoinMessage(t *testing.T) {
	priv, chainCode := bip32Master(t, "000102030405060708090a0b0c0d0e0f")
	address, signature, err := SignBitcoinMessage(priv, chainCode, "hello")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyBitcoinMessage(address, signature, "hello"); !ok || err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(raw) != 65 {
		t.Fatalf("signature is %d bytes, %v", len(raw), err)
	}
	if raw[0] < 31 || raw[0] > 34 {
		t.Errorf("header byte %d, want 31 to 34 for a compressed key", raw[0])
	}
	// Bitcoin Core only accepts a signature with a low S value.
	halfOrder := new(big.Int).Rsh(secp256k1.Params().N, 1)
	if new(big.Int).SetBytes(raw[33:]).Cmp(halfOrder) > 0 {
		t.Error("S is in the upper half of the group order")
	}

	mutate := func(change func(b []byte)) string {
		b := append([]byte(nil), raw...)
		change(b)
		return base64.StdEncoding.EncodeToString(b)
	}
	other, _, err := SignBitcoinMessage(big.NewInt(1), chainCode, "hello")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ address, signature, message string }{
		"other message":    {address, signature, "hello!"},
		"other address":    {other, signature, "hello"},
		"changed R":        {address, mutate(func(b []byte) { b[5] ^= 1 }), "hello"},
		"changed S":        {address, mutate(func(b []byte) { b[40] ^= 1 }), "hello"},
		"uncompressed key": {address, mutate(func(b []byte) { b[0] -= 4 }), "hello"},
		"bad header":       {address, mutate(func(b []byte) { b[0] = 0 }), "hello"},
		"truncated":        {address, base64.StdEncoding.EncodeToString(raw[:64]), "hello"},
		"not base64":       {address, "not base64!", "hello"},
		"empty":            {address, "", "hello"},
	} {
		if ok, _ := VerifyBitcoinMessage(tc.address, tc.signature, tc.message); ok {
			t.Errorf("%s: signature verifies", name)
		}
	}
}
