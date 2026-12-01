package main

import (
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
)

// The backups in testdata come from the Python tool, see testdata/README.md.

type expectedKey struct {
	priv      string // hex. Empty when the Python test does not check it.
	chainCode string
	pub       string
	xprv      string
	xpub      string
}

type recoveryCase struct {
	zip, pem, passphrase, keyPass string
	keys                          map[string]expectedKey // by algorithm
}

// Expected values from test/test_recovery.py in fireblocks-key-recovery-tool.
var recoveryCases = []recoveryCase{
	{"backup.zip", "priv.pem", "Thefireblocks1!", "", map[string]expectedKey{
		algoECDSA: {
			priv: "473d1820ca4bf7cf6b018a8520b1ec0849cb99bce4fff45c5598723f67b3bd52",
			pub:  "021d84f3b6d7c6888f81c7cc381b658d85319f27e1ea9c93dff128667fb4b82ba0",
			xprv: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF9aunJDs4SsrmoxycAo6xxBTHawSz5sYxEy8TpCkv66Sci373DJ",
			xpub: "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6QJJZSgiCXT6sq7wa2jCk5t4Vv1r1E4q1venKghAAdyzieufGyX",
		},
	}},
	{"backup_new.zip", "priv2.pem", "Thefireblocks1!", "", map[string]expectedKey{
		algoECDSA: {
			priv:      "66b1baf063db6e7152480334ebab0ab098e85f682b784754e46c18c962a1aa9d",
			chainCode: "5d90bd21d2273a25d0aea082716bdc4529e007823260ad3479182f6672c25cc4",
			pub:       "02e0bf609d7ced9c49e9f4c1d1df0142bb95eb622fa617a9f7280fa23b7f013dc6",
			xprv:      "xprv9s21ZrQH143K2zPNSbKDKusTNW4XVwvTCCEFvcLkeNyauqJJd9UjZg3AtfZbmXa22TFph2NdACUPoWR4sCqMCKQM1j7jRvLuBCF3YoapsX6",
			xpub:      "xpub661MyMwAqRbcFUTqYcrDh3pBvXu1uQeJZR9rizkNCiWZnddTAgnz7UMejwX7u4xLmh2JMTtL7DdZmBWGUKa7v836UarassQ3DVFATMzRycV",
		},
		algoEdDSA: {
			priv:      "0d74820d02cc2aa09e2d0bcb36aeb92625b3d92c8d202063eab5513fd4453a44",
			chainCode: "5d90bd21d2273a25d0aea082716bdc4529e007823260ad3479182f6672c25cc4",
			pub:       "0050cfee85dabebed78f43e94a1b7afd13c20461ad66efa083779bdeffd22269d9",
			xprv:      "fprv4LsXPWzhTTp9ax8NGVwbnRFuT3avVQ4ydHNWcu8hCGZd18TRKxgAzbrpY9bLJRe4Y2AyX9TfQdDPbmqEYoDCTju9QFZbUgdsxsmUgfvuEDK",
			xpub:      "fpub8sZZXw2wbqVpURAAA9cCBpv2256rejFtCayHuRAzcYN1qciBxMVmB6UgiDAQTUZh5EP9JZciPQPjKAHyqPYHELqEHWkvo1sxreEJgLyfCJj",
		},
	}},
	{"backup_old_format.zip", "priv.pem", "Thefireblocks1!", "", map[string]expectedKey{
		algoECDSA: {
			priv: "473d1820ca4bf7cf6b018a8520b1ec0849cb99bce4fff45c5598723f67b3bd52",
			pub:  "021d84f3b6d7c6888f81c7cc381b658d85319f27e1ea9c93dff128667fb4b82ba0",
			xprv: "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF9aunJDs4SsrmoxycAo6xxBTHawSz5sYxEy8TpCkv66Sci373DJ",
			xpub: "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6QJJZSgiCXT6sq7wa2jCk5t4Vv1r1E4q1venKghAAdyzieufGyX",
		},
	}},
	{"backup_cmp.zip", "priv.pem", "Fireblocks1!", "", map[string]expectedKey{
		algoCMPECDSA: {
			priv: "f57c18e98a24ca0b36fbbd103233aff128b740426da189ce208545d44bbad050",
			pub:  "03321ad97aea16624280b83e1c1b36bb9cb293cac84925fe5fcf956386cd063fec",
			xprv: "xprv9s21ZrQH143K3PhnQQqPZm38HtkJ3bjcVmwc1SfGG8ddw3jXtrhSBNFNcVVx7VUL8vPpmMg1dqxhecVq8WJ1VHn9yoeRM88qfYEnEEi6XaQ",
			xpub: "xpub661MyMwAqRbcFsnFWSNPvtyrqvanT4TTrzsCoq4spUAcor4gSQ1gjAZrTkzR1o8XZ5uPq6WELaga3Zh1eJyfXLvfkWTfV7AjdFU5VuWMpPp",
		},
		algoCMPEdDSA: {
			priv: "0a536dc2f2d744ae78eb26fdfb4b9e234a649525e0a1142bf900cd9c26987007",
			pub:  "00701c977bd4d2038328dd8154c147f9d40225fc8e9fd98c010cc968ea8fabb362",
			xprv: "fprv4LsXPWzhTTp9bMSnEKTn2GRaNSGh33t8vs5rhjTCp2Dg2LtebftscJ52FxRRKeHGLfK6X5Lg3LcsGxQyHZ8ovvPsP2s9PLbZC2VFHc64vFH",
			xpub: "fpub8sZZXw2wbqVpUpUa7y8NRg5gwTndCP53WAgdzFVWEJ24rq9RE4iTnngtS2FeusezUsAJb2sZiMvSDqYGeGVSs65wJqYcGzQRuZGM9NHHqog",
		},
	}},
	{"backup_with_one_custom_chaincode.zip", "priv2.pem", "Thefireblocks1!", "", map[string]expectedKey{
		algoECDSA: {
			priv:      "66b1baf063db6e7152480334ebab0ab098e85f682b784754e46c18c962a1aa9d",
			chainCode: "865b4d6e745c64afc98a7fe32103d6ea775910d4d58e00fe17d2fdd4f8f8f1d0",
			xprv:      "xprv9s21ZrQH143K3PwZ9jrXG7MZXgj92u6eeCz6M8w8a5RGYJoNmWQRA2eso47rJHr9qawKR9tQVTRki8XUPwVSuBPSnVxT6mQb99XUbruDGk7",
			xpub:      "xpub661MyMwAqRbcFt22FmPXdFJJ5iZdSMpW1Ruh9XLk8QxFR78XK3ifhpyMeL5NRqEUapho5bQ7SUavfocg14EDcz2CFMhJYiTjBSXbWQcdkrR",
		},
		algoEdDSA: {
			priv:      "0d74820d02cc2aa09e2d0bcb36aeb92625b3d92c8d202063eab5513fd4453a44",
			chainCode: "5d90bd21d2273a25d0aea082716bdc4529e007823260ad3479182f6672c25cc4",
			pub:       "0050cfee85dabebed78f43e94a1b7afd13c20461ad66efa083779bdeffd22269d9",
			xprv:      "fprv4LsXPWzhTTp9ax8NGVwbnRFuT3avVQ4ydHNWcu8hCGZd18TRKxgAzbrpY9bLJRe4Y2AyX9TfQdDPbmqEYoDCTju9QFZbUgdsxsmUgfvuEDK",
			xpub:      "fpub8sZZXw2wbqVpURAAA9cCBpv2256rejFtCayHuRAzcYN1qciBxMVmB6UgiDAQTUZh5EP9JZciPQPjKAHyqPYHELqEHWkvo1sxreEJgLyfCJj",
		},
	}},
	{"backup_with_two_custom_chaincode.zip", "priv2.pem", "Thefireblocks1!", "", map[string]expectedKey{
		algoECDSA: {
			priv:      "66b1baf063db6e7152480334ebab0ab098e85f682b784754e46c18c962a1aa9d",
			chainCode: "865b4d6e745c64afc98a7fe32103d6ea775910d4d58e00fe17d2fdd4f8f8f1d0",
			xprv:      "xprv9s21ZrQH143K3PwZ9jrXG7MZXgj92u6eeCz6M8w8a5RGYJoNmWQRA2eso47rJHr9qawKR9tQVTRki8XUPwVSuBPSnVxT6mQb99XUbruDGk7",
			xpub:      "xpub661MyMwAqRbcFt22FmPXdFJJ5iZdSMpW1Ruh9XLk8QxFR78XK3ifhpyMeL5NRqEUapho5bQ7SUavfocg14EDcz2CFMhJYiTjBSXbWQcdkrR",
		},
		algoEdDSA: {
			priv:      "0d74820d02cc2aa09e2d0bcb36aeb92625b3d92c8d202063eab5513fd4453a44",
			chainCode: "89b11d04462618fa6d3981f891f2ae8968d8762f268fdec0a4c440ecafb072dd",
			pub:       "0050cfee85dabebed78f43e94a1b7afd13c20461ad66efa083779bdeffd22269d9",
			xprv:      "fprv4LsXPWzhTTp9bPcFjmqM7U4drbDYRi1YzzFgrfnWAH3hsnLWeJioBzvyvwYJ5p5SuXjwhVd41wrB3tR1Ep41U2DpkJM3J9JGkuCKiBAyyGz",
			xpub:      "fpub8sZZXw2wbqVpUre3dRVwWsikRcjUb3CTaHrU9BpoaYr6iGbHGhYPNVYr717NEs15Sjx7Uun6zj2WmGskXQP6Ed9udZYNcUYMeff9hsYTcyr",
		},
	}},
	{"json_share.zip", "priv.pem", "Fireblocks1!", "", map[string]expectedKey{
		algoCMPECDSA: {
			priv:      "83af98f2f2bdea33eb34177b311d89569725a401c1fc4d6046d266b1ca0dc382",
			chainCode: "b72ad958e75f981589e172fd40cad7536c4b04e5d2866f5a5ec53ce6ed12865a",
			pub:       "026bd67069ae5324d49e929a43deb35942531ab9e5b5dd04eaa40a8382f5a1bcdb",
			xprv:      "xprv9s21ZrQH143K3t8KzyhL6Vme2HdTM5NitiiLLurTdwUUeKuquVi5QFxz4BwXHdp7Pj1efmkgzPSJp92nTPTMsE7sqABVrAnfgcU9yWYxaNL",
			xpub:      "xpub661MyMwAqRbcGNCo71ELTdiNaKTwkY6aFwdw9JG5CH1TX8EzT32Kx4HTuSnnZHg2d2GEsHt8ZHSEGC68mSxcfkA1xaqKzAgSPAHz11yytGK",
		},
		algoEdDSA: {
			priv:      "0d5c4d44f0f07aaa0bf18e039f28ec2131935ed696636f48ec46bab58e66296b",
			chainCode: "b72ad958e75f981589e172fd40cad7536c4b04e5d2866f5a5ec53ce6ed12865a",
			pub:       "001d0a110282f7e440ca24abfd1fcc785c1325cf9e87a0e87a3d3db17f83dc6f49",
			xprv:      "fprv4LsXPWzhTTp9bqsKptKiZ1A66q9rLXXFKorb3CeQBq4Wjd4xcJuWqBndhfkSrMeRaojHBsEv7HoHuGGn5uqWQ43MZFTfuYB6gQgGTdGggTm",
			xpub:      "fpub8sZZXw2wbqVpVJu7iXzJxQpCfrfnVri9u7TNKighc6rua7KjEhj71gQVsivkxG6tV5xNmXLrU3EpaRP8cJZhk9otAfzsZwJsjEqGCjmWEg8",
		},
	}},
	{"backup_with_master_key.zip", "priv_ncw.pem", "2#0Iw0Qov@&QP09p", "SECRET", map[string]expectedKey{
		algoCMPECDSA: {
			pub:  "033f5e4fb621e4cc777e5b9cdc0ef06c7b55042e9ce6c3bf013daab9fba29b37b8",
			xprv: "xprv9s21ZrQH143K2Hrbqf9FU48JZrgBSVyQiTiF4NVSeoRQ6gfNhKLC7qSewjGD67sDevao46VE3rdYEBuaN216a9SdgzC425MpMqoVLEB16TF",
			xpub: "xpub661MyMwAqRbcEmw4wggFqC537tWfqxhG5gdqrku4D8xNyUzXEreSfdm8o1BR6F6fKPDysmcLjrR1Q99AANhVHyk8VDkQNngdE3SYHekMGgJ",
		},
		algoEdDSA: {
			pub:  "00d9952a61b48099a1dec145c16de516551fef6ece2792041c9ccfd1bf8b71ce4b",
			xprv: "fprv4LsXPWzhTTp9aFbbfZmdvZWkeQCaRx7w9YrVkfHPCh1SBypVQ8XdYmGJbCXK5SepZuo9UGTjegUmgaPFunv8vn1TaEggMnaFPXbAmDqSkjZ",
			xpub: "fpub8sZZXw2wbqVpTidPZDSEKyAsDRiWbHJqirTH3BKgcxoq2U5G2XMDjFtAmH9GJekgiEW9o6hYVn8TJvmk64FRYcJiWaZFmpLirqhEThcHu2s",
		},
	}},
}

// recoverFixture recovers one upstream backup and returns its keys by algorithm.
func recoverFixture(t *testing.T, tc recoveryCase) map[string]RecoveredKey {
	t.Helper()
	rsaKey := loadTestKey(t, tc.pem, tc.keyPass)
	keys, err := RestoreKeys(filepath.Join(testDir, tc.zip), rsaKey, MobileShareKey{Passphrase: tc.passphrase})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(tc.keys) {
		t.Fatalf("recovered %d keys, want %d", len(keys), len(tc.keys))
	}
	byAlgorithm := make(map[string]RecoveredKey)
	for _, k := range keys {
		if _, ok := tc.keys[k.Algorithm]; !ok {
			t.Fatalf("unexpected algorithm %s", k.Algorithm)
		}
		if !k.Verified() {
			t.Fatalf("%s: public key mismatch: metadata %s, computed %s", k.Algorithm, k.ExpectedPublicKey, k.ComputedPublicKey)
		}
		byAlgorithm[k.Algorithm] = k
	}
	return byAlgorithm
}

func TestRecovery(t *testing.T) {
	for _, tc := range recoveryCases {
		t.Run(tc.zip, func(t *testing.T) {
			for algo, k := range recoverFixture(t, tc) {
				checkKey(t, k, tc.keys[algo])
			}
		})
	}
}

func checkKey(t *testing.T, k RecoveredKey, want expectedKey) {
	t.Helper()
	if k.KeysetID != 1 {
		t.Errorf("%s: key set %d, want 1", k.Algorithm, k.KeysetID)
	}
	if want.priv != "" && hex.EncodeToString(to32(k.PrivateKey)) != want.priv {
		t.Errorf("%s: private key %x, want %s", k.Algorithm, to32(k.PrivateKey), want.priv)
	}
	if want.chainCode != "" && hex.EncodeToString(k.ChainCode) != want.chainCode {
		t.Errorf("%s: chain code %x, want %s", k.Algorithm, k.ChainCode, want.chainCode)
	}
	if want.pub != "" {
		// The Python tool's get_public_key puts 00 before an ed25519 key.
		pub := publicKeyHex(k.Algorithm, k.PrivateKey)
		if isEdDSA(k.Algorithm) {
			pub = "00" + pub
		}
		if pub != want.pub {
			t.Errorf("%s: public key %s, want %s", k.Algorithm, pub, want.pub)
		}
	}
	if got := extendedPrivateKey(k.Algorithm, k.PrivateKey, k.ChainCode); got != want.xprv {
		t.Errorf("%s: extended private key %s, want %s", k.Algorithm, got, want.xprv)
	}
	if got := ExtendedPublicKey(k.Algorithm, k.PrivateKey, k.ChainCode); got != want.xpub {
		t.Errorf("%s: extended public key %s, want %s", k.Algorithm, got, want.xpub)
	}
}

func TestRecoveryErrors(t *testing.T) {
	backup := filepath.Join(testDir, "backup_new.zip")
	recoveryKey := loadTestKey(t, "priv2.pem", "")

	if _, err := RestoreKeys(backup, recoveryKey, MobileShareKey{Passphrase: "wrong"}); !errors.Is(err, ErrMobileKeyDecrypt) {
		t.Errorf("wrong mobile passphrase: got %v, want %v", err, ErrMobileKeyDecrypt)
	}

	// priv.pem belongs to backup.zip.
	otherKey := loadTestKey(t, "priv.pem", "")
	if _, err := RestoreKeys(backup, otherKey, MobileShareKey{Passphrase: "Thefireblocks1!"}); !errors.Is(err, ErrIncorrectRSAKey) {
		t.Errorf("wrong recovery key: got %v, want %v", err, ErrIncorrectRSAKey)
	}
}

// backup_mobile_rsa.zip is backup_new.zip with the mobile shares re-encrypted
// with the mobile RSA key mobile_priv_enc.pem, so the keys are the same.
func TestRecoveryWithMobileRSAKey(t *testing.T) {
	var want map[string]expectedKey
	for _, tc := range recoveryCases {
		if tc.zip == "backup_new.zip" {
			want = tc.keys
		}
	}
	backup := filepath.Join(testDir, "backup_mobile_rsa.zip")
	recoveryKey := loadTestKey(t, "priv2.pem", "")
	mobileKey := loadTestKey(t, "mobile_priv_enc.pem", "MobileKey1!")

	keys, err := RestoreKeys(backup, recoveryKey, MobileShareKey{RSAKey: mobileKey})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(want) {
		t.Fatalf("recovered %d keys, want %d", len(keys), len(want))
	}
	for _, k := range keys {
		if !k.Verified() {
			t.Fatalf("%s: public key mismatch", k.Algorithm)
		}
		checkKey(t, k, want[k.Algorithm])
	}

	if _, err := parseRSAKey(readTestFile(t, "mobile_priv_enc.pem"), fixedPass("wrong")); err == nil {
		t.Error("mobile key loaded with a wrong passphrase")
	}
	if _, err := RestoreKeys(backup, recoveryKey, MobileShareKey{RSAKey: recoveryKey}); !errors.Is(err, ErrMobileRSADecrypt) {
		t.Errorf("wrong mobile RSA key: got %v, want %v", err, ErrMobileRSADecrypt)
	}
}
