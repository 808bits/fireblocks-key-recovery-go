package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// metadataKeyID returns a key ID for the metadata tests: c is a hex digit.
func metadataKeyID(c string) string {
	return strings.Repeat(c, 8) + "-0000-4000-8000-000000000000"
}

func TestParseMetadata(t *testing.T) {
	cc := strings.Repeat("00", 32)
	a, b, c, d := metadataKeyID("a"), metadataKeyID("b"), metadataKeyID("c"), metadataKeyID("d")
	md, err := parseMetadata([]byte(`{"chainCode": "` + cc + `", "keys": {
		"` + a + `": {"publicKey": "02aa", "algo": "MPC_ECDSA_SECP256K1"},
		"` + b + `": {"publicKey": "", "algo": "MPC_CMP_ECDSA_SECP256K1", "keysetId": 2},
		"` + c + `": {"publicKey": "", "algo": "MPC_EDDSA_ED25519", "keysetId": "3", "chainCode": "` + strings.Repeat("11", 32) + `"},
		"` + d + `": {"publicKey": "", "algo": "MPC_CMP_EDDSA_ED25519"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(md) != 4 {
		t.Fatalf("%d keys, want 4", len(md))
	}
	for keyID, want := range map[string]int{a: 1, b: 2, c: 3, d: 1} {
		if md[keyID].KeysetID != want {
			t.Errorf("key %s: key set %d, want %d", keyID, md[keyID].KeysetID, want)
		}
	}
	if md[a].PublicKey != "02aa" || md[a].Algorithm != algoECDSA {
		t.Errorf("key a: %+v", md[a])
	}
	if got := hex.EncodeToString(md[a].ChainCode); got != cc {
		t.Errorf("key a: chain code %s, want the default", got)
	}
	if got := hex.EncodeToString(md[c].ChainCode); got != strings.Repeat("11", 32) {
		t.Errorf("key c: chain code %s, want its own", got)
	}

	// The old format has one ECDSA key at the top level.
	md, err = parseMetadata([]byte(`{"chainCode": "` + cc + `", "keyId": "` + a + `", "publicKey": "02bb"}`))
	if err != nil {
		t.Fatal(err)
	}
	if k := md[a]; len(md) != 1 || k.PublicKey != "02bb" || k.Algorithm != algoECDSA || k.KeysetID != 1 {
		t.Errorf("old format: %+v", md)
	}
}

func TestParseMetadataErrors(t *testing.T) {
	cc := strings.Repeat("00", 32)
	a := metadataKeyID("a")
	// key is a metadata.json with the one key a.
	key := func(fields string) string {
		return `{"chainCode": "` + cc + `", "keys": {"` + a + `": {` + fields + `}}}`
	}
	for name, tc := range map[string]struct{ json, want string }{
		"not JSON":           {`{`, "parsing metadata.json"},
		"trailing data":      {`{"chainCode": "` + cc + `", "keyId": "` + a + `"} x`, "parsing metadata.json"},
		"bad chain code":     {`{"chainCode": "zz", "keyId": "` + a + `"}`, "chainCode"},
		"short chain code":   {`{"chainCode": "00", "keyId": "` + a + `"}`, "32 bytes"},
		"no chain code":      {`{"keys": {"` + a + `": {"algo": "MPC_ECDSA_SECP256K1"}}}`, "32 bytes"},
		"bad key chain code": {key(`"algo": "MPC_ECDSA_SECP256K1", "chainCode": "zz"`), "chain code of key " + a},
		"short key chain":    {key(`"algo": "MPC_ECDSA_SECP256K1", "chainCode": "00"`), "32 bytes"},
		"no keys":            {`{"chainCode": "` + cc + `", "keys": {}}`, "no keys"},
		"no key ID":          {`{"chainCode": "` + cc + `"}`, "neither keys nor keyId"},
		"unknown algorithm":  {key(`"algo": "MPC_BLS"`), `unsupported signature algorithm "MPC_BLS"`},
		"no algorithm":       {key(``), `unsupported signature algorithm ""`},
		"bad key set":        {key(`"algo": "MPC_ECDSA_SECP256K1", "keysetId": "two"`), "keysetId of key " + a},
		"null key set":       {key(`"algo": "MPC_ECDSA_SECP256K1", "keysetId": null`), "keysetId of key " + a},
		"public key not hex": {key(`"algo": "MPC_ECDSA_SECP256K1", "publicKey": "02zz"`), "public key of key " + a + " is not hex"},
		"key ID not a UUID":  {`{"chainCode": "` + cc + `", "keys": {"key\n1": {"algo": "MPC_ECDSA_SECP256K1"}}}`, `invalid UUID "key\n1"`},
		"old key ID":         {`{"chainCode": "` + cc + `", "keyId": "k"}`, `invalid UUID "k"`},
	} {
		t.Run(name, func(t *testing.T) {
			md, err := parseMetadata([]byte(tc.json))
			if err == nil {
				t.Fatalf("parsed as %+v", md)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// Expected values come from get_player_id in the Python tool.
func TestPlayerIDs(t *testing.T) {
	for _, tc := range []struct{ keyID, cosignerID, want string }{
		{"067681f4-3ae7-eda5-9ab7-4a3cc96c110a", "3429798433", "14730872105709172230"},
		{"f38f7d07-dcca-f811-cd28-9b1832f8cb1a", "923242535", "3965296494226804723"},
		{"{95E24563-2BA2-303B-53EE-E586B436E113}", "1", "5960491669"},
		{"urn:uuid:00000001-0000-0000-0000-000000000000", "0", "16777216"},
	} {
		got, err := cloudPlayerID(tc.keyID, tc.cosignerID)
		if err != nil || got.String() != tc.want {
			t.Errorf("cloudPlayerID(%s, %s) = %v, %v, want %s", tc.keyID, tc.cosignerID, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ deviceID, want string }{
		{"5e3bf3e8-1d2c-4c5a-9a37-2f1e6d0c8b4a", "103611588156716"},
		{"ffeeddccbbaa99887766554433221100", "281401388481450"},
		{"00000000-0001-0000-0000-000000000000", "1"},
	} {
		got, err := mobilePlayerID(tc.deviceID)
		if err != nil || got.String() != tc.want {
			t.Errorf("mobilePlayerID(%s) = %v, %v, want %s", tc.deviceID, got, err, tc.want)
		}
	}

	for _, id := range []string{"", "067681f4", "067681f4-3ae7-eda5-9ab7-4a3cc96c110a00", "g67681f4-3ae7-eda5-9ab7-4a3cc96c110a"} {
		if _, err := cloudPlayerID(id, "1"); err == nil {
			t.Errorf("cloudPlayerID accepted key ID %q", id)
		}
		if _, err := mobilePlayerID(id); err == nil {
			t.Errorf("mobilePlayerID accepted device ID %q", id)
		}
	}
	for _, cosigner := range []string{"", "abc", "12.5", "0x10"} {
		if _, err := cloudPlayerID("067681f4-3ae7-eda5-9ab7-4a3cc96c110a", cosigner); err == nil {
			t.Errorf("cloudPlayerID accepted cosigner ID %q", cosigner)
		}
	}
}

// pkcs7Unpad behaves like the Python tool's _unpad, which accepts a zero
// last byte as "no padding".
func TestPKCS7Unpad(t *testing.T) {
	block := func(tail ...byte) []byte {
		return append(bytes.Repeat([]byte{0xaa}, 16-len(tail)), tail...)
	}
	for name, tc := range map[string]struct {
		in   []byte
		want int // length after unpadding, -1 for an error
	}{
		"one byte":      {block(1), 15},
		"three bytes":   {block(3, 3, 3), 13},
		"whole block":   {bytes.Repeat([]byte{16}, 16), 0},
		"zero":          {block(0), 16},
		"too long":      {block(17), -1},
		"inconsistent":  {block(2, 3), -1},
		"longer than b": {[]byte{5, 5, 5}, -1},
		"empty":         {nil, -1},
	} {
		got, err := pkcs7Unpad(tc.in)
		switch {
		case tc.want < 0 && err == nil:
			t.Errorf("%s: unpadded to %x, want an error", name, got)
		case tc.want >= 0 && (err != nil || len(got) != tc.want):
			t.Errorf("%s: got %d bytes, error %v, want %d bytes", name, len(got), err, tc.want)
		}
	}
}

func TestMobileShareValue(t *testing.T) {
	share := bytes.Repeat([]byte{0xab}, 32)
	want := new(big.Int).SetBytes(share)
	prefixed := func(algo uint32) []byte {
		return append(binary.LittleEndian.AppendUint32(nil, algo), share...)
	}
	asJSON := func(b []byte) []byte {
		return []byte(`{"key": "` + hex.EncodeToString(b) + `", "other": 1}`)
	}
	for name, tc := range map[string]struct {
		data []byte
		algo string
	}{
		"raw":                {share, algoECDSA},
		"prefixed ECDSA":     {prefixed(0), algoECDSA},
		"prefixed CMP ECDSA": {prefixed(0), algoCMPECDSA},
		"prefixed EdDSA":     {prefixed(1), algoEdDSA},
		"prefixed CMP EdDSA": {prefixed(1), algoCMPEdDSA},
		"JSON":               {asJSON(share), algoEdDSA},
		"JSON, prefixed":     {asJSON(prefixed(1)), algoEdDSA},
	} {
		got, err := mobileShareValue(tc.data, tc.algo)
		if err != nil || got.Cmp(want) != 0 {
			t.Errorf("%s: got %x, %v, want %x", name, got, err, want)
		}
	}

	for name, tc := range map[string]struct {
		data []byte
		algo string
	}{
		"EdDSA share for ECDSA key": {prefixed(1), algoECDSA},
		"ECDSA share for EdDSA key": {prefixed(0), algoCMPEdDSA},
		"unknown algorithm":         {prefixed(7), algoECDSA},
		"JSON, wrong algorithm":     {asJSON(prefixed(0)), algoEdDSA},
	} {
		if got, err := mobileShareValue(tc.data, tc.algo); err == nil {
			t.Errorf("%s: got %x, want an error", name, got)
		}
	}

	// JSON without a usable "key" is taken as the share bytes themselves,
	// as the Python tool does.
	for _, data := range []string{`{"key": "xyz"}`, `{"nokey": "00"}`, `[1, 2]`} {
		got, err := mobileShareValue([]byte(data), algoECDSA)
		if err != nil || got.Cmp(new(big.Int).SetBytes([]byte(data))) != 0 {
			t.Errorf("%s: got %x, %v", data, got, err)
		}
	}
}

func TestCombineShares(t *testing.T) {
	share := func(id, value int64) playerShare {
		return playerShare{big.NewInt(id), big.NewInt(value)}
	}
	// f(x) = 5 + 3x, so f(0) = 5.
	got, err := combineShares(algoECDSA, []playerShare{share(2, 11), share(7, 26)})
	if err != nil || got.Int64() != 5 {
		t.Errorf("Lagrange: got %v, %v, want 5", got, err)
	}
	got, err = combineShares(algoEdDSA, []playerShare{share(2, 11), share(7, 26)})
	if err != nil || got.Int64() != 5 {
		t.Errorf("Lagrange on ed25519: got %v, %v, want 5", got, err)
	}
	got, err = combineShares(algoCMPECDSA, []playerShare{share(2, 11), share(7, 26)})
	if err != nil || got.Int64() != 37 {
		t.Errorf("CMP: got %v, %v, want 37", got, err)
	}
	// The sum wraps around the group order.
	orderMinusOne := new(big.Int).Sub(ed25519Order, big.NewInt(1))
	got, err = combineShares(algoCMPEdDSA, []playerShare{{big.NewInt(1), orderMinusOne}, share(2, 3)})
	if err != nil || got.Int64() != 2 {
		t.Errorf("CMP on ed25519: got %v, %v, want 2", got, err)
	}

	// Zero is not a private key. f(x) = 4x, so f(0) = 0.
	if got, err := combineShares(algoECDSA, []playerShare{share(2, 8), share(7, 28)}); err == nil {
		t.Errorf("Lagrange: zero accepted as the key %v", got)
	}
	if got, err := combineShares(algoCMPEdDSA, []playerShare{{big.NewInt(1), orderMinusOne}, share(2, 1)}); err == nil {
		t.Errorf("CMP: zero accepted as the key %v", got)
	}

	// Player IDs that are equal modulo the group order cannot be combined.
	for _, algo := range []string{algoECDSA, algoCMPECDSA, algoEdDSA, algoCMPEdDSA} {
		same := []playerShare{share(2, 11), share(7, 26), share(2, 11)}
		if got, err := combineShares(algo, same); err == nil {
			t.Errorf("%s: duplicate player ID combined to %v", algo, got)
		}
		wrapped := new(big.Int).Add(big.NewInt(2), curveOrder(algo))
		congruent := []playerShare{share(2, 11), {wrapped, big.NewInt(26)}}
		if got, err := combineShares(algo, congruent); err == nil {
			t.Errorf("%s: congruent player IDs combined to %v", algo, got)
		}
	}
}

// The tests below build their own backups, to reach cases the upstream
// fixtures do not have. Shares are encrypted for testdata/priv2.pem and the
// mobile passphrase is testPassphrase.

const (
	testCosignerA  = "3429798433"
	testCosignerB  = "923242535"
	testDeviceID   = "5e3bf3e8-1d2c-4c5a-9a37-2f1e6d0c8b4a"
	testUserID     = "a1b2c3d4-0000-4000-8000-123456789abc"
	testPassphrase = "Test passphrase 1!"
	testChainCode  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

// testKey describes one signing key of a backup built by a test.
type testKey struct {
	id        string
	algo      string
	priv      string // hex
	publicKey string // for metadata.json. Empty means the key's real one.
	keysetID  any    // for metadata.json when not nil
	chainCode string // the key's own chain code, hex
	mobile    string // form of the mobile share: "", "prefixed" or "json"
}

func (k testKey) privateKey() *big.Int {
	priv, ok := new(big.Int).SetString(k.priv, 16)
	if !ok {
		panic("bad test key " + k.priv)
	}
	return priv
}

var (
	testKeyECDSA    = testKey{id: "11111111-aaaa-4bbb-8ccc-000000000001", algo: algoECDSA, priv: "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"}
	testKeyEdDSA    = testKey{id: "22222222-aaaa-4bbb-8ccc-000000000002", algo: algoEdDSA, priv: "0a5c3e1f9b7d2468ace013579bdf02468ace13579bdf02468ace13579bdf0246", mobile: "prefixed"}
	testKeyCMPECDSA = testKey{id: "33333333-aaaa-4bbb-8ccc-000000000003", algo: algoCMPECDSA, priv: "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef", mobile: "json"}
	testKeyCMPEdDSA = testKey{id: "44444444-aaaa-4bbb-8ccc-000000000004", algo: algoCMPEdDSA, priv: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", mobile: "prefixed"}
)

type zipEntry struct {
	name string
	data []byte
}

func writeZip(t *testing.T, entries []zipEntry) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backup.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// splitKey makes one share per player the way the key's algorithm combines
// them: additive shares for CMP, points on a polynomial for the older MPC.
func splitKey(algo string, priv *big.Int, ids []*big.Int) []*big.Int {
	q := curveOrder(algo)
	a1, _ := new(big.Int).SetString("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8", 16)
	a2, _ := new(big.Int).SetString("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89", 16)
	shares := make([]*big.Int, len(ids))
	if algo == algoCMPECDSA || algo == algoCMPEdDSA {
		shares[0] = new(big.Int).Mod(a1, q)
		shares[1] = new(big.Int).Mod(a2, q)
		last := new(big.Int).Sub(priv, shares[0])
		shares[2] = last.Sub(last, shares[1]).Mod(last, q)
		return shares
	}
	for i, x := range ids {
		// f(x) = priv + a1*x + a2*x^2
		y := new(big.Int).Mul(a2, x)
		y.Add(y, a1).Mul(y, x).Add(y, priv)
		shares[i] = y.Mod(y, q)
	}
	return shares
}

func mobileShareFile(t *testing.T, keyID, deviceID string, plain []byte) []byte {
	t.Helper()
	wrapKey, err := pbkdf2.Key(sha1.New, testPassphrase, []byte(testUserID), 10000, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(bytes.Clone(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(padded, padded)
	data, err := json.Marshal(map[string]string{
		"keyId": keyID, "userId": testUserID, "deviceId": deviceID, "encryptedKey": hex.EncodeToString(padded),
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// buildBackup returns the entries of a backup holding the given keys: two
// cloud shares and one mobile share per key, then metadata.json.
func buildBackup(t *testing.T, keys ...testKey) []zipEntry {
	t.Helper()
	pub := &loadTestKey(t, "priv2.pem", "").PublicKey
	type keyMetadata struct {
		PublicKey string `json:"publicKey"`
		Algo      string `json:"algo"`
		ChainCode string `json:"chainCode,omitempty"`
		KeysetID  any    `json:"keysetId,omitempty"`
	}
	metadata := struct {
		ChainCode string                 `json:"chainCode"`
		Keys      map[string]keyMetadata `json:"keys"`
	}{testChainCode, map[string]keyMetadata{}}

	var entries []zipEntry
	for _, k := range keys {
		var ids []*big.Int
		for _, cosigner := range []string{testCosignerA, testCosignerB} {
			id, err := cloudPlayerID(k.id, cosigner)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		id, err := mobilePlayerID(testDeviceID)
		if err != nil {
			t.Fatal(err)
		}
		shares := splitKey(k.algo, k.privateKey(), append(ids, id))

		for i, cosigner := range []string{testCosignerA, testCosignerB} {
			encrypted, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, to32(shares[i]), nil)
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, zipEntry{cosigner + "_" + k.id, encrypted})
		}
		plain := to32(shares[2])
		switch k.mobile {
		case "prefixed":
			plain = append(binary.LittleEndian.AppendUint32(nil, algorithmEnum[k.algo]), plain...)
		case "json":
			plain = []byte(`{"key":"` + hex.EncodeToString(plain) + `"}`)
		}
		entries = append(entries, zipEntry{"MOBILE_" + k.id, mobileShareFile(t, k.id, testDeviceID, plain)})

		km := keyMetadata{PublicKey: k.publicKey, Algo: k.algo, ChainCode: k.chainCode, KeysetID: k.keysetID}
		if km.PublicKey == "" {
			km.PublicKey = publicKeyHex(k.algo, k.privateKey())
		}
		metadata.Keys[k.id] = km
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return append(entries, zipEntry{metadataLocation, data})
}

func restoreTestBackup(t *testing.T, entries []zipEntry) ([]RecoveredKey, error) {
	t.Helper()
	return RestoreKeys(writeZip(t, entries), loadTestKey(t, "priv2.pem", ""), MobileShareKey{Passphrase: testPassphrase})
}

// All four algorithms, the three forms of a mobile share, key sets and
// per-key chain codes.
func TestRestoreKeysBuilt(t *testing.T) {
	ownChainCode := strings.Repeat("c5", 32)
	cmpECDSA, cmpEdDSA := testKeyCMPECDSA, testKeyCMPEdDSA
	cmpECDSA.keysetID, cmpECDSA.chainCode = 2, ownChainCode
	cmpEdDSA.keysetID = "2"

	keys, err := restoreTestBackup(t, buildBackup(t, cmpECDSA, testKeyECDSA, cmpEdDSA, testKeyEdDSA))
	if err != nil {
		t.Fatal(err)
	}
	// By key set, then EdDSA before ECDSA.
	want := []testKey{testKeyEdDSA, testKeyECDSA, cmpEdDSA, cmpECDSA}
	if len(keys) != len(want) {
		t.Fatalf("recovered %d keys, want %d", len(keys), len(want))
	}
	for i, k := range keys {
		w := want[i]
		if k.KeyID != w.id || k.Algorithm != w.algo {
			t.Fatalf("key %d is %s %s, want %s %s", i, k.Algorithm, k.KeyID, w.algo, w.id)
		}
		if !k.Verified() || k.PrivateKey.Cmp(w.privateKey()) != 0 {
			t.Errorf("%s: recovered %x, want %s", k.Algorithm, k.PrivateKey, w.priv)
		}
		if k.ComputedPublicKey != k.ExpectedPublicKey || k.ComputedPublicKey != publicKeyHex(w.algo, w.privateKey()) {
			t.Errorf("%s: public keys %s and %s", k.Algorithm, k.ComputedPublicKey, k.ExpectedPublicKey)
		}
		wantSet, wantChain := 1, testChainCode
		if i >= 2 {
			wantSet = 2
		}
		if w.chainCode != "" {
			wantChain = w.chainCode
		}
		if k.KeysetID != wantSet || hex.EncodeToString(k.ChainCode) != wantChain {
			t.Errorf("%s: key set %d, chain code %x, want %d, %s", k.Algorithm, k.KeysetID, k.ChainCode, wantSet, wantChain)
		}
	}
}

// Shares that combine to zero are refused, even when metadata.json names
// the matching "public key".
func TestRestoreKeysZeroKey(t *testing.T) {
	for _, k := range []testKey{testKeyECDSA, testKeyEdDSA, testKeyCMPECDSA, testKeyCMPEdDSA} {
		k.priv = "00"
		_, err := restoreTestBackup(t, buildBackup(t, k))
		if want := "key " + k.id + ": shares combine to zero"; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", k.algo, err, want)
		}
	}
}

// Keys come back ordered by key set, then EdDSA before ECDSA, then by key
// ID, whatever their order in the backup.
func TestRestoreKeysOrder(t *testing.T) {
	inSet := func(k testKey, set int) testKey {
		k.keysetID = set
		return k
	}
	sameAlgo := testKeyECDSA
	sameAlgo.id = "aaaaaaaa-aaaa-4bbb-8ccc-00000000000a"
	sameAlgo.priv = testKeyCMPECDSA.priv
	want := []testKey{
		testKeyCMPEdDSA, // key set 1 when metadata.json names none
		testKeyECDSA,
		sameAlgo,
		inSet(testKeyEdDSA, 2),
		inSet(testKeyCMPECDSA, 2),
	}
	keys, err := restoreTestBackup(t, buildBackup(t, want[4], want[2], want[0], want[3], want[1]))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(want) {
		t.Fatalf("recovered %d keys, want %d", len(keys), len(want))
	}
	for i, k := range keys {
		if k.KeyID != want[i].id {
			t.Errorf("key %d is %s (%s, key set %d), want %s", i, k.KeyID, k.Algorithm, k.KeysetID, want[i].id)
		}
		if !k.Verified() || k.PrivateKey.Cmp(want[i].privateKey()) != 0 {
			t.Errorf("key %s was not recovered", k.KeyID)
		}
	}
}

// A key whose shares do not give the public key in metadata.json is reported
// without a private key, and the other keys are still recovered.
func TestRestoreKeysPublicKeyMismatch(t *testing.T) {
	other := publicKeyHex(algoECDSA, big.NewInt(12345))
	tampered := testKeyECDSA
	tampered.publicKey = other

	keys, err := restoreTestBackup(t, buildBackup(t, tampered, testKeyCMPEdDSA))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("recovered %d keys, want 2", len(keys))
	}
	bad, good := keys[0], keys[1]
	if bad.Algorithm != algoECDSA {
		bad, good = good, bad
	}
	if !good.Verified() || good.Algorithm != algoCMPEdDSA {
		t.Errorf("untouched key: %+v", good)
	}
	if bad.Verified() || bad.PrivateKey != nil {
		t.Errorf("key with a wrong public key was verified: %+v", bad)
	}
	if bad.ExpectedPublicKey != other || bad.ComputedPublicKey != publicKeyHex(algoECDSA, testKeyECDSA.privateKey()) {
		t.Errorf("public keys reported as %s and %s", bad.ExpectedPublicKey, bad.ComputedPublicKey)
	}

	// The comparison ignores the case of the hex digits.
	upper := testKeyECDSA
	upper.publicKey = strings.ToUpper(publicKeyHex(algoECDSA, testKeyECDSA.privateKey()))
	keys, err = restoreTestBackup(t, buildBackup(t, upper))
	if err != nil || len(keys) != 1 || !keys[0].Verified() {
		t.Errorf("upper case public key: %+v, %v", keys, err)
	}
}

// Entries that are not shares of a key in metadata.json are skipped.
func TestRestoreKeysIgnoresOtherEntries(t *testing.T) {
	entries := buildBackup(t, testKeyECDSA, testKeyCMPEdDSA)
	entries = append(entries,
		zipEntry{"folder/", nil},
		zipEntry{"README", []byte("no underscore, and more than one key")},
		zipEntry{"notes_for_auditors.txt", []byte("hello")},
		zipEntry{"__MACOSX/._metadata.json", []byte{0, 5, 22, 7}},
		zipEntry{testCosignerA + "_99999999-aaaa-4bbb-8ccc-000000000009", []byte("share of a key that is not in metadata")},
	)
	keys, err := restoreTestBackup(t, entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !keys[0].Verified() || !keys[1].Verified() {
		t.Errorf("recovered %+v", keys)
	}
}

func TestRestoreKeysErrors(t *testing.T) {
	recoveryKey := loadTestKey(t, "priv2.pem", "")
	base := func() []zipEntry { return buildBackup(t, testKeyECDSA, testKeyCMPEdDSA) }
	find := func(entries []zipEntry, name string) *zipEntry {
		for i := range entries {
			if entries[i].name == name {
				return &entries[i]
			}
		}
		t.Fatalf("no entry %s", name)
		return nil
	}
	mobileName := "MOBILE_" + testKeyECDSA.id
	cloudName := testCosignerA + "_" + testKeyECDSA.id
	share := bytes.Repeat([]byte{0x42}, 32)

	for name, tc := range map[string]struct {
		entries func() []zipEntry
		want    string // part of the error
		is      error
	}{
		"no metadata": {func() []zipEntry {
			e := base()
			return e[:len(e)-1]
		}, "does not contain metadata.json", nil},
		"entry twice": {func() []zipEntry {
			e := base()
			return append(e, e[0])
		}, "more than once", nil},
		"metadata twice": {func() []zipEntry {
			e := base()
			return append(e, e[len(e)-1])
		}, "more than once", nil},
		"mobile share of an unknown key": {func() []zipEntry {
			return append(base(), zipEntry{"MOBILE_x", mobileShareFile(t, "no-such-key", testDeviceID, share)})
		}, "found key id no-such-key in zip file", nil},
		"key without shares": {func() []zipEntry {
			e := base()
			var kept []zipEntry
			for _, entry := range e {
				if !strings.HasSuffix(entry.name, testKeyECDSA.id) {
					kept = append(kept, entry)
				}
			}
			return kept
		}, "contains key id " + testKeyECDSA.id + ", which wasn't found in zip file", nil},
		"same player twice": {func() []zipEntry {
			e := base()
			return append(e, zipEntry{"0" + cloudName, find(e, cloudName).data})
		}, "two shares belong to the same player", nil},
		"entry too large": {func() []zipEntry {
			return append(base(), zipEntry{"7_" + testKeyECDSA.id, make([]byte, maxEntrySize+1)})
		}, "too large", nil},
		"mobile share too large": {func() []zipEntry {
			return append(base(), zipEntry{"MOBILE_big", make([]byte, maxEntrySize+1)})
		}, "MOBILE_big is too large", nil},
		"metadata too large": {func() []zipEntry {
			e := base()
			find(e, metadataLocation).data = append(find(e, metadataLocation).data, bytes.Repeat([]byte{' '}, maxEntrySize)...)
			return e
		}, "too large", nil},
		"bad metadata": {func() []zipEntry {
			e := base()
			find(e, metadataLocation).data = []byte("{}")
			return e
		}, "neither keys nor keyId", nil},
		"mobile share is not JSON": {func() []zipEntry {
			e := base()
			find(e, mobileName).data = []byte("nope")
			return e
		}, "parsing " + mobileName, nil},
		"mobile share is not hex": {func() []zipEntry {
			e := base()
			find(e, mobileName).data = []byte(`{"keyId": "` + testKeyECDSA.id + `", "encryptedKey": "zz"}`)
			return e
		}, "", ErrMobileKeyDecrypt},
		"mobile share is truncated": {func() []zipEntry {
			e := base()
			find(e, mobileName).data = []byte(`{"keyId": "` + testKeyECDSA.id + `", "userId": "` + testUserID + `", "encryptedKey": "00112233"}`)
			return e
		}, "", ErrMobileKeyDecrypt},
		"mobile share is empty": {func() []zipEntry {
			e := base()
			find(e, mobileName).data = []byte(`{"keyId": "` + testKeyECDSA.id + `", "encryptedKey": ""}`)
			return e
		}, "", ErrMobileKeyDecrypt},
		"mobile share for the other algorithm": {func() []zipEntry {
			e := base()
			plain := append(binary.LittleEndian.AppendUint32(nil, 1), share...)
			find(e, mobileName).data = mobileShareFile(t, testKeyECDSA.id, testDeviceID, plain)
			return e
		}, "does not match " + algoECDSA, nil},
		"bad device ID": {func() []zipEntry {
			e := base()
			find(e, mobileName).data = mobileShareFile(t, testKeyECDSA.id, "my phone", share)
			return e
		}, "invalid UUID", nil},
		"bad cosigner ID": {func() []zipEntry {
			e := base()
			return append(e, zipEntry{"cloud_" + testKeyECDSA.id, find(e, cloudName).data})
		}, `invalid cosigner ID "cloud"`, nil},
		"cloud share for another RSA key": {func() []zipEntry {
			e := base()
			find(e, cloudName).data = bytes.Repeat([]byte{1}, 256)
			return e
		}, "decrypting " + cloudName, ErrIncorrectRSAKey},
	} {
		t.Run(name, func(t *testing.T) {
			keys, err := RestoreKeys(writeZip(t, tc.entries()), recoveryKey, MobileShareKey{Passphrase: testPassphrase})
			if err == nil {
				t.Fatalf("recovered %+v", keys)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error %q is not %q", err, tc.is)
			}
		})
	}

	// A share whose bytes changed after the ZIP was written fails the
	// ZIP checksum.
	path := writeZip(t, base())
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	offset, err := zr.File[0].DataOffset()
	zr.Close()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[offset+40] ^= 0xff
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreKeys(path, recoveryKey, MobileShareKey{Passphrase: testPassphrase}); err == nil || !strings.Contains(err.Error(), "reading "+cloudName) {
		t.Errorf("corrupt ZIP entry: got %v", err)
	}

	path = writeZip(t, base())
	if _, err := RestoreKeys(path, recoveryKey, MobileShareKey{Passphrase: "not " + testPassphrase}); !errors.Is(err, ErrMobileKeyDecrypt) {
		t.Errorf("wrong mobile passphrase: got %v, want %v", err, ErrMobileKeyDecrypt)
	}
	if _, err := RestoreKeys(path, loadTestKey(t, "priv.pem", ""), MobileShareKey{Passphrase: testPassphrase}); !errors.Is(err, ErrIncorrectRSAKey) {
		t.Errorf("wrong recovery key: got %v, want %v", err, ErrIncorrectRSAKey)
	}
	if _, err := RestoreKeys(filepath.Join(testDir, "priv.pem"), recoveryKey, MobileShareKey{}); err == nil {
		t.Error("a PEM file was read as a backup")
	}
	if _, err := RestoreKeys(filepath.Join(t.TempDir(), "missing.zip"), recoveryKey, MobileShareKey{}); err == nil {
		t.Error("a missing file was read as a backup")
	}
}
