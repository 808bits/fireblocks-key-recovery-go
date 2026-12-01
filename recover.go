package main

import (
	"archive/zip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

const metadataLocation = "metadata.json"

// maxEntrySize bounds how much is read from one ZIP entry. Shares and
// metadata are a few kilobytes at most.
const maxEntrySize = 1 << 20

// Algorithm identifiers that prefix 36-byte mobile shares.
var algorithmEnum = map[string]uint32{
	algoECDSA:    0,
	algoCMPECDSA: 0,
	algoEdDSA:    1,
	algoCMPEdDSA: 1,
}

var (
	ErrRSAKeyImport       = errors.New("failed to import RSA key")
	ErrIncorrectRSAKey    = errors.New("the recovery private key does not match this backup")
	ErrMobileKeyDecrypt   = errors.New("failed to decrypt mobile key")
	ErrMobileRSAKeyImport = errors.New("failed to import mobile RSA key")
	ErrMobileRSADecrypt   = errors.New("failed to decrypt mobile key with mobile RSA key")
)

type signingKeyMetadata struct {
	PublicKey string
	Algorithm string
	ChainCode []byte
	KeysetID  int
}

// RecoveredKey is one signing key rebuilt from the backup shares.
type RecoveredKey struct {
	KeyID      string
	KeysetID   int
	Algorithm  string
	PrivateKey *big.Int // nil when the computed public key did not match metadata
	ChainCode  []byte
	// Public keys as hex: from metadata.json, and computed from the recovered private key.
	ExpectedPublicKey string
	ComputedPublicKey string
}

func (k RecoveredKey) Verified() bool { return k.PrivateKey != nil }

// MobileShareKey selects how MOBILE_* shares are decrypted: with the owner's
// recovery passphrase, or with a mobile RSA private key.
type MobileShareKey struct {
	Passphrase string
	RSAKey     *rsa.PrivateKey
}

func parseMetadata(data []byte) (map[string]signingKeyMetadata, error) {
	type keyEntry struct {
		PublicKey string `json:"publicKey"`
		Algo      string `json:"algo"`
		ChainCode string `json:"chainCode"`
		// A number or a numeric string. Defaults to 1.
		KeysetID json.RawMessage `json:"keysetId"`
	}
	var obj struct {
		ChainCode string              `json:"chainCode"`
		Keys      map[string]keyEntry `json:"keys"`
		// Old format: a single ECDSA key.
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", metadataLocation, err)
	}
	defaultChainCode, err := hex.DecodeString(obj.ChainCode)
	if err != nil {
		return nil, fmt.Errorf("parsing %s chainCode: %w", metadataLocation, err)
	}
	if obj.Keys == nil {
		if obj.KeyID == "" {
			return nil, fmt.Errorf("%s has neither keys nor keyId", metadataLocation)
		}
		obj.Keys = map[string]keyEntry{obj.KeyID: {PublicKey: obj.PublicKey, Algo: algoECDSA}}
	}
	if len(obj.Keys) == 0 {
		return nil, fmt.Errorf("%s contains no keys", metadataLocation)
	}

	keys := make(map[string]signingKeyMetadata, len(obj.Keys))
	for keyID, md := range obj.Keys {
		// Key IDs are UUIDs, public keys are hex and the algorithm is one of
		// four names. These values are printed later, so checking them here
		// also keeps arbitrary text from a backup off the terminal.
		if _, err := parseUUID(keyID); err != nil {
			return nil, fmt.Errorf("key ID in %s: %w", metadataLocation, err)
		}
		if _, err := hex.DecodeString(md.PublicKey); err != nil {
			return nil, fmt.Errorf("public key of key %s is not hex", keyID)
		}
		if _, ok := algorithmEnum[md.Algo]; !ok {
			return nil, fmt.Errorf("%s contains unsupported signature algorithm %q", metadataLocation, md.Algo)
		}
		// A key may have its own chain code. Otherwise the top-level one is used.
		chainCode := defaultChainCode
		if md.ChainCode != "" {
			if chainCode, err = hex.DecodeString(md.ChainCode); err != nil {
				return nil, fmt.Errorf("parsing chain code of key %s: %w", keyID, err)
			}
		}
		if len(chainCode) != 32 {
			return nil, fmt.Errorf("key %s: chain code must be 32 bytes", keyID)
		}
		keysetID := 1
		if md.KeysetID != nil {
			if keysetID, err = strconv.Atoi(strings.Trim(string(md.KeysetID), `"`)); err != nil {
				return nil, fmt.Errorf("parsing keysetId of key %s: %w", keyID, err)
			}
		}
		keys[keyID] = signingKeyMetadata{PublicKey: md.PublicKey, Algorithm: md.Algo, ChainCode: chainCode, KeysetID: keysetID}
	}
	return keys, nil
}

// parseUUID accepts the same spellings as Python's uuid.UUID.
func parseUUID(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "urn:uuid:")
	s = strings.Trim(s, "{}")
	s = strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("invalid UUID %q", s)
	}
	return b, nil
}

// cloudPlayerID is cosignerID << 32 | first 4 bytes of the key ID UUID read as little-endian.
func cloudPlayerID(keyID, cosignerID string) (*big.Int, error) {
	u, err := parseUUID(keyID)
	if err != nil {
		return nil, err
	}
	id, ok := new(big.Int).SetString(cosignerID, 10)
	if !ok {
		return nil, fmt.Errorf("invalid cosigner ID %q", cosignerID)
	}
	id.Lsh(id, 32)
	return id.Or(id, new(big.Int).SetUint64(uint64(binary.LittleEndian.Uint32(u[:4])))), nil
}

// mobilePlayerID is the first 6 bytes of the device UUID read as big-endian.
func mobilePlayerID(deviceID string) (*big.Int, error) {
	u, err := parseUUID(deviceID)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(u[:6]), nil
}

// pkcs7Unpad mirrors the Python tool's _unpad.
func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty plaintext")
	}
	n := int(b[len(b)-1])
	if n > aes.BlockSize || n > len(b) {
		return nil, errors.New("input is not padded or padding is corrupt")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("input is not padded or padding is corrupt")
		}
	}
	return b[:len(b)-n], nil
}

func decryptMobileShareWithPassphrase(passphrase, userID string, encrypted []byte) ([]byte, error) {
	wrapKey, err := pbkdf2.Key(sha1.New, passphrase, []byte(userID), 10000, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	if len(encrypted) == 0 || len(encrypted)%aes.BlockSize != 0 {
		return nil, errors.New("encrypted key is not a multiple of the AES block size")
	}
	plain := make([]byte, len(encrypted))
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(plain, encrypted)
	return pkcs7Unpad(plain)
}

func decryptMobileShare(mobile MobileShareKey, userID string, encrypted []byte) ([]byte, error) {
	if mobile.RSAKey == nil {
		data, err := decryptMobileShareWithPassphrase(mobile.Passphrase, userID, encrypted)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMobileKeyDecrypt, err)
		}
		return data, nil
	}
	data, err := rsa.DecryptOAEP(sha256.New(), nil, mobile.RSAKey, encrypted, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMobileRSADecrypt, err)
	}
	return data, nil
}

// mobileShareValue turns a decrypted mobile share into the share integer.
func mobileShareValue(data []byte, algo string) (*big.Int, error) {
	// Some shares are a JSON object whose "key" field holds the hex share.
	var wrapped struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(data, &wrapped) == nil && wrapped.Key != "" {
		if b, err := hex.DecodeString(wrapped.Key); err == nil {
			data = b
		}
	}
	// 36 bytes: 4-byte little-endian algorithm identifier, then the share.
	if len(data) == 36 {
		if binary.LittleEndian.Uint32(data[:4]) != algorithmEnum[algo] {
			return nil, fmt.Errorf("mobile share algorithm %d does not match %s", binary.LittleEndian.Uint32(data[:4]), algo)
		}
		data = data[4:]
	}
	return new(big.Int).SetBytes(data), nil
}

type playerShare struct {
	ID    *big.Int
	Value *big.Int
}

// RestoreKeys decrypts every share in the backup ZIP and rebuilds each signing key.
func RestoreKeys(zipPath string, recoveryKey *rsa.PrivateKey, mobile MobileShareKey) ([]RecoveredKey, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	files := make(map[string]*zip.File)
	for _, f := range zr.File {
		if files[f.Name] != nil {
			return nil, fmt.Errorf("backup %s contains %s more than once", zipPath, f.Name)
		}
		files[f.Name] = f
	}
	if files[metadataLocation] == nil {
		return nil, fmt.Errorf("backup %s does not contain %s", zipPath, metadataLocation)
	}
	data, err := readZipFile(files[metadataLocation])
	if err != nil {
		return nil, err
	}
	signingKeys, err := parseMetadata(data)
	if err != nil {
		return nil, err
	}

	shares := make(map[string][]playerShare)
	for _, f := range zr.File {
		name := f.Name
		switch {
		case name == metadataLocation || strings.HasSuffix(name, "/"):
			continue
		case strings.HasPrefix(name, "MOBILE"):
			var obj struct {
				KeyID        string `json:"keyId"`
				UserID       string `json:"userId"`
				DeviceID     string `json:"deviceId"`
				EncryptedKey string `json:"encryptedKey"`
			}
			data, err := readZipFile(f)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(data, &obj); err != nil {
				return nil, fmt.Errorf("parsing %s: %w", name, err)
			}
			md, ok := signingKeys[obj.KeyID]
			if !ok {
				return nil, fmt.Errorf("found key id %s in zip file, but it doesn't exist in %s", obj.KeyID, metadataLocation)
			}
			encrypted, err := hex.DecodeString(obj.EncryptedKey)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrMobileKeyDecrypt, err)
			}
			data, err = decryptMobileShare(mobile, obj.UserID, encrypted)
			if err != nil {
				return nil, err
			}
			value, err := mobileShareValue(data, md.Algorithm)
			if err != nil {
				return nil, err
			}
			id, err := mobilePlayerID(obj.DeviceID)
			if err != nil {
				return nil, err
			}
			shares[obj.KeyID] = append(shares[obj.KeyID], playerShare{id, value})
		default:
			cosignerID, keyID, found := strings.Cut(name, "_")
			if !found {
				// Old format: the backup holds a single ECDSA key and files are named by cosigner.
				if len(signingKeys) != 1 {
					continue
				}
				for keyID = range signingKeys {
				}
			}
			if _, ok := signingKeys[keyID]; !ok {
				continue
			}
			encrypted, err := readZipFile(f)
			if err != nil {
				return nil, err
			}
			data, err := rsa.DecryptOAEP(sha1.New(), nil, recoveryKey, encrypted, nil)
			if err != nil {
				return nil, fmt.Errorf("%w (decrypting %s: %v)", ErrIncorrectRSAKey, name, err)
			}
			id, err := cloudPlayerID(keyID, cosignerID)
			if err != nil {
				return nil, err
			}
			shares[keyID] = append(shares[keyID], playerShare{id, new(big.Int).SetBytes(data)})
		}
	}

	for keyID := range signingKeys {
		if _, ok := shares[keyID]; !ok {
			return nil, fmt.Errorf("%s contains key id %s, which wasn't found in zip file", metadataLocation, keyID)
		}
	}

	var result []RecoveredKey
	for keyID, keyShares := range shares {
		md := signingKeys[keyID]
		priv, err := combineShares(md.Algorithm, keyShares)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", keyID, err)
		}
		pub := publicKeyHex(md.Algorithm, priv)
		k := RecoveredKey{
			KeyID:             keyID,
			Algorithm:         md.Algorithm,
			KeysetID:          md.KeysetID,
			ChainCode:         md.ChainCode,
			ExpectedPublicKey: md.PublicKey,
			ComputedPublicKey: pub,
		}
		if strings.EqualFold(pub, md.PublicKey) {
			k.PrivateKey = priv
		}
		result = append(result, k)
	}
	// Fixed output order: by key set, then EdDSA keys first, as the Python
	// tool usually prints them, then by key ID.
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.KeysetID != b.KeysetID {
			return a.KeysetID < b.KeysetID
		}
		if isEdDSA(a.Algorithm) != isEdDSA(b.Algorithm) {
			return isEdDSA(a.Algorithm)
		}
		return a.KeyID < b.KeyID
	})
	return result, nil
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxEntrySize+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", f.Name, err)
	}
	if len(data) > maxEntrySize {
		return nil, fmt.Errorf("%s is too large for a backup entry", f.Name)
	}
	return data, nil
}

// combineShares rebuilds the private key: CMP keys are a plain sum of the
// shares, older MPC keys use Lagrange interpolation at zero.
func combineShares(algo string, shares []playerShare) (*big.Int, error) {
	field := curveOrder(algo)
	// Player IDs must differ modulo the group order. Otherwise a share is
	// counted twice and the Lagrange denominators cannot be inverted.
	for i, a := range shares {
		for _, b := range shares[:i] {
			diff := new(big.Int).Sub(a.ID, b.ID)
			if diff.Mod(diff, field).Sign() == 0 {
				return nil, fmt.Errorf("two shares belong to the same player (%s and %s)", b.ID, a.ID)
			}
		}
	}
	priv := new(big.Int)
	for _, s := range shares {
		term := new(big.Int).Set(s.Value)
		if algo == algoECDSA || algo == algoEdDSA {
			term.Mul(term, lagrangeCoefficient(s.ID, shares, field))
		}
		priv.Add(priv, term)
	}
	if priv.Mod(priv, field).Sign() == 0 {
		return nil, errors.New("shares combine to zero, which is not a private key")
	}
	return priv, nil
}

// lagrangeCoefficient expects player IDs that are distinct modulo field.
func lagrangeCoefficient(myID *big.Int, shares []playerShare, field *big.Int) *big.Int {
	coefficient := big.NewInt(1)
	for _, s := range shares {
		if s.ID.Cmp(myID) == 0 {
			continue
		}
		diff := new(big.Int).Sub(s.ID, myID)
		diff.Mod(diff, field)
		tmp := new(big.Int).ModInverse(diff, field)
		tmp.Mul(tmp, s.ID)
		tmp.Mod(tmp, field)
		coefficient.Mul(coefficient, tmp)
	}
	return coefficient
}
