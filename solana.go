package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"unicode/utf8"

	"filippo.io/edwards25519"
)

const solanaDerivationPath = "m/44/501/0/0/0"

var solanaPath = []uint32{44, 501, 0, 0, 0}

// eddsaDerive follows Fireblocks' non-hardened ed25519 derivation: each level
// adds HMAC-SHA512(chaincode, pub || 0x00 || index)[:32] to the private
// scalar, and the right half becomes the new chain code.
func eddsaDerive(priv *big.Int, chainCode []byte, path []uint32) (*big.Int, *edwards25519.Point) {
	priv = new(big.Int).Mod(priv, ed25519Order)
	pub := edPublicKey(priv)
	for _, i := range path {
		mac := hmac.New(sha512.New, chainCode)
		mac.Write(pub.Bytes())
		mac.Write([]byte{0})
		mac.Write(binary.BigEndian.AppendUint32(nil, i))
		sum := mac.Sum(nil)
		exp := new(big.Int).SetBytes(sum[:32])
		pub = new(edwards25519.Point).Add(pub, edPublicKey(exp))
		priv.Add(priv, exp).Mod(priv, ed25519Order)
		chainCode = sum[32:]
	}
	return priv, pub
}

// eddsaSign makes a standard ed25519 signature from a raw private scalar
// (Fireblocks keys are scalars, not RFC 8032 seeds). The Python tool mixes 32
// random bytes into the nonce. Here the nonce is SHA-512(scalar || message), so
// signatures are deterministic.
func eddsaSign(priv *big.Int, message []byte) []byte {
	a := edScalar(priv)
	A := new(edwards25519.Point).ScalarBaseMult(a)

	h := sha512.New()
	h.Write(a.Bytes())
	h.Write(message)
	r, _ := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	R := new(edwards25519.Point).ScalarBaseMult(r)

	h.Reset()
	h.Write(R.Bytes())
	h.Write(A.Bytes())
	h.Write(message)
	k, _ := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))

	s := edwards25519.NewScalar().MultiplyAdd(k, a, r)
	return append(R.Bytes(), s.Bytes()...)
}

// Length limits of a Solana off-chain message, from the Solana SDK. Formats 0
// and 1 are sized to fit a Ledger packet, format 2 is the overall cap.
const (
	solanaMaxLedgerLen = 1212
	solanaMaxLen       = 65515
)

// solanaOffchainMessage frames the message as a version 0 off-chain message,
// the way `solana sign-offchain-message` does: signing domain, version,
// format, little-endian length, message. The format is 0 for printable ASCII
// and 1 for other UTF-8 up to 1212 bytes, and 2 for longer UTF-8.
func solanaOffchainMessage(message []byte) ([]byte, error) {
	var format byte
	switch {
	case len(message) == 0:
		return nil, errors.New("message is empty")
	case len(message) > solanaMaxLen:
		return nil, fmt.Errorf("message is longer than %d bytes", solanaMaxLen)
	case len(message) <= solanaMaxLedgerLen && isPrintableASCII(message):
		format = 0
	case !utf8.Valid(message):
		return nil, errors.New("message is not valid UTF-8")
	case len(message) <= solanaMaxLedgerLen:
		format = 1
	default:
		format = 2
	}
	b := append([]byte("\xffsolana offchain"), 0, format)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(message)))
	return append(b, message...), nil
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// SignSolanaMessage derives the key at m/44/501/0/0/0 and signs the message
// as a Solana off-chain message. The signature is verified with crypto/ed25519
// before it is returned.
func SignSolanaMessage(priv *big.Int, chainCode []byte, message string) (address, signature string, err error) {
	derived, pub := eddsaDerive(priv, chainCode, solanaPath)
	msg, err := solanaOffchainMessage([]byte(message))
	if err != nil {
		return "", "", err
	}
	sig := eddsaSign(derived, msg)
	if !ed25519.Verify(pub.Bytes(), msg, sig) {
		return "", "", errors.New("solana signature failed self-verification")
	}
	return base58Encode(pub.Bytes()), base58Encode(sig), nil
}
