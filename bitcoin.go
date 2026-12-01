package main

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const bitcoinDerivationPath = "m/44/0/0/0/0"

var bitcoinPath = []uint32{44, 0, 0, 0, 0}

// bip32DerivePrivate derives a private key along non-hardened BIP32 indexes.
func bip32DerivePrivate(priv *big.Int, chainCode []byte, path []uint32) (*secp256k1.PrivateKey, error) {
	var k secp256k1.ModNScalar
	if k.SetByteSlice(to32(priv)) {
		return nil, errors.New("private key out of range")
	}
	for _, i := range path {
		pub := secp256k1.NewPrivateKey(&k).PubKey().SerializeCompressed()
		mac := hmac.New(sha512.New, chainCode)
		mac.Write(pub)
		mac.Write(binary.BigEndian.AppendUint32(nil, i))
		sum := mac.Sum(nil)
		var il secp256k1.ModNScalar
		if il.SetByteSlice(sum[:32]) {
			return nil, fmt.Errorf("derivation at index %d produced an invalid key", i)
		}
		k.Add(&il)
		if k.IsZero() {
			return nil, fmt.Errorf("derivation at index %d produced an invalid key", i)
		}
		chainCode = sum[32:]
	}
	return secp256k1.NewPrivateKey(&k), nil
}

// bitcoinMessageHash is the hash signed by Bitcoin Core's signmessage.
func bitcoinMessageHash(message string) []byte {
	var b []byte
	b = appendVarString(b, "Bitcoin Signed Message:\n")
	b = appendVarString(b, message)
	return doubleSHA256(b)
}

func appendVarString(b []byte, s string) []byte {
	n := uint64(len(s))
	switch {
	case n < 0xfd:
		b = append(b, byte(n))
	case n <= 0xffff:
		b = binary.LittleEndian.AppendUint16(append(b, 0xfd), uint16(n))
	case n <= 0xffffffff:
		b = binary.LittleEndian.AppendUint32(append(b, 0xfe), uint32(n))
	default:
		b = binary.LittleEndian.AppendUint64(append(b, 0xff), n)
	}
	return append(b, s...)
}

func p2wpkhAddress(pub *secp256k1.PublicKey) string {
	return segwitV0Address("bc", hash160(pub.SerializeCompressed()))
}

// SignBitcoinMessage derives the key at m/44/0/0/0/0 and signs the message in
// the format of Bitcoin Core's signmessage for a compressed key (header byte
// 31 to 34), which is also what Electrum writes for a segwit address. The
// nonce is deterministic (RFC 6979). The signature is verified against the
// address before it is returned.
func SignBitcoinMessage(priv *big.Int, chainCode []byte, message string) (address, signature string, err error) {
	key, err := bip32DerivePrivate(priv, chainCode, bitcoinPath)
	if err != nil {
		return "", "", err
	}
	sig := ecdsa.SignCompact(key, bitcoinMessageHash(message), true)
	address = p2wpkhAddress(key.PubKey())
	signature = base64.StdEncoding.EncodeToString(sig)
	if ok, err := VerifyBitcoinMessage(address, signature, message); err != nil {
		return "", "", fmt.Errorf("bitcoin signature failed self-verification: %w", err)
	} else if !ok {
		return "", "", errors.New("bitcoin signature failed self-verification")
	}
	return address, signature, nil
}

// VerifyBitcoinMessage checks that signature is a valid message signature
// by the P2WPKH address.
func VerifyBitcoinMessage(address, signature, message string) (bool, error) {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return false, err
	}
	pub, compressed, err := ecdsa.RecoverCompact(sig, bitcoinMessageHash(message))
	if err != nil {
		return false, err
	}
	return compressed && p2wpkhAddress(pub) == address, nil
}
