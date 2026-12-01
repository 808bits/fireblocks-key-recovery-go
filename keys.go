package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/ripemd160"
)

// Signature algorithms as they are named in metadata.json.
const (
	algoECDSA    = "MPC_ECDSA_SECP256K1"
	algoCMPECDSA = "MPC_CMP_ECDSA_SECP256K1"
	algoEdDSA    = "MPC_EDDSA_ED25519"
	algoCMPEdDSA = "MPC_CMP_EDDSA_ED25519"
)

func isECDSA(algo string) bool { return algo == algoECDSA || algo == algoCMPECDSA }
func isEdDSA(algo string) bool { return algo == algoEdDSA || algo == algoCMPEdDSA }

var ed25519Order, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func curveOrder(algo string) *big.Int {
	if isECDSA(algo) {
		return secp256k1.Params().N
	}
	return ed25519Order
}

// to32 encodes a non-negative integer below 2^256 as 32 big-endian bytes.
func to32(x *big.Int) []byte {
	return x.FillBytes(make([]byte, 32))
}

func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

// edScalar reduces x modulo the ed25519 group order.
func edScalar(x *big.Int) *edwards25519.Scalar {
	r := new(big.Int).Mod(x, ed25519Order)
	s, err := edwards25519.NewScalar().SetCanonicalBytes(reverse(to32(r)))
	if err != nil {
		panic(err) // unreachable: r is reduced
	}
	return s
}

func edPublicKey(priv *big.Int) *edwards25519.Point {
	return new(edwards25519.Point).ScalarBaseMult(edScalar(priv))
}

func secpPrivateKey(priv *big.Int) *secp256k1.PrivateKey {
	return secp256k1.PrivKeyFromBytes(to32(priv))
}

// publicKeyHex is the public key as stored in metadata.json: a compressed
// point for secp256k1, the 32-byte point encoding for ed25519.
func publicKeyHex(algo string, priv *big.Int) string {
	if isECDSA(algo) {
		return hex.EncodeToString(secpPrivateKey(priv).PubKey().SerializeCompressed())
	}
	return hex.EncodeToString(edPublicKey(priv).Bytes())
}

// Version prefixes of extended public keys: BIP32 xpub, and Fireblocks' fpub
// for ed25519.
const (
	xpubPrefix = 0x0488B21E
	fpubPrefix = 0x03273e4b
)

// ExtendedPublicKey encodes a root xpub (secp256k1) or fpub (ed25519).
func ExtendedPublicKey(algo string, priv *big.Int, chainCode []byte) string {
	if isECDSA(algo) {
		return encodeExtendedKey(xpubPrefix, chainCode, secpPrivateKey(priv).PubKey().SerializeCompressed())
	}
	return encodeExtendedKey(fpubPrefix, chainCode, append([]byte{0}, edPublicKey(priv).Bytes()...))
}

// encodeExtendedKey serializes a root key (depth 0, no parent) in the BIP32
// layout. key is 33 bytes.
func encodeExtendedKey(prefix uint32, chainCode, key []byte) string {
	b := binary.BigEndian.AppendUint32(nil, prefix)
	b = append(b, 0)          // depth
	b = append(b, 0, 0, 0, 0) // parent fingerprint
	b = append(b, 0, 0, 0, 0) // child number
	b = append(b, chainCode...)
	b = append(b, key...)
	return base58CheckEncode(b)
}

func doubleSHA256(b []byte) []byte {
	h := sha256.Sum256(b)
	h = sha256.Sum256(h[:])
	return h[:]
}

func hash160(b []byte) []byte {
	h := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(h[:])
	return r.Sum(nil)
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func base58Encode(b []byte) string {
	num := new(big.Int).SetBytes(b)
	var out []byte
	base, mod := big.NewInt(58), new(big.Int)
	for num.Sign() > 0 {
		num.DivMod(num, base, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append(out, '1')
	}
	return string(reverse(out))
}

func base58CheckEncode(b []byte) string {
	return base58Encode(append(b, doubleSHA256(b)[:4]...))
}

// bech32 (BIP173) encoding, used for segwit v0 addresses.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	var r []byte
	for _, c := range hrp {
		r = append(r, byte(c>>5))
	}
	r = append(r, 0)
	for _, c := range hrp {
		r = append(r, byte(c&31))
	}
	return r
}

// convertBits regroups 8-bit bytes into 5-bit groups, padding the last one.
func convertBits(data []byte) []byte {
	var acc uint32
	var bits uint
	var out []byte
	for _, b := range data {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		out = append(out, byte(acc<<(5-bits))&31)
	}
	return out
}

// segwitV0Address encodes a version 0 witness program (P2WPKH or P2WSH).
func segwitV0Address(hrp string, program []byte) string {
	data := append([]byte{0}, convertBits(program)...)
	values := append(bech32HRPExpand(hrp), data...)
	polymod := bech32Polymod(append(values, 0, 0, 0, 0, 0, 0)) ^ 1
	for i := range 6 {
		data = append(data, byte(polymod>>(5*(5-i)))&31)
	}
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range data {
		sb.WriteByte(bech32Charset[d])
	}
	return sb.String()
}
