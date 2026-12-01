package main

import (
	"archive/zip"
	"bytes"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The fuzz targets check that malformed input is turned into an error or a
// sane value and never a panic. `go test` runs them on the seeds below. To
// search for new inputs: go test -fuzz FuzzParseMetadata -fuzztime 1m

func FuzzParseMetadata(f *testing.F) {
	backups, err := filepath.Glob(filepath.Join(testDir, "*.zip"))
	if err != nil || len(backups) == 0 {
		f.Fatalf("no backups in %s: %v", testDir, err)
	}
	for _, path := range backups {
		zr, err := zip.OpenReader(path)
		if err != nil {
			f.Fatal(err)
		}
		mf, err := zr.Open(metadataLocation)
		if err != nil {
			f.Fatal(err)
		}
		data, err := io.ReadAll(mf)
		if err != nil {
			f.Fatal(err)
		}
		zr.Close()
		f.Add(data)
	}
	f.Add([]byte(`{"chainCode": "", "keys": {"{0a0a0a0a-0000-4000-8000-000000000000}": {"algo": "MPC_ECDSA_SECP256K1", "keysetId": "2", "chainCode": "00"}}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := parseMetadata(data)
		if err != nil {
			return
		}
		if len(keys) == 0 {
			t.Error("no keys and no error")
		}
		for id, k := range keys {
			if len(k.ChainCode) != 32 {
				t.Errorf("key %q has a %d byte chain code", id, len(k.ChainCode))
			}
			if _, ok := algorithmEnum[k.Algorithm]; !ok {
				t.Errorf("key %q has algorithm %q", id, k.Algorithm)
			}
			// Both are printed, so neither may carry control characters.
			if id != printable(id) || k.PublicKey != printable(k.PublicKey) {
				t.Errorf("key %q or its public key %q is not plain text", id, k.PublicKey)
			}
		}
	})
}

func FuzzMobileShareValue(f *testing.F) {
	share := bytes.Repeat([]byte{0xab}, 32)
	f.Add(share, uint8(0))
	f.Add(append([]byte{1, 0, 0, 0}, share...), uint8(2))
	f.Add([]byte(`{"key": "00000000abababababababababababababababababababababababababababababababab"}`), uint8(1))
	f.Add([]byte(`{"key": 5}`), uint8(3))

	algorithms := []string{algoECDSA, algoCMPECDSA, algoEdDSA, algoCMPEdDSA}
	f.Fuzz(func(t *testing.T, data []byte, algo uint8) {
		value, err := mobileShareValue(data, algorithms[int(algo)%len(algorithms)])
		if err == nil && (value == nil || value.Sign() < 0) {
			t.Errorf("share value %v", value)
		}
	})
}

func FuzzParseRSAKey(f *testing.F) {
	// A changed byte in base64 text rarely gets past the PEM decoder, so the
	// fuzzer also works on the DER inside the block, with a block type
	// picked by kind. The last kind passes the input through as it is.
	blockTypes := []string{"RSA PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "CERTIFICATE"}
	raw := uint8(len(blockTypes))
	for _, pattern := range []string{"*.pem", "pkcs8/*.pem"} {
		keys, err := filepath.Glob(filepath.Join(testDir, pattern))
		if err != nil || len(keys) == 0 {
			f.Fatalf("no keys match %s: %v", pattern, err)
		}
		for _, path := range keys {
			data, err := os.ReadFile(path)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(data, raw)
			block, _ := pem.Decode(data)
			if block == nil {
				f.Fatalf("%s is not PEM", path)
			}
			if kind := slices.Index(blockTypes, block.Type); kind >= 0 && len(block.Headers) == 0 {
				f.Add(block.Bytes, uint8(kind))
			}
		}
	}

	// Keep one input from spending seconds in PBKDF2.
	defer func(limit int) { maxPBKDF2Iterations = limit }(maxPBKDF2Iterations)
	maxPBKDF2Iterations = 5000

	f.Fuzz(func(t *testing.T, data []byte, kind uint8) {
		if kind %= raw + 1; kind != raw {
			data = pem.EncodeToMemory(&pem.Block{Type: blockTypes[kind], Bytes: data})
		}
		key, err := parseRSAKey(data, fixedPass(pkcs8Passphrase))
		if (key == nil) == (err == nil) {
			t.Errorf("key %v, error %v", key != nil, err)
		}
	})
}
