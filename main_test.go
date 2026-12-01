package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// runCLI runs the tool with the given arguments and standard input. The
// clock is set so that the default message is pythonMessage.
func runCLI(stdin string, argv ...string) (status int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	c := &cli{
		in:     bufio.NewReader(strings.NewReader(stdin)),
		out:    &out,
		errOut: &errOut,
		// Already November 4 in this time zone, still November 3 in UTC.
		now: func() time.Time { return time.Date(2026, 11, 4, 0, 30, 0, 0, time.FixedZone("", 2*3600)) },
	}
	status = c.main(argv)
	return status, out.String(), errOut.String()
}

func testFile(name string) string { return filepath.Join(testDir, name) }

// What the tool prints for backup_new.zip and pythonMessage. Signatures are
// deterministic, so any change to them shows up here.
const goldenBackupNew = `MPC_EdDSA_ED25519 extended public key (Fireblocks format) - Key Set 1:
fpub8sZZXw2wbqVpURAAA9cCBpv2256rejFtCayHuRAzcYN1qciBxMVmB6UgiDAQTUZh5EP9JZciPQPjKAHyqPYHELqEHWkvo1sxreEJgLyfCJj	Verified!
Derivation Path: m/44/501/0/0/0
Solana Address: Es8cMivoZYEsCfKBYvZEkgeyYN3saNpzfkoagUBCLy5p
Message Signature: 2zzvTafQoLczD33wytfNVCxkryQx95X2Vp55ouSVgaBuCdbVhtQPKD9jaKK1CnKBwwGNQMG1f7nvwMf43Lk44iv1

MPC_ECDSA_SECP256K1 XPUB - Key Set 1:
xpub661MyMwAqRbcFUTqYcrDh3pBvXu1uQeJZR9rizkNCiWZnddTAgnz7UMejwX7u4xLmh2JMTtL7DdZmBWGUKa7v836UarassQ3DVFATMzRycV	Verified!
Derivation Path: m/44/0/0/0/0
Bitcoin Address: bc1q9dttlwuva9xrvsz98tk8x7c6u9snf25yxs6t6s
Message Signature: H3gObDRcyyx4L9KbCJQCFb3nR6nTQG4M5Jd4bjxjYZ+hLYUFs78u1NJ9b/LStfyAnJFu+uEdRajR55+EcaU/OxM=

`

// The same for backup_with_master_key.zip and goldenMessage, which is not
// ASCII and so becomes a Solana message of format 1.
const (
	goldenMessage   = "Recovery drill, Zażółć gęślą jaźń"
	goldenMasterKey = `MPC_EdDSA_ED25519 extended public key (Fireblocks format) - Key Set 1:
fpub8sZZXw2wbqVpTidPZDSEKyAsDRiWbHJqirTH3BKgcxoq2U5G2XMDjFtAmH9GJekgiEW9o6hYVn8TJvmk64FRYcJiWaZFmpLirqhEThcHu2s	Verified!
Derivation Path: m/44/501/0/0/0
Solana Address: HZUqYuh9dQxYewnnMmdCXHQT7dZr2FBQMr6nJcQX1SoY
Message Signature: 5ekP3VbUKN5Y1ZRvEgTzVhK4AsDuujWK9e9npyGp2ewMUUGCBTDB95yLuvTAgfBEurCuwYTWPm5rYdfWbQF8ELQv

MPC_ECDSA_SECP256K1 XPUB - Key Set 1:
xpub661MyMwAqRbcEmw4wggFqC537tWfqxhG5gdqrku4D8xNyUzXEreSfdm8o1BR6F6fKPDysmcLjrR1Q99AANhVHyk8VDkQNngdE3SYHekMGgJ	Verified!
Derivation Path: m/44/0/0/0/0
Bitcoin Address: bc1qc7ahhyrsa677ejquvu2jz00f4qwcj77aeu7xrp
Message Signature: H+/0gMBluVolgdsALNIIkmbDg1WGgYAXjf1lLt34MhQCLAxfq/3RAilt0AHBaWVNy56yHrreBjXjEjPMxizUUhc=

`
)

const (
	promptMobile     = "Please enter mobile recovery passphrase:"
	promptMobileKey  = "Please enter mobile recovery RSA private key passphrase:"
	promptKey        = "Please enter recovery RSA private key passphrase:"
	promptMessage    = "Message to sign [" + pythonMessage + "]: \n"
	backupNewAnswers = "Thefireblocks1!\n"
)

func TestRun(t *testing.T) {
	for name, tc := range map[string]struct {
		argv       []string
		stdin      string
		wantStdout string
		wantStderr string
	}{
		"default message": {
			[]string{testFile("backup_new.zip"), testFile("priv2.pem")},
			backupNewAnswers + "\n",
			goldenBackupNew, promptMobile + promptMessage,
		},
		"input ends without a message": {
			[]string{testFile("backup_new.zip"), testFile("priv2.pem")},
			backupNewAnswers,
			goldenBackupNew, promptMobile + promptMessage,
		},
		"typed message, CRLF line ends": {
			[]string{testFile("backup_new.zip"), testFile("priv2.pem")},
			"Thefireblocks1!\r\n" + pythonMessage + "\r\n",
			goldenBackupNew, promptMobile + promptMessage,
		},
		"recovery key as encrypted PKCS#8": {
			[]string{testFile("backup_new.zip"), testFile("pkcs8/aes256-sha256.pem")},
			backupNewAnswers + pkcs8Passphrase + "\n\n",
			goldenBackupNew, promptMobile + promptKey + promptMessage,
		},
		"mobile RSA key": {
			[]string{"--mobile_key", testFile("mobile_priv_enc.pem"), testFile("backup_mobile_rsa.zip"), testFile("priv2.pem")},
			"MobileKey1!\n\n",
			goldenBackupNew, promptMobileKey + promptMessage,
		},
		"encrypted recovery key, UTF-8 message": {
			[]string{testFile("backup_with_master_key.zip"), testFile("priv_ncw.pem")},
			"2#0Iw0Qov@&QP09p\nSECRET\n" + goldenMessage + "\n",
			goldenMasterKey, promptMobile + promptKey + promptMessage,
		},
	} {
		t.Run(name, func(t *testing.T) {
			status, stdout, stderr := runCLI(tc.stdin, tc.argv...)
			if status != exitOK {
				t.Errorf("exit status %d, stderr %q", status, stderr)
			}
			if stdout != tc.wantStdout {
				t.Errorf("stdout:\n%s\nwant:\n%s", stdout, tc.wantStdout)
			}
			if stderr != tc.wantStderr {
				t.Errorf("stderr %q, want %q", stderr, tc.wantStderr)
			}
		})
	}
}

// A key that does not match its public key in metadata.json is reported, the
// other keys are still printed, and the exit status says the run failed.
func TestRunVerificationFailure(t *testing.T) {
	wrong := publicKeyHex(algoECDSA, testKeyCMPECDSA.privateKey())
	tampered := testKeyECDSA
	tampered.publicKey = wrong
	backup := writeZip(t, buildBackup(t, tampered, testKeyCMPEdDSA))

	status, stdout, stderr := runCLI(testPassphrase+"\n\n", backup, testFile("priv2.pem"))
	if status != exitFailed {
		t.Errorf("exit status %d, want %d", status, exitFailed)
	}
	if want := "1 of 2 keys failed verification\n"; !strings.HasSuffix(stderr, want) {
		t.Errorf("stderr %q does not end with %q", stderr, want)
	}
	wantFailure := "Failed to recover MPC_ECDSA_SECP256K1 key " + testKeyECDSA.id +
		", expected public key is: " + wrong +
		" calculated public key is: " + publicKeyHex(algoECDSA, testKeyECDSA.privateKey()) + "\n" +
		"MPC_ECDSA_SECP256K1 XPUB - Key Set 1:\tVerification failed\n\n"
	if !strings.HasSuffix(stdout, wantFailure) {
		t.Errorf("stdout:\n%s\nwant it to end with:\n%s", stdout, wantFailure)
	}
	rest := strings.TrimSuffix(stdout, wantFailure)
	if !strings.HasPrefix(rest, "MPC_EdDSA_ED25519 extended public key (Fireblocks format) - Key Set 1:\nfpub") ||
		strings.Count(rest, "Verified!") != 1 || !strings.Contains(rest, "Solana Address: ") {
		t.Errorf("the good key was not printed:\n%s", rest)
	}
	if strings.Contains(stdout, "Bitcoin Address") {
		t.Error("signed with a key that failed verification")
	}
}

func TestRunErrors(t *testing.T) {
	backupNew, priv2 := testFile("backup_new.zip"), testFile("priv2.pem")
	for name, tc := range map[string]struct {
		argv   []string
		stdin  string
		status int
		want   string // part of stderr
	}{
		"no arguments":         {nil, "", exitUsage, "error: expected backup and key arguments"},
		"one argument":         {[]string{backupNew}, "", exitUsage, "error: expected backup and key arguments"},
		"three arguments":      {[]string{backupNew, priv2, priv2}, "", exitUsage, "error: expected backup and key arguments"},
		"private key output":   {[]string{backupNew, priv2, "--prv"}, "", exitUsage, "error: --prv is not supported: this tool never prints private keys"},
		"unknown option":       {[]string{"--verbose", backupNew, priv2}, "", exitUsage, "error: unknown option --verbose"},
		"mobile key not named": {[]string{backupNew, priv2, "--mobile_key"}, "", exitUsage, "error: --mobile_key expects a file"},
		"no backup":            {[]string{testFile("nope.zip"), priv2}, "", exitFailed, "backup file " + testFile("nope.zip") + " not found"},
		"no key":               {[]string{backupNew, testFile("nope.pem")}, "", exitFailed, "RSA key file " + testFile("nope.pem") + " not found"},
		"no mobile key": {[]string{backupNew, priv2, "--mobile_key", testFile("nope.pem")}, "", exitFailed,
			"failed to import mobile RSA key. Please make sure you have the RSA passphrase entered correctly."},
		"wrong mobile passphrase": {[]string{backupNew, priv2}, "wrong\n\n", exitFailed,
			"failed to decrypt mobile key. Please make sure you have the mobile passphrase entered correctly."},
		"no input": {[]string{backupNew, priv2}, "", exitFailed,
			"failed to decrypt mobile key. Please make sure you have the mobile passphrase entered correctly."},
		"wrong recovery key": {[]string{backupNew, testFile("priv.pem")}, backupNewAnswers + "\n", exitFailed,
			"the recovery private key does not match this backup. Please make sure you are using the recovery private key this backup was created for."},
		"wrong key passphrase": {[]string{testFile("backup_with_master_key.zip"), testFile("priv_ncw.pem")}, "2#0Iw0Qov@&QP09p\nsecret\n\n", exitFailed,
			"failed to import RSA key. Please make sure you have the RSA passphrase entered correctly."},
		"wrong PKCS#8 passphrase": {[]string{backupNew, testFile("pkcs8/des3-sha1.pem")}, backupNewAnswers + "wrong\n\n", exitFailed,
			"failed to import RSA key. Please make sure you have the RSA passphrase entered correctly. (incorrect passphrase or corrupt key"},
		"unsupported key encryption": {[]string{backupNew, testFile("pkcs8/scrypt.pem")}, backupNewAnswers + pkcs8Passphrase + "\n\n", exitFailed,
			"unsupported PKCS#8 key derivation scrypt"},
		"key is not a key": {[]string{backupNew, backupNew}, backupNewAnswers + "\n", exitFailed,
			"failed to import RSA key. Please make sure you have the RSA passphrase entered correctly. (no PEM data found)"},
		"wrong mobile RSA key": {[]string{testFile("backup_mobile_rsa.zip"), priv2, "--mobile_key=" + priv2}, "\n", exitFailed,
			"failed to decrypt mobile key with mobile RSA key. Please make sure you have the mobile private key entered correctly."},
		"wrong mobile RSA key passphrase": {[]string{testFile("backup_mobile_rsa.zip"), priv2, "--mobile_key", testFile("mobile_priv_enc.pem")}, "wrong\n\n", exitFailed,
			"failed to import mobile RSA key. Please make sure you have the RSA passphrase entered correctly."},
		"backup is not a ZIP": {[]string{priv2, priv2}, backupNewAnswers + "\n", exitFailed, "zip: not a valid zip file"},
		"message is not UTF-8": {[]string{backupNew, priv2}, backupNewAnswers + "caf\xe9\n", exitFailed,
			"cannot sign this message: message is not valid UTF-8"},
		"message too long": {[]string{backupNew, priv2}, backupNewAnswers + strings.Repeat("a", solanaMaxLen+1) + "\n", exitFailed,
			"cannot sign this message: message is longer than 65515 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			status, stdout, stderr := runCLI(tc.stdin, tc.argv...)
			if status != tc.status {
				t.Errorf("exit status %d, want %d", status, tc.status)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr %q does not mention %q", stderr, tc.want)
			}
			if stdout != "" {
				t.Errorf("stdout is not empty: %q", stdout)
			}
			if (tc.status == exitUsage) != strings.HasPrefix(stderr, usage) {
				t.Errorf("usage shown or missing for exit status %d: %q", tc.status, stderr)
			}
		})
	}
}

// Text from the backup that gets into an error message is escaped, so that
// it cannot fake a line of output or erase one from the terminal.
func TestRunEscapesBackupText(t *testing.T) {
	name := "x\x1b[2K\rMPC_ECDSA_SECP256K1 XPUB - Key Set 1:\nxpub\tVerified!\u202e"
	entries := append(buildBackup(t, testKeyECDSA), zipEntry{name, nil}, zipEntry{name, nil})
	status, stdout, stderr := runCLI(testPassphrase+"\n\n", writeZip(t, entries), testFile("priv2.pem"))
	if status != exitFailed || stdout != "" {
		t.Errorf("exit status %d, stdout %q", status, stdout)
	}
	if want := `contains x\x1b[2K\rMPC_ECDSA_SECP256K1 XPUB - Key Set 1:\nxpub\tVerified!\u202e more than once` + "\n"; !strings.HasSuffix(stderr, want) {
		t.Errorf("stderr %q does not end with %q", stderr, want)
	}
	if strings.ContainsAny(strings.TrimSuffix(stderr, "\n"), "\x1b\r\n\t\u202e") {
		t.Errorf("stderr has control characters: %q", stderr)
	}

	for in, want := range map[string]string{
		"plain text, Zażółć": "plain text, Zażółć",
		"a\x00b\x7fc":        `a\x00b\x7fc`,
		"bad \xff UTF-8":     "bad \ufffd UTF-8",
		"":                   "",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
}

// A failure to read standard input is reported, not taken for an empty line.
func TestRunInputErrors(t *testing.T) {
	broken := errors.New("stdin broke")
	for name, in := range map[string]io.Reader{
		"passphrase": iotest.ErrReader(broken),
		"message":    io.MultiReader(strings.NewReader(backupNewAnswers), iotest.ErrReader(broken)),
	} {
		var out, errOut bytes.Buffer
		c := &cli{in: bufio.NewReader(in), out: &out, errOut: &errOut, now: time.Now}
		status := c.main([]string{testFile("backup_new.zip"), testFile("priv2.pem")})
		if status != exitFailed || !strings.HasSuffix(errOut.String(), "stdin broke\n") || out.Len() != 0 {
			t.Errorf("%s: exit status %d, stdout %q, stderr %q", name, status, out.String(), errOut.String())
		}
	}
}

func TestRunHelp(t *testing.T) {
	for _, argv := range [][]string{{"--help"}, {"-h"}, {"backup.zip", "-h", "--prv"}} {
		status, stdout, stderr := runCLI("", argv...)
		if status != exitOK || stdout != usage || stderr != "" {
			t.Errorf("%q: exit status %d, stdout %q, stderr %q", argv, status, stdout, stderr)
		}
	}
}

func TestParseArgs(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want args
	}{
		{[]string{"b.zip", "k.pem"}, args{"b.zip", "k.pem", ""}},
		{[]string{"b.zip", "k.pem", "--mobile_key", "m.pem"}, args{"b.zip", "k.pem", "m.pem"}},
		{[]string{"--mobile_key", "m.pem", "b.zip", "k.pem"}, args{"b.zip", "k.pem", "m.pem"}},
		{[]string{"b.zip", "--mobile_key=m.pem", "k.pem"}, args{"b.zip", "k.pem", "m.pem"}},
		{[]string{"--mobile_key", "-m.pem", "b.zip", "k.pem"}, args{"b.zip", "k.pem", "-m.pem"}},
		{[]string{"--mobile_key=a=b.pem", "b.zip", "k.pem"}, args{"b.zip", "k.pem", "a=b.pem"}},
		{[]string{"--mobile_key", "m.pem", "--", "-b.zip", "--prv"}, args{"-b.zip", "--prv", "m.pem"}},
		{[]string{"-", "k.pem"}, args{"-", "k.pem", ""}},
	} {
		got, err := parseArgs(tc.argv)
		if err != nil || got != tc.want {
			t.Errorf("parseArgs(%q) = %+v, %v, want %+v", tc.argv, got, err, tc.want)
		}
	}

	for _, argv := range [][]string{
		nil,
		{"b.zip"},
		{"b.zip", "k.pem", "extra"},
		{"b.zip", "k.pem", "--mobile_key"},
		{"b.zip", "k.pem", "--mobile_key="},
		{"b.zip", "k.pem", "--mobile_key", ""},
		{"b.zip", "k.pem", "--prv"},
		{"b.zip", "k.pem", "-v"},
		{"b.zip", "k.pem", "--mobile-key", "m.pem"},
		{"--", "b.zip"},
	} {
		got, err := parseArgs(argv)
		if reflect.TypeOf(err) != reflect.TypeOf(usageError("")) {
			t.Errorf("parseArgs(%q) = %+v, %v, want a usage error", argv, got, err)
		}
	}
}

func TestDefaultMessage(t *testing.T) {
	// Half past midnight on January 1 in UTC+14 is still December 31 in UTC.
	now := time.Date(2027, 1, 1, 0, 30, 0, 0, time.FixedZone("", 14*3600))
	if got, want := defaultMessage(now), "Signed during a key recovery ceremony on 2026-12-31"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
