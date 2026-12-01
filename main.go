// Command fb_recover_keys recovers Fireblocks workspace keys from a backup ZIP,
// prints the extended public keys, and signs a message with the Bitcoin and
// Solana keys derived from them. It never prints a private key.
package main

import (
	"bufio"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"
)

var pubkeyDescriptions = map[string]string{
	algoECDSA:    "MPC_ECDSA_SECP256K1 XPUB",
	algoCMPECDSA: "MPC_ECDSA_SECP256K1 XPUB",
	algoEdDSA:    "MPC_EdDSA_ED25519 extended public key (Fireblocks format)",
	algoCMPEdDSA: "MPC_EdDSA_ED25519 extended public key (Fireblocks format)",
}

const usage = "usage: fb_recover_keys [--mobile_key MOBILE_KEY] backup key\n\n" +
	"  backup                   Backup zip file\n" +
	"  key                      RSA private key file\n" +
	"  --mobile_key MOBILE_KEY  mobile RSA private key file\n"

// Exit statuses.
const (
	exitOK     = 0
	exitFailed = 1 // recovery failed, or a key did not match its public key
	exitUsage  = 2
)

func main() {
	c := &cli{in: bufio.NewReader(os.Stdin), out: os.Stdout, errOut: os.Stderr, now: time.Now}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		c.tty = os.Stdin
	}
	os.Exit(c.main(os.Args[1:]))
}

// cli holds the streams the tool talks to, so tests can replace them.
type cli struct {
	in     *bufio.Reader
	out    io.Writer // results
	errOut io.Writer // prompts and errors
	tty    *os.File  // stdin when it is a terminal, for reading without echo
	now    func() time.Time
}

func (c *cli) main(argv []string) int {
	err := c.run(argv)
	var usageErr usageError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errHelp):
		fmt.Fprint(c.out, usage)
		return exitOK
	case errors.As(err, &usageErr):
		fmt.Fprintf(c.errOut, "%s\nerror: %s\n", usage, printable(err.Error()))
		return exitUsage
	default:
		fmt.Fprintln(c.errOut, printable(err.Error()))
		return exitFailed
	}
}

// printable escapes control characters and anything else that is not a
// visible character. An error message can quote names and values from the
// backup, and those must not be able to rewrite what is on the terminal.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}
	return b.String()
}

type args struct {
	backup, key, mobileKey string
}

var errHelp = errors.New("help requested")

// usageError is a mistake on the command line.
type usageError string

func (e usageError) Error() string { return string(e) }

// parseArgs accepts --mobile_key before or after the positional arguments, like argparse.
func parseArgs(argv []string) (args, error) {
	var a args
	var positional []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "-h" || arg == "--help":
			return a, errHelp
		case arg == "--mobile_key" || strings.HasPrefix(arg, "--mobile_key="):
			_, value, inline := strings.Cut(arg, "=")
			if !inline && i+1 < len(argv) {
				i++
				value = argv[i]
			}
			if value == "" {
				return a, usageError("--mobile_key expects a file")
			}
			a.mobileKey = value
		case arg == "--prv":
			return a, usageError("--prv is not supported: this tool never prints private keys")
		case arg == "--":
			positional = append(positional, argv[i+1:]...)
			i = len(argv)
		case strings.HasPrefix(arg, "-") && arg != "-":
			return a, usageError("unknown option " + arg)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 2 {
		return a, usageError("expected backup and key arguments")
	}
	a.backup, a.key = positional[0], positional[1]
	return a, nil
}

// defaultMessage is signed when the user enters no message. The date comes
// from the system clock, so check it on an offline machine.
func defaultMessage(now time.Time) string {
	return "Signed during a key recovery ceremony on " + now.UTC().Format("2006-01-02")
}

func (c *cli) run(argv []string) error {
	a, err := parseArgs(argv)
	if err != nil {
		return err
	}
	if _, err := os.Stat(a.backup); err != nil {
		return fmt.Errorf("backup file %s not found", a.backup)
	}
	if _, err := os.Stat(a.key); err != nil {
		return fmt.Errorf("RSA key file %s not found", a.key)
	}

	var mobile MobileShareKey
	if a.mobileKey == "" {
		if mobile.Passphrase, err = c.readSecret("Please enter mobile recovery passphrase:"); err != nil {
			return err
		}
	} else {
		mobile.RSAKey, err = c.loadRSAKey(a.mobileKey, "Please enter mobile recovery RSA private key passphrase:")
		if err != nil {
			return fmt.Errorf("%w. Please make sure you have the RSA passphrase entered correctly. (%v)", ErrMobileRSAKeyImport, err)
		}
	}
	recoveryKey, err := c.loadRSAKey(a.key, "Please enter recovery RSA private key passphrase:")
	if err != nil {
		return fmt.Errorf("%w. Please make sure you have the RSA passphrase entered correctly. (%v)", ErrRSAKeyImport, err)
	}

	keys, err := RestoreKeys(a.backup, recoveryKey, mobile)
	switch {
	case errors.Is(err, ErrMobileKeyDecrypt):
		return fmt.Errorf("%w. Please make sure you have the mobile passphrase entered correctly.", ErrMobileKeyDecrypt)
	case errors.Is(err, ErrMobileRSADecrypt):
		return fmt.Errorf("%w. Please make sure you have the mobile private key entered correctly.", ErrMobileRSADecrypt)
	case errors.Is(err, ErrIncorrectRSAKey):
		return fmt.Errorf("%w. Please make sure you are using the recovery private key this backup was created for.", ErrIncorrectRSAKey)
	case err != nil:
		return err
	}

	def := defaultMessage(c.now())
	fmt.Fprintf(c.errOut, "Message to sign [%s]: ", def)
	message, err := c.readLine()
	if err != nil {
		return err
	}
	if message == "" {
		message = def
	}
	// Both chains sign the same text, so it has to fit the stricter one.
	if _, err := solanaOffchainMessage([]byte(message)); err != nil {
		return fmt.Errorf("cannot sign this message: %w", err)
	}
	fmt.Fprintln(c.errOut)

	failed := 0
	for _, k := range keys {
		if !k.Verified() {
			failed++
			fmt.Fprintf(c.out, "Failed to recover %s key %s, expected public key is: %s calculated public key is: %s\n",
				k.Algorithm, k.KeyID, k.ExpectedPublicKey, k.ComputedPublicKey)
			fmt.Fprintf(c.out, "%s - Key Set %d:\tVerification failed\n\n", pubkeyDescriptions[k.Algorithm], k.KeysetID)
			continue
		}
		fmt.Fprintf(c.out, "%s - Key Set %d:\n%s\tVerified!\n", pubkeyDescriptions[k.Algorithm], k.KeysetID, ExtendedPublicKey(k.Algorithm, k.PrivateKey, k.ChainCode))
		if isEdDSA(k.Algorithm) {
			address, signature, err := SignSolanaMessage(k.PrivateKey, k.ChainCode, message)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.out, "Derivation Path: %s\nSolana Address: %s\nMessage Signature: %s\n", solanaDerivationPath, address, signature)
		} else {
			address, signature, err := SignBitcoinMessage(k.PrivateKey, k.ChainCode, message)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.out, "Derivation Path: %s\nBitcoin Address: %s\nMessage Signature: %s\n", bitcoinDerivationPath, address, signature)
		}
		fmt.Fprintln(c.out)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d keys failed verification", failed, len(keys))
	}
	return nil
}

// readSecret reads a passphrase without echo from a terminal, or a plain line
// when stdin is not a terminal.
func (c *cli) readSecret(prompt string) (string, error) {
	fmt.Fprint(c.errOut, prompt)
	if c.tty == nil {
		return c.readLine()
	}
	fd := int(c.tty.Fd())
	// Echo is off while the passphrase is typed. If the user interrupts,
	// switch it back on before exiting, or the shell stays without echo.
	if state, err := term.GetState(fd); err == nil {
		interrupt := make(chan os.Signal, 1)
		done := make(chan struct{})
		signal.Notify(interrupt, os.Interrupt)
		defer func() {
			signal.Stop(interrupt)
			close(done)
		}()
		go func() {
			select {
			case <-interrupt:
				term.Restore(fd, state)
				fmt.Fprintln(c.errOut)
				os.Exit(130)
			case <-done:
			}
		}()
	}
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(c.errOut)
	return string(b), err
}

func (c *cli) readLine() (string, error) {
	line, err := c.in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// loadRSAKey reads a PEM RSA private key, asking for the passphrase if the key
// is encrypted.
func (c *cli) loadRSAKey(path, prompt string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseRSAKey(data, func() (string, error) { return c.readSecret(prompt) })
}
