package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
)

// Defaults and bounds for generated values. Keys and secrets are 32 random
// bytes (256 bits), base64url without padding: 43 characters, above both
// MinAPIKeyLen and MinEncryptionKeyLen.
const (
	keyBytes           = 32
	minSecretBytes     = 16
	maxSecretBytes     = 1024
	defaultPasswordLen = 24
	minPasswordLen     = 12
	maxPasswordLen     = 256
)

// passwordAlphabet leaves out look-alike characters (0/O, 1/l/I) so a
// generated password can be read and typed reliably. 57 symbols: a 24
// character password carries about 140 bits.
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

const generateUsage = `usage: miniid generate KIND

  api-key          a key for MINIID_MANAGEMENT_API_KEY
  encryption-key   a key for MINIID_ENCRYPTION_KEY
  env              both, as .env lines
  secret           a random secret [--bytes N] (default 32, 16 to 1024)
  password         a random password [--length N] (default 24, 12 to 256)

Values come from the operating system's secure random source and are
printed to stdout, one per line. Nothing is stored, and no configuration or
running server is needed.`

func cmdGenerate(args []string) error {
	return generate(os.Stdout, args)
}

func generate(w io.Writer, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing KIND\n\n%s", generateUsage)
	}
	kind, args := args[0], args[1:]
	fs := flag.NewFlagSet("generate "+kind, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var n int
	switch kind {
	case "secret":
		fs.IntVar(&n, "bytes", keyBytes, "random bytes")
	case "password":
		fs.IntVar(&n, "length", defaultPasswordLen, "characters")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return fmt.Errorf("%v\n\n%s", err, generateUsage)
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected argument %q\n\n%s", pos[0], generateUsage)
	}
	var out string
	switch kind {
	case "api-key", "encryption-key":
		out = randomKey(keyBytes)
	case "env":
		out = "MINIID_MANAGEMENT_API_KEY=" + randomKey(keyBytes) + "\nMINIID_ENCRYPTION_KEY=" + randomKey(keyBytes)
	case "secret":
		if n < minSecretBytes || n > maxSecretBytes {
			return fmt.Errorf("--bytes must be between %d and %d", minSecretBytes, maxSecretBytes)
		}
		out = randomKey(n)
	case "password":
		if n < minPasswordLen || n > maxPasswordLen {
			return fmt.Errorf("--length must be between %d and %d", minPasswordLen, maxPasswordLen)
		}
		out = randomPassword(n)
	case "help", "-h", "--help":
		out = generateUsage
	default:
		return fmt.Errorf("unknown kind %q\n\n%s", kind, generateUsage)
	}
	_, err = fmt.Fprintln(w, out)
	return err
}

// randomKey returns n random bytes, base64url-encoded without padding, so
// the value is safe unquoted in .env files, URLs and shell commands.
func randomKey(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never returns an error; it crashes the program if the OS source fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// randomPassword picks each character uniformly from passwordAlphabet.
func randomPassword(n int) string {
	out := make([]byte, n)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		out[i] = passwordAlphabet[v.Int64()]
	}
	return string(out)
}
