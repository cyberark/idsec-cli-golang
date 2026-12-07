package credentials

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
)

const (
	// stdinSecretFlagSuffix is appended to an authenticator name to form the
	// flag that reads that authenticator's secret from stdin
	// (e.g. "isp" -> "isp-secret-stdin").
	stdinSecretFlagSuffix = "-secret-stdin"

	// maxStdinSecretBytes bounds how much is read from stdin for a secret, so a
	// mistakenly piped large file cannot exhaust memory.
	maxStdinSecretBytes = 64 * 1024
)

var (
	// ErrStdinIsTerminal is returned when a secret is requested from stdin but
	// stdin is an interactive terminal rather than a pipe or redirect. Failing
	// here, instead of blocking on a read, keeps automation from hanging.
	ErrStdinIsTerminal = errors.New("stdin is a terminal; pipe the secret in, e.g. `printf '%s' \"$SECRET\" | idsec login ...`")

	// ErrStdinSecretEmpty is returned when stdin was closed or yielded only a
	// blank line, so no secret could be read.
	ErrStdinSecretEmpty = errors.New("no secret received on stdin (stdin was empty or closed)")

	// ErrStdinSecretTooLarge is returned when the first line on stdin exceeds
	// maxStdinSecretBytes.
	ErrStdinSecretTooLarge = fmt.Errorf("secret on stdin exceeds %d bytes", maxStdinSecretBytes)

	// ErrStdinSecretTimeout is returned when stdin stays open but no complete
	// line arrives within StdinSecretTimeout.
	ErrStdinSecretTimeout = errors.New("timed out waiting for a secret on stdin (stdin is open but nothing was written to it)")

	// StdinSecretTimeout bounds how long ReadStdinSecret waits for the secret
	// line. It is generous enough for slow producers (e.g. a vault CLI call)
	// while still guaranteeing a non-interactive login cannot hang forever.
	StdinSecretTimeout = 30 * time.Second
)

// StdinSecretFlag returns the CLI flag name that reads the given
// authenticator's secret from stdin (e.g. "isp" -> "isp-secret-stdin").
func StdinSecretFlag(authName string) string {
	return authName + stdinSecretFlagSuffix
}

// StdinIsTerminal reports whether the process's stdin is an interactive
// terminal.
func StdinIsTerminal() bool {
	fd := os.Stdin.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// ReadStdinSecret reads a secret from the process's stdin. It fails fast with
// ErrStdinIsTerminal when stdin is a terminal, so it never waits for typed
// input; otherwise it delegates to ReadSecretWithTimeout using
// StdinSecretTimeout, so an inherited stdin that is open but never written to
// cannot hang the login.
func ReadStdinSecret() (string, error) {
	if StdinIsTerminal() {
		return "", ErrStdinIsTerminal
	}
	return ReadSecretWithTimeout(os.Stdin, StdinSecretTimeout)
}

// ReadSecretWithTimeout is ReadSecret bounded by timeout: if no complete line
// (or EOF) arrives in time, ErrStdinSecretTimeout is returned. On timeout the
// blocked read is abandoned rather than cancelled; that is acceptable because a
// failed secret read ends the login and the process exits shortly after.
func ReadSecretWithTimeout(r io.Reader, timeout time.Duration) (string, error) {
	type result struct {
		secret string
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		secret, err := ReadSecret(r)
		ch <- result{secret, err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res.secret, res.err
	case <-timer.C:
		return "", ErrStdinSecretTimeout
	}
}

// ReadSecret reads a secret from r. Only the first line is consumed: reading
// stops at the first newline, so a producer that writes the secret and then
// keeps the pipe open cannot make the read hang waiting for EOF. A trailing
// "\r\n" or "\n" is stripped, matching IDSEC_<AUTH>_SECRET_FILE handling.
//
// ErrStdinSecretEmpty is returned when r is closed or empty, or when the first
// line is blank; ErrStdinSecretTooLarge when the first line exceeds
// maxStdinSecretBytes. Errors never include any of the data read.
func ReadSecret(r io.Reader) (string, error) {
	// The limit leaves room for a trailing "\r\n" plus one byte, so an
	// over-long line is detectable after trimming while memory stays bounded.
	reader := bufio.NewReaderSize(io.LimitReader(r, maxStdinSecretBytes+3), 4096)
	var b strings.Builder
	for {
		chunk, err := reader.ReadSlice('\n')
		b.Write(chunk)
		if err == nil || errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", fmt.Errorf("failed to read secret from stdin: %w", err)
	}
	secret := strings.TrimRight(b.String(), "\r\n")
	if len(secret) > maxStdinSecretBytes {
		return "", ErrStdinSecretTooLarge
	}
	if secret == "" {
		return "", ErrStdinSecretEmpty
	}
	return secret, nil
}
