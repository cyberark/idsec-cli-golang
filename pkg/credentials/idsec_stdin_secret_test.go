package credentials

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStdinSecretFlag(t *testing.T) {
	if got := StdinSecretFlag("isp"); got != "isp-secret-stdin" {
		t.Errorf("StdinSecretFlag(isp) = %q, want isp-secret-stdin", got)
	}
	if got := StdinSecretFlag("pvwa"); got != "pvwa-secret-stdin" {
		t.Errorf("StdinSecretFlag(pvwa) = %q, want pvwa-secret-stdin", got)
	}
}

func TestReadSecret(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{"no trailing newline", "s3cr3t", "s3cr3t", nil},
		{"trailing LF", "s3cr3t\n", "s3cr3t", nil},
		{"trailing CRLF", "s3cr3t\r\n", "s3cr3t", nil},
		{"only first line is used", "s3cr3t\nsecond line\n", "s3cr3t", nil},
		{"inner whitespace preserved", "  pa ss \t\n", "  pa ss \t", nil},
		{"empty stdin", "", "", ErrStdinSecretEmpty},
		{"blank first line", "\n", "", ErrStdinSecretEmpty},
		{"blank CRLF line", "\r\n", "", ErrStdinSecretEmpty},
		{"exactly max size", strings.Repeat("a", maxStdinSecretBytes) + "\r\n", strings.Repeat("a", maxStdinSecretBytes), nil},
		{"over max size", strings.Repeat("a", maxStdinSecretBytes+1), "", ErrStdinSecretTooLarge},
		{"over max size with newline", strings.Repeat("a", maxStdinSecretBytes+1) + "\n", "", ErrStdinSecretTooLarge},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ReadSecret(strings.NewReader(c.input))
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("ReadSecret() error = %v, want %v", err, c.wantErr)
				}
				if got != "" {
					t.Errorf("ReadSecret() returned a value alongside an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadSecret() unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("ReadSecret() = %q, want %q", got, c.want)
			}
		})
	}
}

// TestReadSecretDoesNotWaitForEOF verifies that a producer which writes the
// secret line and keeps the pipe open does not make the read hang.
func TestReadSecretDoesNotWaitForEOF(t *testing.T) {
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	go func() { _, _ = w.Write([]byte("s3cr3t\n")) }()

	done := make(chan struct{})
	var got string
	var err error
	go func() {
		got, err = ReadSecret(r)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ReadSecret blocked waiting for EOF after a complete line")
	}
	if err != nil || got != "s3cr3t" {
		t.Errorf("ReadSecret() = (%q, %v), want (s3cr3t, nil)", got, err)
	}
}

// TestReadSecretClosedPipe verifies a closed, empty pipe fails fast.
func TestReadSecretClosedPipe(t *testing.T) {
	r, w := io.Pipe()
	_ = w.Close()
	if _, err := ReadSecret(r); !errors.Is(err, ErrStdinSecretEmpty) {
		t.Errorf("ReadSecret(closed pipe) error = %v, want ErrStdinSecretEmpty", err)
	}
}

// TestReadSecretErrorsDoNotLeak verifies a read error does not echo data read.
func TestReadSecretErrorsDoNotLeak(t *testing.T) {
	_, err := ReadSecret(io.MultiReader(strings.NewReader("partial-s3cr3t"), errReader{}))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("error leaks secret data: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// TestReadSecretWithTimeoutOpenEmptyPipe verifies an open stdin that is never
// written to fails with ErrStdinSecretTimeout instead of hanging.
func TestReadSecretWithTimeoutOpenEmptyPipe(t *testing.T) {
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	start := time.Now()
	_, err := ReadSecretWithTimeout(r, 50*time.Millisecond)
	if !errors.Is(err, ErrStdinSecretTimeout) {
		t.Fatalf("expected ErrStdinSecretTimeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timeout took too long: %v", elapsed)
	}
}

// TestReadSecretWithTimeoutReturnsSecret verifies a line that arrives in time is returned.
func TestReadSecretWithTimeoutReturnsSecret(t *testing.T) {
	got, err := ReadSecretWithTimeout(strings.NewReader("s3cr3t\n"), time.Second)
	if err != nil || got != "s3cr3t" {
		t.Errorf("ReadSecretWithTimeout() = (%q, %v), want (s3cr3t, nil)", got, err)
	}
}
