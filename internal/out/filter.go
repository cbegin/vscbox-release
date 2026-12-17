package out

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"strings"
)

// NewNonce is a porcelain nonce: \001, "vscbox-",
// and twelve random bytes in hex.
func NewNonce() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "\001vscbox-" + hex.EncodeToString(b)
}

// StartFilter frames the rest of the command for porcelain mode: from here
// on, the command's stdout and stderr are one pipe, and every line written to
// it reaches the real stdout through Filter. One pipe for both, so a child
// given Stdout and Stderr writes into the same descriptor and the kernel
// keeps its lines in the order they were written.
//
// The returned func closes the pipe and waits for the filter to finish, so
// the result record comes after every line.
func StartFilter() (finish func()) {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	real := os.Stdout
	Stdout, Stderr = w, w
	done := make(chan struct{})
	go func() {
		defer close(done)
		Filter(r, real, Nonce)
		r.Close()
	}()
	return func() {
		Stdout, Stderr = real, os.Stderr
		w.Close()
		<-done
	}
}

// Filter turns a command's output into porcelain records: a line that starts
// with the nonce is vscbox's own record and passes through without it; any
// other line is output, becomes an `out` record, and has its ANSI sequences,
// carriage returns and tabs taken out. A last line with no newline is still
// a line.
//
// The filter's own errors go nowhere: if the reader hangs up early, there is
// no one left to tell, and porcelain mode writes nothing to stderr. It stops
// reading then, so a writer gets a broken pipe, as with any pipe.
func Filter(r io.Reader, w io.Writer, nonce string) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadString('\n')
		if line == "" && err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\n")
		var o string
		if nonce != "" && strings.HasPrefix(line, nonce) {
			o = line[len(nonce):] + "\n"
		} else {
			line = stripANSI(line)
			line = strings.ReplaceAll(line, "\r", "")
			line = strings.ReplaceAll(line, "\t", " ")
			if line == "" {
				line = "-"
			}
			o = "out\t" + line + "\n"
		}
		if _, werr := io.WriteString(w, o); werr != nil {
			return
		}
		if err != nil {
			return
		}
	}
}

// stripANSI is gsub(esc "\\[[0-9;?]*[A-Za-z]", ""): a CSI sequence, as the
// filter recognises one. Anything else that starts with ESC is left.
func stripANSI(s string) string {
	if !strings.Contains(s, "\033[") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 033 && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == ';' || s[j] == '?') {
				j++
			}
			if j < len(s) && (s[j] >= 'A' && s[j] <= 'Z' || s[j] >= 'a' && s[j] <= 'z') {
				i = j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
