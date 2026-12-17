// Package ascii is the text handling vscbox's files need, by bytes and never
// by the caller's locale: a file read as lines, and white space as ASCII
// defines it.
//
// Why bytes: what vscbox reads (allowlists, secrets files, Dockerfiles,
// compose files, its own records) is matched and sorted to give the same
// answer on every Mac, so a setting such as LC_ALL must not change which line
// a rule matches or the order a list is printed in. And
// a NUL or a byte that is not UTF-8 is kept as it is, so a check that refuses
// such a file can still see it.
package ascii

import (
	"strings"
)

// Lines is s split at newlines: a last line without one is kept, and there is
// nothing for no text. NUL bytes are kept (conf.Lines, which reads settings,
// cuts at one on purpose; this does not).
func Lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// IsSpace is ASCII white space: space, and \t through \r. Not Unicode's, so
// U+0085 and U+00A0 in a file are text, as the C locale reads them.
func IsSpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

// Blank is whether l is empty or white space only.
func Blank(l string) bool {
	for i := 0; i < len(l); i++ {
		if !IsSpace(l[i]) {
			return false
		}
	}
	return true
}

// Fields is s split at runs of ASCII white space, with no empty fields.
// strings.Fields would also split at U+0085 and U+00A0.
func Fields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r < 0x80 && IsSpace(byte(r)) })
}

// Lower is s with A to Z lowered and every other byte kept, so a name that
// is not ASCII is never changed by a Unicode case rule.
func Lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// FieldsN is line read as text whose fields are separated by runs of the
// characters in seps, with leading and trailing ones dropped: n fields, the
// last the rest of the line as it is, less trailing separators. A missing
// field is "". It is how vscbox reads a program's columns (and .applied,
// which it writes), where a run of separators is one, so an empty middle
// field cannot be told from none.
func FieldsN(line, seps string, n int) []string {
	isSep := func(c byte) bool { return strings.IndexByte(seps, c) >= 0 }
	f := make([]string, n)
	i := 0
	for k := 0; k < n; k++ {
		for i < len(line) && isSep(line[i]) {
			i++
		}
		if k == n-1 {
			j := len(line)
			for j > i && isSep(line[j-1]) {
				j--
			}
			f[k] = line[i:j]
			break
		}
		j := i
		for j < len(line) && !isSep(line[j]) {
			j++
		}
		f[k] = line[i:j]
		i = j
	}
	return f
}
