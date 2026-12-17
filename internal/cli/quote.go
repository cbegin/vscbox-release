package cli

import "strings"

// shellQuote writes s so that the user's shell (bash or zsh, macOS's two)
// reads it back as s, on one line: doctor's fix hints are pasted into a
// terminal, and in porcelain mode each is one record, so a path holding a
// newline must not break it. A string with a byte that is not printable ASCII
// (a control character, DEL, anything above 0x7f) is written $'...', with C's
// escapes and \ooo for the rest; anything else gets a backslash before each
// character the shell treats specially (# and ~ included, which zsh's
// extendedglob makes glob operators anywhere), and before an = that starts
// the word. The empty string is ”.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	ansic := false
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] >= 0x7f {
			ansic = true
			break
		}
	}
	var b strings.Builder
	if ansic {
		b.WriteString("$'")
		for i := 0; i < len(s); i++ {
			switch c := s[i]; c {
			case 7:
				b.WriteString(`\a`)
			case 8:
				b.WriteString(`\b`)
			case 033:
				b.WriteString(`\E`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			case '\v':
				b.WriteString(`\v`)
			case '\\':
				b.WriteString(`\\`)
			case '\'':
				b.WriteString(`\'`)
			default:
				if c < ' ' || c >= 0x7f {
					b.WriteByte('\\')
					b.WriteByte('0' + c>>6)
					b.WriteByte('0' + c>>3&7)
					b.WriteByte('0' + c&7)
				} else {
					b.WriteByte(c)
				}
			}
		}
		b.WriteByte('\'')
		return b.String()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\'', '"', '\\', '|', '&', ';', '(', ')', '<', '>', '!', '{', '}',
			'*', '[', '?', ']', '^', '$', '`', ',',
			// # starts a comment and ~ a home directory at the start of a
			// word, and with zsh's extendedglob both are glob operators
			// anywhere in it.
			'#', '~':
			b.WriteByte('\\')
		case '=':
			// zsh, macOS's login shell, expands =x to a command's path.
			if i == 0 {
				b.WriteByte('\\')
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}
