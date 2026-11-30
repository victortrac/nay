package ui

import (
	"path/filepath"
	"strings"
)

var bashKeywords = map[string]bool{
	"if":       true,
	"then":     true,
	"else":     true,
	"elif":     true,
	"fi":       true,
	"for":      true,
	"in":       true,
	"do":       true,
	"done":     true,
	"while":    true,
	"until":    true,
	"case":     true,
	"esac":     true,
	"function": true,
	"return":   true,
	"local":    true,
	"export":   true,
	"readonly": true,
	"declare":  true,
	"unset":    true,
	"shift":    true,
	"exit":     true,
	"break":    true,
	"continue": true,
}

func isShellFile(path, content string) bool {
	base := filepath.Base(path)
	if base == "PKGBUILD" ||
		strings.HasSuffix(base, ".install") ||
		strings.HasSuffix(base, ".sh") ||
		strings.HasSuffix(base, ".bash") {
		return true
	}
	if strings.HasPrefix(content, "#!") {
		firstLine := content
		if idx := strings.IndexByte(content, '\n'); idx != -1 {
			firstLine = content[:idx]
		}
		if strings.Contains(firstLine, "sh") {
			return true
		}
	}
	return false
}

func (u *UI) highlightFile(path, content string) string {
	if u.NoColor {
		return content
	}
	if isShellFile(path, content) {
		return highlightPKGBUILD(content)
	}
	return content
}

func (u *UI) highlightDiff(diff string) string {
	if u.NoColor {
		return diff
	}
	lines := strings.Split(diff, "\n")
	var b strings.Builder
	b.Grow(len(diff) + len(lines)*12)
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		switch {
		case strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "diff "):
			b.WriteString(ansiBold)
			b.WriteString(line)
			b.WriteString(ansiReset)
		case strings.HasPrefix(line, "@@"):
			b.WriteString(ansiCyan)
			b.WriteString(line)
			b.WriteString(ansiReset)
		case strings.HasPrefix(line, "+"):
			b.WriteString(ansiGreen)
			b.WriteString(line)
			b.WriteString(ansiReset)
		case strings.HasPrefix(line, "-"):
			b.WriteString(ansiRed)
			b.WriteString(line)
			b.WriteString(ansiReset)
		default:
			b.WriteString(line)
		}
	}
	return b.String()
}

// highlightPKGBUILD applies lightweight ANSI syntax highlighting for PKGBUILD
// and Bash scripts while preserving every character of the input verbatim.
func highlightPKGBUILD(src string) string {
	var b strings.Builder
	b.Grow(len(src) + len(src)/4)

	n := len(src)
	i := 0
	for i < n {
		ch := src[i]

		// Backslash escape outside quotes.
		if ch == '\\' && i+1 < n {
			b.WriteString(src[i : i+2])
			i += 2
			continue
		}

		// Comment: '#' at start of input or preceded by whitespace / delimiter.
		if ch == '#' && (i == 0 || isCommentPreceder(src[i-1])) {
			end := i + 1
			for end < n && src[end] != '\n' {
				end++
			}
			b.WriteString(ansiDim)
			b.WriteString(src[i:end])
			b.WriteString(ansiReset)
			i = end
			continue
		}

		// Single-quoted string.
		if ch == '\'' {
			end := i + 1
			for end < n && src[end] != '\'' {
				end++
			}
			if end < n {
				end++ // include closing quote
			}
			b.WriteString(ansiGreen)
			b.WriteString(src[i:end])
			b.WriteString(ansiReset)
			i = end
			continue
		}

		// Double-quoted string with embedded $var / ${var} highlighting.
		if ch == '"' {
			b.WriteString(ansiGreen)
			b.WriteByte('"')
			i++
			for i < n {
				c := src[i]
				if c == '\\' && i+1 < n {
					b.WriteString(src[i : i+2])
					i += 2
					continue
				}
				if c == '"' {
					b.WriteByte('"')
					i++
					break
				}
				if c == '$' {
					if end, ok := scanVarExpansion(src, i); ok {
						b.WriteString(ansiReset)
						b.WriteString(ansiYellow)
						b.WriteString(src[i:end])
						b.WriteString(ansiReset)
						b.WriteString(ansiGreen)
						i = end
						continue
					}
				}
				b.WriteByte(c)
				i++
			}
			b.WriteString(ansiReset)
			continue
		}

		// Variable expansion outside quotes.
		if ch == '$' {
			if end, ok := scanVarExpansion(src, i); ok {
				b.WriteString(ansiYellow)
				b.WriteString(src[i:end])
				b.WriteString(ansiReset)
				i = end
				continue
			}
			b.WriteByte(ch)
			i++
			continue
		}

		// Identifier, keyword, variable assignment, or function definition.
		if isIdentStart(ch) {
			end := i + 1
			for end < n && isIdentPart(src[end]) {
				end++
			}
			word := src[i:end]

			// Function definition: name()
			if isFuncDecl(src, end) {
				b.WriteString(ansiBlue + ansiBold)
				b.WriteString(word)
				b.WriteString(ansiReset)
				i = end
				continue
			}

			// Variable assignment: name= or name+=
			if (i == 0 || isAssignPreceder(src[i-1])) && isAssignOp(src, end) {
				b.WriteString(ansiCyan)
				b.WriteString(word)
				b.WriteString(ansiReset)
				i = end
				continue
			}

			// Shell keyword (bounded by word separators).
			if (i == 0 || isWordBoundary(src[i-1])) &&
				(end == n || isWordBoundary(src[end])) &&
				bashKeywords[word] {
				b.WriteString(ansiMagenta + ansiBold)
				b.WriteString(word)
				b.WriteString(ansiReset)
				i = end
				continue
			}

			b.WriteString(word)
			i = end
			continue
		}

		b.WriteByte(ch)
		i++
	}

	return b.String()
}

func isCommentPreceder(ch byte) bool {
	switch ch {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')':
		return true
	}
	return false
}

func isAssignPreceder(ch byte) bool {
	switch ch {
	case ' ', '\t', '\n', '\r', ';':
		return true
	}
	return false
}

func isWordBoundary(ch byte) bool {
	switch ch {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '{', '}':
		return true
	}
	return false
}

func isIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isIdentPart(ch byte) bool {
	return isIdentStart(ch) || (ch >= '0' && ch <= '9')
}

func isAssignOp(src string, pos int) bool {
	if pos < len(src) && src[pos] == '=' {
		// Avoid treating `==` as an assignment.
		return pos+1 >= len(src) || src[pos+1] != '='
	}
	if pos+1 < len(src) && src[pos] == '+' && src[pos+1] == '=' {
		return true
	}
	return false
}

func isFuncDecl(src string, pos int) bool {
	j := pos
	for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
		j++
	}
	if j >= len(src) || src[j] != '(' {
		return false
	}
	j++
	for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
		j++
	}
	return j < len(src) && src[j] == ')'
}

// scanVarExpansion scans $var, ${...}, or special shell vars ($1, $@, $?, etc.)
// starting at index i (where src[i] == '$').
func scanVarExpansion(src string, i int) (int, bool) {
	n := len(src)
	if i+1 >= n {
		return 0, false
	}
	next := src[i+1]
	if next == '{' {
		depth := 1
		j := i + 2
		for j < n && depth > 0 {
			if src[j] == '\\' && j+1 < n {
				j += 2
				continue
			}
			if src[j] == '{' {
				depth++
			} else if src[j] == '}' {
				depth--
			}
			j++
		}
		return j, true
	}
	if isIdentStart(next) {
		j := i + 2
		for j < n && isIdentPart(src[j]) {
			j++
		}
		return j, true
	}
	switch next {
	case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '@', '*', '#', '?', '$', '!', '-':
		return i + 2, true
	}
	return 0, false
}
