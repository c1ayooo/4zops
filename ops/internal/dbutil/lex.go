// Package dbutil holds the SQL lexing the database drivers share. It is a
// conservative lexer, not a parser: it skips string literals, quoted
// identifiers, comments and PostgreSQL dollar-quoted bodies so a word inside
// them never looks like a keyword. Backslash escapes are deliberately not
// treated as escapes; that can reject a valid MySQL string, but it can never
// hide a statement keyword from a classifier.
package dbutil

import "strings"

type scanResult struct {
	tokens    []string
	semicolon bool
}

// Tokens returns the unquoted words of sql, lowercased.
func Tokens(sql string) []string {
	return scan(sql).tokens
}

// HasSemicolon reports whether a semicolon appears outside literals, quoted
// identifiers and comments.
func HasSemicolon(sql string) bool {
	return scan(sql).semicolon
}

// SingleStatement reports whether sql holds at most one statement. One
// trailing semicolon is allowed.
func SingleStatement(sql string) bool {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return true
	}
	if strings.HasSuffix(trimmed, ";") {
		trimmed = strings.TrimSpace(trimmed[:len(trimmed)-1])
	}
	return !HasSemicolon(trimmed)
}

// ContainsPhrase reports whether phrase appears as consecutive tokens.
func ContainsPhrase(words []string, phrase ...string) bool {
	if len(phrase) == 0 || len(words) < len(phrase) {
		return false
	}
	for i := 0; i+len(phrase) <= len(words); i++ {
		matched := true
		for j := range phrase {
			if words[i+j] != phrase[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// ContainsWord reports whether word is one of words.
func ContainsWord(words []string, word string) bool {
	for _, candidate := range words {
		if candidate == word {
			return true
		}
	}
	return false
}

func scan(sql string) scanResult {
	var result scanResult
	for i := 0; i < len(sql); {
		switch c := sql[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			i += 2
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			i += 2
			for i+1 < len(sql) && !(sql[i] == '*' && sql[i+1] == '/') {
				i++
			}
			if i+1 < len(sql) {
				i += 2
			} else {
				i = len(sql)
			}
		case c == '\'' || c == '"' || c == '`':
			i = skipQuoted(sql, i, c)
		case c == '[':
			i = skipBracket(sql, i)
		case c == '$':
			if end, ok := skipDollar(sql, i); ok {
				i = end
			} else {
				i++
			}
		case c == ';':
			result.semicolon = true
			i++
		case isWordStart(c):
			start := i
			for i < len(sql) && isWordPart(sql[i]) {
				i++
			}
			result.tokens = append(result.tokens, strings.ToLower(sql[start:i]))
		default:
			i++
		}
	}
	return result
}

func skipQuoted(sql string, i int, quote byte) int {
	i++
	for i < len(sql) {
		if sql[i] == quote {
			if i+1 < len(sql) && sql[i+1] == quote {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return len(sql)
}

func skipBracket(sql string, i int) int {
	i++
	for i < len(sql) {
		if sql[i] == ']' {
			if i+1 < len(sql) && sql[i+1] == ']' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return len(sql)
}

func skipDollar(sql string, i int) (int, bool) {
	j := i + 1
	for j < len(sql) && (isTagPart(sql[j])) {
		j++
	}
	if j >= len(sql) || sql[j] != '$' {
		return 0, false
	}
	tag := sql[i : j+1]
	rest := sql[j+1:]
	offset := strings.Index(rest, tag)
	if offset < 0 {
		return len(sql), true
	}
	return j + 1 + offset + len(tag), true
}

func isTagPart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func isWordStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func isWordPart(c byte) bool {
	return isWordStart(c) || c >= '0' && c <= '9' || c == '$'
}
