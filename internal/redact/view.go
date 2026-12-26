package redact

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Prefix bounds a UTF-8 string in bytes without splitting a character.
func Prefix(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// Printable removes terminal controls from already redacted display data.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return utf8.RuneError
		}
		return r
	}, s)
}
