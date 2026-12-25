package redact

import "testing"

func FuzzRedactIdempotentAndNoPanic(f *testing.F) {
	f.Add("OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop123456")
	f.Add("postgres://admin:SuperSecret99@prod.db:5432/app")
	f.Add("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2EAAA\n-----END OPENSSH PRIVATE KEY-----")
	f.Add("normal safe log output status=200")
	f.Add("\x00\xff\xfe")

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 65536 {
			return
		}
		first := Text(input)
		second := Text(first.Text)
		if second.Total > 0 {
			t.Fatalf("redaction not idempotent: second pass still found %d secret(s) in %q", second.Total, first.Text)
		}
	})
}
