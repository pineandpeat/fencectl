package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRecognizedFieldsAreRemovedAsWholeValues(t *testing.T) {
	opaque := "X9vP0_sample_25cYbz-E5Tn"
	for _, tc := range []struct{ body, private string }{
		{"Authorization: Bearer " + opaque, opaque},
		{"Bearer AbCdefgh12345678901.opaque", "AbCdefgh12345678901.opaque"},
		{"APP_DB_PASSWORD=\"synthetic private value!\" KEEP=1", "private value"},
		{`{"apiKey":"visible-until-removed","public":"keep"}`, "visible-until-removed"},
		{`{"access_token": "prefix \"sensitive tail\" rest"}`, "sensitive tail"},
		{`{"secret":"short demo","field":"keep"}`, "short demo"},
		{`client_secret='a long phrase with spaces'`, "phrase with spaces"},
		{"password=abcdefghijklmn!DoNotKeep", "DoNotKeep"},
		{"token=" + opaque, opaque},
		{"https://example.invalid/?api_key=" + opaque + "&keep=1", opaque},
	} {
		got := Text(tc.body)
		if got.Total < 1 || strings.Contains(got.Text, tc.private) {
			t.Errorf("literal field was not fully removed (%d)", len(tc.body))
		}
		if !HasSecrets(tc.body) {
			t.Errorf("undetected field (%d)", len(tc.body))
		}
		if json.Valid([]byte(tc.body)) && !json.Valid([]byte(got.Text)) {
			t.Error("redaction invalidated JSON")
		}
		if again := Text(got.Text); again.Text != got.Text || again.Total != 0 {
			t.Error("not idempotent")
		}
		if strings.Contains(tc.body, "keep=1") && !strings.Contains(got.Text, "keep=1") {
			t.Error("lost independent query field")
		}
	}
}

func TestDisplayAndInstructionFileHeuristicsStaySeparate(t *testing.T) {
	if HasSecrets("") || len(FindConfigMatches("")) != 0 || Text("").Text != "" {
		t.Fatal("empty input")
	}
	for _, text := range []string{`api_key=$SVC_REFERENCE`, `api_key=${SVC_REFERENCE}`, `TOKEN="${LOCAL_TOKEN}"`, `Bearer public-non-jwt-token-label`, "password="} {
		if got := Text(text); got.Text != text || got.Total != 0 {
			t.Error("modified reference or label")
		}
	}
	for _, text := range []string{"API_KEY=replace_me_in_your_env", "TOKEN=FAKE_DEMO_PLACEHOLDER", "API_KEY=aaaaaaaaaaaaaaaaaaaaaaaa"} {
		if len(FindConfigMatches(text)) != 0 {
			t.Error("flagged instructional example")
		}
		if got := Text(text); got.Total == 0 {
			t.Error("display used instructional exception")
		}
	}
	const token = "Bearer 12ab3456X9vP0_sample_25cYbz"
	if len(FindConfigMatches(token)) == 0 {
		t.Error("substring inside otherwise opaque value suppressed finding")
	}
	if Prefix("ok", 3) != "ok" || Prefix("查看", 4) != "查" {
		t.Error("incorrect UTF-8 prefix")
	}
}
