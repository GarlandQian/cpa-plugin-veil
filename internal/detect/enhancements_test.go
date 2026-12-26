package detect

import (
	"strings"
	"testing"
)

func TestUSCCDetectionAndCheckDigit(t *testing.T) {
	prefix := "91110108MA01ABCD4"
	sum := 0
	for i := range 17 {
		sum += usccCharVal[prefix[i]] * usccWeights[i]
	}
	valid := prefix + string(usccCharset[(31-(sum%31))%31])
	badChar := usccCharset[(usccCharVal[valid[17]]+1)%len(usccCharset)]
	invalid := prefix + string(badChar)

	dOff, err := New(nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if hits := dOff.Detect("code " + valid); len(hits) != 0 {
		t.Fatalf("uscc must be off by default, got %+v", hits)
	}
	dOn, err := New(nil, Options{Categories: map[string]bool{"uscc": true}})
	if err != nil {
		t.Fatal(err)
	}
	hits := dOn.Detect("valid=" + valid + " invalid=" + invalid)
	if len(hits) != 1 || hits[0].Kind != KindUSCC || hits[0].Rule != "uscc" {
		t.Fatalf("hits = %+v, want only valid USCC %s", hits, valid)
	}
}

func TestAllowWildcardsValidationAndBoundaries(t *testing.T) {
	for _, bad := range []string{"*", "a*b", "**@"} {
		if _, err := New(nil, Options{Allow: []string{bad}}); err == nil {
			t.Errorf("expected short wildcard %q to fail", bad)
		}
	}
	gitleaks := []byte("[[rules]]\nid = \"gl-tok\"\nregex = '''GLTOK_[A-Z0-9]{10}'''\nkeywords = [\"gltok_\"]\n")
	d, err := New(gitleaks, Options{
		Allow: []string{"*@acme-public.org", "GLTOK_*", "TERM_*", "sk-proj-*"},
		Terms: []Term{{Text: "TERM_ALPHA"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sample := strings.Join([]string{
		"mail ops@acme-public.org",
		"mail real@corp.io",
		"gitleaks GLTOK_1234567890",
		"term TERM_ALPHA",
		"vendor sk-proj-1234567890abcdefghij",
	}, " ")
	hits := d.Detect(sample)
	got := map[string]bool{}
	for _, h := range hits {
		got[sample[h.Start:h.End]] = true
	}
	if got["ops@acme-public.org"] {
		t.Errorf("wildcard allow should allow email: %v", got)
	}
	for _, mustKeep := range []string{"real@corp.io", "GLTOK_1234567890", "TERM_ALPHA", "sk-proj-1234567890abcdefghij"} {
		if !got[mustKeep] {
			t.Errorf("wildcard allow bypassed %q: hits=%v", mustKeep, got)
		}
	}
}
