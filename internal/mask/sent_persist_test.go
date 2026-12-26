package mask

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GarlandQian/cpa-plugin-veil/internal/detect"
	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
)

func TestSentFormsPersistZeroPlaintextAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)
	const secret = "sk-proj-1234567890abcdefghijklmnop"
	const email = "alice@acme-corp.cn"
	const firstText = `{"messages":[{"role":"user","content":"hello world no secrets yet"}]}`
	const secretText = `{"messages":[{"role":"user","content":"my key is ` + secret + ` and also ` + email + `"}]}`

	d1, err := detect.New(nil, detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	v1 := vault.New(key, 100)
	m1 := New(d1, v1)
	if err := m1.LoadSent(dir); err != nil {
		t.Fatal(err)
	}
	// Freeze firstText as clean before learning any Known value.
	if out, _, err := m1.Mask("scope-a", []byte(firstText)); err != nil || out != nil {
		t.Fatalf("first mask = %s, %v", out, err)
	}
	if out, _, err := m1.Mask("scope-a", []byte(secretText)); err != nil || !strings.Contains(string(out), "{{EMAIL_") {
		t.Fatalf("second mask = %s, %v", out, err)
	}
	if err := m1.FlushSent(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, SentFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{secret, email, "hello world", "scope-a"} {
		if bytes.Contains(raw, []byte(leaked)) {
			t.Fatalf("%s leaked %q", SentFile, leaked)
		}
	}

	// Simulate restart with a new Term matching "hello world" — frozen Sent form must keep firstText unchanged.
	d2, err := detect.New(nil, detect.Options{Terms: []detect.Term{{Text: "hello world"}}})
	if err != nil {
		t.Fatal(err)
	}
	v2 := vault.New(key, 100)
	m2 := New(d2, v2)
	if err := m2.LoadSent(dir); err != nil {
		t.Fatal(err)
	}
	if out, _, err := m2.Mask("scope-a", []byte(firstText)); err != nil || out != nil {
		t.Fatalf("persisted Sent form did not freeze firstText after restart: %s, %v", out, err)
	}
	// A different scope has its own Sent form and must mask the new Term.
	if out, _, err := m2.Mask("scope-b", []byte(firstText)); err != nil || !strings.Contains(string(out), "{{TERM_") {
		t.Fatalf("other scope was frozen incorrectly: %s, %v", out, err)
	}
	// Corrupt file returns error cleanly.
	if err := os.WriteFile(filepath.Join(dir, SentFile), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(d2, v2).LoadSent(dir); err == nil {
		t.Fatal("expected error for corrupt veil.sent")
	}
}
