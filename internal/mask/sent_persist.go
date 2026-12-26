package mask

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
)

// SentFile stores hashed Sent-form span offsets (zero plaintext) so cached
// prompt prefixes remain frozen across restarts (ADR-0005).
const SentFile = "veil.sent"

var sentMagic = [8]byte{'V', 'S', 'E', 'N', 'T', '0', '0', '1'}

const (
	sentFormatVersion uint32 = 1
	maxSentFileBytes  int    = 16 << 20
	sentHeaderBytes          = 8 + 4 + 4
)

// LoadSent restores Sent-form offsets from dir/veil.sent and remembers dir for
// future FlushSent calls. Missing files are ignored; corrupt files return an
// error so the caller can warn and continue cleanly.
func (m *Masker) LoadSent(dir string) error {
	return m.sent.load(dir)
}

// SetSentDir updates the directory used by FlushSent, flushing any dirty
// entries to the previous directory first when switching directories.
func (m *Masker) SetSentDir(dir string) error {
	m.sent.mu.RLock()
	prev := m.sent.dir
	m.sent.mu.RUnlock()
	if prev != "" && prev != dir {
		_ = m.sent.flush()
	}
	m.sent.mu.Lock()
	m.sent.dir = dir
	m.sent.mu.Unlock()
	return nil
}

// FlushSent atomically persists dirty Sent-form offsets to dir/veil.sent.
func (m *Masker) FlushSent() error {
	return m.sent.flush()
}

// SentCount returns how many hashed Sent forms are currently held in memory.
func (m *Masker) SentCount() int {
	if m == nil || m.sent == nil {
		return 0
	}
	m.sent.mu.RLock()
	n := len(m.sent.cur) + len(m.sent.prev)
	m.sent.mu.RUnlock()
	return n
}

// SentPersisted reports whether Sent forms have an active persistent directory.
func (m *Masker) SentPersisted() bool {
	if m == nil || m.sent == nil {
		return false
	}
	m.sent.mu.RLock()
	ok := m.sent.dir != ""
	m.sent.mu.RUnlock()
	return ok
}

func (s *sentForms) load(dir string) error {
	s.mu.Lock()
	s.dir = dir
	s.mu.Unlock()
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, SentFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := decodeSent(raw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cur = entries
	s.prev = nil
	s.dirty.Store(false)
	s.mu.Unlock()
	return nil
}

func (s *sentForms) flush() error {
	if !s.dirty.Load() {
		return nil
	}
	s.mu.RLock()
	dir := s.dir
	if dir == "" {
		s.mu.RUnlock()
		return nil
	}
	s.dirty.Store(false)
	data := encodeSent(s.cur)
	s.mu.RUnlock()

	if err := writeFileAtomic(filepath.Join(dir, SentFile), data, 0o600); err != nil {
		s.dirty.Store(true)
		return err
	}
	return nil
}

func encodeSent(entries map[[sha256.Size]byte][]span) []byte {
	var buf bytes.Buffer
	buf.Grow(min(maxSentFileBytes, sentHeaderBytes+len(entries)*64))
	buf.Write(sentMagic[:])
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], sentFormatVersion)
	binary.LittleEndian.PutUint32(hdr[4:8], 0) // patched below
	buf.Write(hdr[:])

	var count uint32
	for key, spans := range entries {
		if count >= sentGenSize {
			break
		}
		if len(spans) > math.MaxUint16 {
			continue
		}
		entrySize := sha256.Size + 2
		for _, sp := range spans {
			if sp.start < 0 || sp.end < sp.start || len(sp.kind) > math.MaxUint16 || len(sp.rule) > math.MaxUint16 {
				entrySize = -1
				break
			}
			entrySize += 4 + 4 + 2 + len(sp.kind) + 2 + len(sp.rule)
		}
		if entrySize < 0 || buf.Len()+entrySize > maxSentFileBytes {
			break
		}
		buf.Write(key[:])
		var tmp [12]byte
		binary.LittleEndian.PutUint16(tmp[0:2], uint16(len(spans)))
		buf.Write(tmp[0:2])
		for _, sp := range spans {
			binary.LittleEndian.PutUint32(tmp[0:4], uint32(sp.start))
			binary.LittleEndian.PutUint32(tmp[4:8], uint32(sp.end))
			binary.LittleEndian.PutUint16(tmp[8:10], uint16(len(sp.kind)))
			buf.Write(tmp[0:10])
			buf.WriteString(sp.kind)
			binary.LittleEndian.PutUint16(tmp[0:2], uint16(len(sp.rule)))
			buf.Write(tmp[0:2])
			buf.WriteString(sp.rule)
		}
		count++
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[12:16], count)
	return out
}

func decodeSent(raw []byte) (map[[sha256.Size]byte][]span, error) {
	if len(raw) < sentHeaderBytes || len(raw) > maxSentFileBytes {
		return nil, fmt.Errorf("invalid %s size: %d bytes", SentFile, len(raw))
	}
	if !bytes.Equal(raw[:8], sentMagic[:]) {
		return nil, fmt.Errorf("invalid %s header magic", SentFile)
	}
	if ver := binary.LittleEndian.Uint32(raw[8:12]); ver != sentFormatVersion {
		return nil, fmt.Errorf("unsupported %s version %d", SentFile, ver)
	}
	count := int(binary.LittleEndian.Uint32(raw[12:16]))
	if count < 0 || count > sentGenSize {
		return nil, fmt.Errorf("invalid %s entry count %d", SentFile, count)
	}
	out := make(map[[sha256.Size]byte][]span, count)
	pos := sentHeaderBytes
	for range count {
		if pos+sha256.Size+2 > len(raw) {
			return nil, fmt.Errorf("truncated %s entry", SentFile)
		}
		var key [sha256.Size]byte
		copy(key[:], raw[pos:pos+sha256.Size])
		pos += sha256.Size
		nSpans := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		var spans []span
		if nSpans > 0 {
			spans = make([]span, nSpans)
		}
		for j := range nSpans {
			if pos+10 > len(raw) {
				return nil, fmt.Errorf("truncated %s span", SentFile)
			}
			start := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
			end := int(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
			kindLen := int(binary.LittleEndian.Uint16(raw[pos+8 : pos+10]))
			pos += 10
			if pos+kindLen+2 > len(raw) || start < 0 || end < start {
				return nil, fmt.Errorf("corrupt %s span kind", SentFile)
			}
			kind := string(raw[pos : pos+kindLen])
			pos += kindLen
			ruleLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
			pos += 2
			if pos+ruleLen > len(raw) {
				return nil, fmt.Errorf("corrupt %s span rule", SentFile)
			}
			rule := string(raw[pos : pos+ruleLen])
			pos += ruleLen
			spans[j] = span{start: start, end: end, kind: kind, rule: rule}
		}
		out[key] = spans
	}
	if pos != len(raw) {
		return nil, fmt.Errorf("trailing bytes in %s", SentFile)
	}
	return out, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".veil.sent.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
