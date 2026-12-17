// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Key length limits, in bytes.
const (
	MinKeyLen = 16
	MaxKeyLen = 64
)

// LoadKeys reads a key file: one "id key" pair per line, the id a number
// from 1 to 255 and the key 16 to 64 bytes of text with no spaces. The key
// bytes are the text as written, the same bytes a client is given with
// --pool-key. Blank lines and lines that start with '#' are skipped.
func LoadKeys(path string) (map[byte][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	keys, err := ParseKeys(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return keys, nil
}

// ParseKeys reads key file text; see LoadKeys. A file with no keys is an
// error, so a mistake in the file does not leave the pool off unseen.
func ParseKeys(r io.Reader) (map[byte][]byte, error) {
	keys := make(map[byte][]byte)
	s := bufio.NewScanner(r)
	line := 0
	for s.Scan() {
		line++
		text := strings.TrimSpace(s.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: want \"id key\"", line)
		}
		if err := addKey(keys, fields[0], fields[1]); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no keys in file")
	}
	return keys, nil
}

// ParseKeysEnv reads keys from the text of an environment variable:
// "id=key" entries split by commas, for example "1=first-key,2=second-key".
// The id and key rules are those of the key file. The entry is split at its
// first '=', so a key may contain '='. A key cannot contain a comma or a
// space here; a key that has one must go in a key file. Spaces around an
// entry are removed. Text with no entry is an error.
func ParseKeysEnv(text string) (map[byte][]byte, error) {
	keys := make(map[byte][]byte)
	for i, entry := range strings.Split(text, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		id, key, ok := strings.Cut(entry, "=")
		if !ok || strings.ContainsAny(key, " \t") {
			return nil, fmt.Errorf("entry %d: want \"id=key\" with no spaces", i+1)
		}
		if err := addKey(keys, id, key); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no keys")
	}
	return keys, nil
}

// addKey checks one id and key and puts them in keys.
func addKey(keys map[byte][]byte, idText, keyText string) error {
	id, err := strconv.Atoi(idText)
	if err != nil || id < 1 || id > 255 {
		return fmt.Errorf("key id must be a number from 1 to 255")
	}
	key := []byte(keyText)
	if len(key) < MinKeyLen || len(key) > MaxKeyLen {
		return fmt.Errorf("key must be %d to %d bytes, got %d", MinKeyLen, MaxKeyLen, len(key))
	}
	if _, dup := keys[byte(id)]; dup {
		return fmt.Errorf("key id %d given twice", id)
	}
	keys[byte(id)] = key
	return nil
}
