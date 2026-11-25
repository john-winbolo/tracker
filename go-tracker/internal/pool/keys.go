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
		id, err := strconv.Atoi(fields[0])
		if err != nil || id < 1 || id > 255 {
			return nil, fmt.Errorf("line %d: key id must be a number from 1 to 255", line)
		}
		key := []byte(fields[1])
		if len(key) < MinKeyLen || len(key) > MaxKeyLen {
			return nil, fmt.Errorf("line %d: key must be %d to %d bytes, got %d", line, MinKeyLen, MaxKeyLen, len(key))
		}
		if _, dup := keys[byte(id)]; dup {
			return nil, fmt.Errorf("line %d: key id %d given twice", line, id)
		}
		keys[byte(id)] = key
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no keys in file")
	}
	return keys, nil
}
