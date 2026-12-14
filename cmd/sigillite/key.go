package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/logline"
)

// keyNew makes a consumer key into a file it creates and prints only the key's digest and its grant's keys entry
// (see usage). A refusal exits 2 before the file exists; a write that fails once it exists removes it and exits 1.
func keyNew(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("key new", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("out", "", "the key file to create")
	consumer := flags.String("consumer", "", "the grant's consumer id")
	upstream := flags.String("upstream", "", "the grant's upstream id")
	path := flags.String("config", "", "instance config holding the grant, to number the key")
	if err := flags.Parse(args); err != nil || *out == "" || flags.NArg() != 0 ||
		given(flags, "consumer") != given(flags, "upstream") || given(flags, "config") && (*path == "" || !given(flags, "consumer")) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	key := newKey()
	errlog := logline.NewLogger(stderr, logline.NewScrubber([]string{key}))
	fault := func(code int, msg string) int {
		errlog.Write(logline.New().Str("ts", ts()).Str("event", "key_error").Str("error", msg))
		return code
	}
	if *out == "-" {
		return fault(2, "--out: - is stdout; the key goes only into a new file")
	}
	for _, f := range []struct{ name, v string }{{"consumer", *consumer}, {"upstream", *upstream}} {
		if given(flags, f.name) && !config.ValidID(f.v) {
			return fault(2, "--"+f.name+": want an id of [a-z0-9-]{1,24}")
		}
	}
	if err := privateDir(filepath.Dir(*out)); err != nil {
		return fault(2, "--out: parent directory "+err.Error())
	}
	c, u, n, dir := "CONSUMER", "UPSTREAM", "N", "DIR"
	if given(flags, "consumer") {
		c, u = *consumer, *upstream
	}
	if *path != "" {
		entries, err := config.LoadGrantKeys(*path, config.ReadFile, u, c)
		if err != nil {
			return fault(2, err.Error())
		}
		next, err := config.NextKeyN(entries)
		if err != nil {
			return fault(2, err.Error())
		}
		n = strconv.Itoa(next)
		// NextKeyN leaves at most one entry, the key this one follows
		if len(entries) == 1 {
			dir = filepath.Dir(entries[0].DigestFile)
		}
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fault(2, "--out: exists; a key file is never overwritten")
	}
	if err != nil {
		return fault(2, "--out: "+err.Error())
	}
	if err := writeKey(f, key); err != nil {
		os.Remove(*out)
		return fault(1, "--out: write failed, the file is removed: "+err.Error())
	}
	sum := sha256.Sum256([]byte(key))
	file, _ := json.Marshal(filepath.Join(dir, c+"."+u+"."+n+".sha256"))
	fmt.Fprintf(stdout, "%s\n{\"n\": %s, \"digest_file\": %s}\n", hex.EncodeToString(sum[:]), n, file)
	errlog.Write(logline.New().Str("ts", ts()).Str("event", "key_written").Str("out", *out))
	return 0
}

// newKey is 32 bytes from crypto/rand as 64 lowercase hex, the consumer key format.
func newKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// privateDir checks that dir is a directory no group or other user can write to, so no one else can replace
// the key file before its owner reads it.
func privateDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: not a directory", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: group or world writable", dir)
	}
	return nil
}

func writeKey(f *os.File, key string) error {
	_, err := f.WriteString(key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
