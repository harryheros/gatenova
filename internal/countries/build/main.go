// Command build makes the country lists file an image carries
// (countries.SnapshotPath) from a copy of IPNova's data branch:
//
//	go run ./internal/countries/build <ipnova data directory> <output file>
//
// SHA256SUMS must carry IPNova's signature (countries.SigName), and every
// list must match its checksum and its count in meta.json, so a changed,
// damaged or half-updated copy stops the build.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gatenova/internal/countries"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: build <ipnova data directory> <output file>")
		os.Exit(2)
	}
	if err := build(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "country lists:", err)
		os.Exit(1)
	}
}

func build(dir, out string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(dir, countries.SigName))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := countries.VerifySums(raw, sig); err != nil {
		return err
	}
	sums := countries.ParseSums(bytes.NewReader(raw))
	read := func(name string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		if want := sums[name]; want != hex.EncodeToString(sum[:]) {
			return nil, fmt.Errorf("%s does not match SHA256SUMS", name)
		}
		return b, nil
	}
	mb, err := read("meta.json")
	if err != nil {
		return err
	}
	meta, date, err := countries.ParseMeta(mb)
	if err != nil {
		return err
	}
	if !meta.RegistryOnly() {
		return fmt.Errorf("IPNova %s takes seven regions from its BGP-refined lists; GateNova needs registry data only (IPNova 4.3.0 or later)", meta.Version)
	}
	l := &countries.Lists{Version: meta.Version, Date: date, V4: map[string][]string{}, V6: map[string][]string{}}
	codes := make([]string, 0, len(meta.Countries))
	for c := range meta.Countries {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	n4, n6 := 0, 0
	for _, c := range codes {
		want := meta.Countries[c]
		for _, f := range []struct {
			name  string
			count int
			into  map[string][]string
		}{{"country/ipv4/" + c + ".txt", want.IPv4, l.V4}, {"country/ipv6/" + c + ".txt", want.IPv6, l.V6}} {
			if f.count == 0 {
				continue
			}
			b, err := read(f.name)
			if err != nil {
				return err
			}
			list := countries.ParseList(bytes.NewReader(b))
			if len(list) != f.count {
				return fmt.Errorf("%s has %d blocks, meta.json says %d", f.name, len(list), f.count)
			}
			f.into[c] = list
		}
		n4 += len(l.V4[c])
		n6 += len(l.V6[c])
	}
	var buf bytes.Buffer
	if err := l.Write(&buf); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
		return err
	}
	fmt.Printf("IPNova %s: %d countries, %d IPv4 and %d IPv6 blocks, %d bytes\n", meta.Version, len(codes), n4, n6, buf.Len())
	return nil
}
