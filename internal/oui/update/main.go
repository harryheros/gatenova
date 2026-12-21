// Command update writes ../vendors.txt from the IEEE registry as published in
// the npm package oui-data (index.json). Run it with "make oui".
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"

	"gatenova/internal/oui"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 4 {
		log.Fatal("usage: update <index.json> <oui-data version> <vendors.txt>")
	}
	src, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	var registry map[string]string
	if err := json.Unmarshal(src, &registry); err != nil {
		log.Fatal(err)
	}
	valid := regexp.MustCompile(`^(?:[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9})$`)
	byName := map[string][]string{}
	n := 0
	for prefix, entry := range registry {
		if !valid.MatchString(prefix) {
			log.Fatalf("unexpected prefix %q", prefix)
		}
		registrant, _, _ := strings.Cut(entry, "\n") // the address follows
		if name := oui.Shorten(registrant); name != "" {
			byName[name] = append(byName[name], prefix)
			n++
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	slices.Sort(names)
	var out strings.Builder
	fmt.Fprintf(&out, "# IEEE registry of MAC address prefixes, from oui-data %s. Written by \"make oui\"; do not edit.\n", os.Args[2])
	for _, name := range names {
		slices.Sort(byName[name])
		fmt.Fprintf(&out, "%s\t%s\n", name, strings.Join(byName[name], " "))
	}
	if err := os.WriteFile(os.Args[3], []byte(out.String()), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d prefixes of %d makers\n", n, len(names))
}
