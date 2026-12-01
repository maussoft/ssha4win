// Command genicon renders the application icon, winres/icon.svg, with
// Inkscape into the PNG files that go-winres puts in the executable and
// release.sh packs into the installer icon. It also makes the two other
// icons of the notification area from it: the same key in grey (all keys
// locked) and in amber (a key is signing).
//
// Run from the repository root (needs inkscape):
//
//	go run ./tools/genicon
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const svg = "winres/icon.svg"

// The two colours of the gradient in icon.svg, and what replaces them.
var green = [2]string{"#5BD46D", "#1F9D3A"}

var variants = []struct {
	name   string
	colors [2]string
	sizes  []int // 256 is the file without a number
}{
	{"icon", green, []int{256, 48, 32, 24, 20, 16}},
	{"locked", [2]string{"#B4BAC4", "#737B87"}, []int{48, 32, 24, 20, 16}},
	{"busy", [2]string{"#FFD75E", "#F08C00"}, []int{48, 32, 24, 20, 16}},
}

func main() {
	src, err := os.ReadFile(svg)
	if err != nil {
		log.Fatal(err)
	}
	tmp, err := os.MkdirTemp("", "genicon")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	for _, v := range variants {
		text := string(src)
		for i, c := range green {
			if !strings.Contains(text, c) {
				log.Fatalf("%s: colour %s not found", svg, c)
			}
			text = strings.ReplaceAll(text, c, v.colors[i])
		}
		in := filepath.Join(tmp, v.name+".svg")
		if err := os.WriteFile(in, []byte(text), 0o644); err != nil {
			log.Fatal(err)
		}
		for _, size := range v.sizes {
			out := fmt.Sprintf("winres/%s%d.png", v.name, size)
			if size == 256 {
				out = fmt.Sprintf("winres/%s.png", v.name)
			}
			px := fmt.Sprint(size)
			cmd := exec.Command("inkscape", in, "--export-type=png", "--export-filename="+out, "-w", px, "-h", px)
			if b, err := cmd.CombinedOutput(); err != nil {
				log.Fatalf("inkscape: %v\n%s", err, b)
			}
		}
	}
}
