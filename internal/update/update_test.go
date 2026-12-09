package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"0.3.0", "0.2.0", true},
		{"v0.2.1", "0.2.0", true},
		{"0.10.0", "0.9.9", true},
		{"1.0", "0.9.9", true},
		{"0.2.0", "0.2.0", false},
		{"0.1.9", "0.2.0", false},
		{"0.2", "0.2.0", false},
		{"0.3.0", "", false},
		{"0.3.0", "dev", false},
		{"0.3.0-beta", "0.2.0", false},
	} {
		if got := Newer(tc.a, tc.b); got != tc.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
	if IsRelease("dev") || !IsRelease("0.1.0") {
		t.Error("IsRelease")
	}
}

func TestParseRelease(t *testing.T) {
	data := []byte(`{
		"tag_name": "v0.3.0", "draft": false, "prerelease": false,
		"assets": [
			{"name": "notes.txt", "browser_download_url": "https://example.com/notes.txt", "size": 10},
			{"name": "ssha4win-0.3.0-amd64.msi", "browser_download_url": "https://github.com/maussoft/ssha4win/releases/download/v0.3.0/ssha4win-0.3.0-amd64.msi", "size": 3412992},
			{"name": "SHA256SUMS", "browser_download_url": "https://github.com/maussoft/ssha4win/releases/download/v0.3.0/SHA256SUMS", "size": 300}
		]}`)
	r, ok := ParseRelease(data)
	if !ok {
		t.Fatal("no release found")
	}
	want := Release{Version: "0.3.0", MsiName: "ssha4win-0.3.0-amd64.msi", MsiSize: 3412992,
		MsiURL:  "https://github.com/maussoft/ssha4win/releases/download/v0.3.0/ssha4win-0.3.0-amd64.msi",
		SumsURL: "https://github.com/maussoft/ssha4win/releases/download/v0.3.0/SHA256SUMS"}
	if r != want {
		t.Errorf("got %+v", r)
	}
	for name, bad := range map[string]string{
		"no msi":     `{"tag_name": "v0.3.0", "assets": [{"name": "a.zip", "browser_download_url": "https://x/a.zip"}]}`,
		"prerelease": `{"tag_name": "v0.3.0", "prerelease": true, "assets": [{"name": "a.msi", "browser_download_url": "https://x/a.msi"}]}`,
		"not https":  `{"tag_name": "v0.3.0", "assets": [{"name": "a.msi", "browser_download_url": "http://x/a.msi"}]}`,
		"invalid":    `not json`,
	} {
		if _, ok := ParseRelease([]byte(bad)); ok {
			t.Errorf("%s: expected no release", name)
		}
	}
}

func TestDownload(t *testing.T) {
	body := strings.Repeat("m", 200000)
	sums := fmt.Sprintf("%x  other.exe\n%x *../evil/x.msi\n", sha256.Sum256([]byte("other")), sha256.Sum256([]byte(body)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/SHA256SUMS" {
			w.Write([]byte(sums))
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Write([]byte(body))
	}))
	defer srv.Close()
	var verified string
	verify = func(path string) error { verified = path; return nil }
	defer func() { verify = verifySignature }()

	dir := t.TempDir()
	var last int64
	r := Release{MsiURL: srv.URL + "/x.msi", MsiName: "../evil/x.msi", MsiSize: int64(len(body)), SumsURL: srv.URL + "/SHA256SUMS"}
	path, err := Download(context.Background(), r, dir, func(done, total int64) { last = done })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(path, dir) || last != int64(len(body)) || verified != path {
		t.Fatalf("path %s, progress %d, verified %s", path, last, verified)
	}
	data, _ := os.ReadFile(path)
	if len(data) != len(body) {
		t.Fatal("incomplete file")
	}
	os.Remove(path)
	r.MsiName = "x.msi"

	fail := func(name string, r Release) {
		t.Helper()
		if _, err := Download(context.Background(), r, dir, nil); err == nil {
			t.Fatalf("%s must fail", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("%s left a file", name)
		}
	}
	fail("a name that is not in SHA256SUMS", r)
	sums = fmt.Sprintf("%x  x.msi\n", sha256.Sum256([]byte(body)))
	bad := r
	bad.MsiSize = 5
	fail("a size mismatch", bad)
	bad = r
	bad.SumsURL = ""
	fail("a release without SHA256SUMS", bad)
	sums = fmt.Sprintf("%x  x.msi\n", sha256.Sum256([]byte("other")))
	fail("a checksum mismatch", r)
	sums = fmt.Sprintf("%x  x.msi\n", sha256.Sum256([]byte(body)))
	verify = func(string) error { return errors.New("unsigned") }
	fail("an unsigned file", r)
}
