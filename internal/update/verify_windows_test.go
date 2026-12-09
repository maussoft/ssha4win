package update

import (
	"os"
	"path/filepath"
	"testing"
)

// TestVerifySignature checks the Authenticode check against a signed
// release MSI, named by SIGNED_MSI, and against an unsigned file.
func TestVerifySignature(t *testing.T) {
	p := os.Getenv("SIGNED_MSI")
	if p == "" {
		t.Skip("SIGNED_MSI is not set")
	}
	if err := verifySignature(p); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	unsigned := filepath.Join(t.TempDir(), "unsigned.exe")
	os.WriteFile(unsigned, []byte("MZ"), 0o644)
	if err := verifySignature(unsigned); err == nil {
		t.Fatal("an unsigned file passed")
	}
}
