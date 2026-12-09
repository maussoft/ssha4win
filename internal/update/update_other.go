//go:build !windows

package update

import "errors"

// verifySignature only works on Windows. The tests replace it.
func verifySignature(string) error {
	return errors.New("signatures can only be checked on Windows")
}
