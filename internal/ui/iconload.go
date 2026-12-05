//go:build windows

package ui

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procLoadIconWithScaleDown = windows.NewLazySystemDLL("comctl32.dll").NewProc("LoadIconWithScaleDown")

// loadIconScaledDown loads icon resource id at size by size pixels, scaled
// down from the largest image in the icon (256 px). LoadImage would take the
// nearest image instead, the 48 px one for the About window, and scale it up.
// Without LoadIconWithScaleDown (Common Controls 6) it loads the 256 px image
// as it is, which DrawIconEx then draws smaller.
func loadIconScaledDown(hInst, id uintptr, size int) uintptr {
	if procLoadIconWithScaleDown.Find() == nil {
		var icon uintptr
		hr, _, _ := procLoadIconWithScaleDown.Call(hInst, id, uintptr(size), uintptr(size), uintptr(unsafe.Pointer(&icon)))
		if hr == 0 && icon != 0 {
			return icon
		}
	}
	icon, _, _ := procLoadImageW.Call(hInst, id, 1, 256, 256, 0) // IMAGE_ICON
	return icon
}
