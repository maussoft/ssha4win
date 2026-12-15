package diag

import (
	"bytes"
	"encoding/base64"
	"hash/maphash"
	"image"
	"image/png"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Pictures of the windows of this program, and of nothing else that is on the
// screen: every window draws itself.

var (
	gdi32 = windows.NewLazySystemDLL("gdi32.dll")

	procPrintWindow        = user32.NewProc("PrintWindow")
	procGetWindowRect      = user32.NewProc("GetWindowRect")
	procIsIconic           = user32.NewProc("IsIconic")
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procGdiFlush           = gdi32.NewProc("GdiFlush")
	procBitBlt             = gdi32.NewProc("BitBlt")

	// Wine has no window that draws itself. There, which is only for tests,
	// the picture is of the screen where the window is.
	isWine = sync.OnceValue(func() bool {
		return windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil
	})
)

// settle is how long a window gets to show the result of what the user did.
const settle = 300 * time.Millisecond

// picture asks for a picture, which is made when nothing more happens.
func (u *uiHook) picture() {
	select {
	case u.shoot <- struct{}{}:
	default:
	}
}

func (u *uiHook) pictures(stop chan struct{}) {
	var seen uint64
	seed := maphash.MakeSeed()
	for {
		select {
		case <-stop:
			return
		case <-u.shoot:
		}
		asked := time.Now()
		for waiting := true; waiting; { // until it is quiet, but not for ever
			select {
			case <-u.shoot:
				waiting = time.Since(asked) < 3*settle
			case <-time.After(settle):
				waiting = false
			}
		}
		img, ok := u.capture()
		if img == nil {
			continue // no window
		}
		if !ok { // it cannot tell that nothing changed
			u.s.log.Warn("no picture")
			continue
		}
		sum := maphash.Bytes(seed, img.Pix) ^ uint64(img.Rect.Dx())<<32 ^ uint64(img.Rect.Dy())
		if sum == seen {
			u.s.log.Info("picture", "same", true)
			continue
		}
		seen = sum
		var b bytes.Buffer
		if (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&b, img) == nil {
			u.s.log.Info("picture", "same", false, "width", img.Rect.Dx(), "height", img.Rect.Dy(),
				"data", base64.StdEncoding.EncodeToString(b.Bytes()))
		}
	}
}

// capture draws the windows over each other as they are on the screen. It
// reports whether that worked for all.
func (u *uiHook) capture() (*image.RGBA, bool) {
	var rects []image.Rectangle
	var list []uintptr
	var all image.Rectangle
	for _, w := range u.windows() {
		rc := windowRect(w)
		if r, _, _ := procIsIconic.Call(w); r != 0 || rc.Dx() < 8 || rc.Dy() < 8 || rc.Dx() > 1<<14 || rc.Dy() > 1<<14 {
			continue
		}
		list, rects, all = append(list, w), append(rects, rc), all.Union(rc)
	}
	if all.Empty() {
		return nil, false
	}
	ok := true
	out := image.NewRGBA(image.Rect(0, 0, all.Dx(), all.Dy()))
	for i := len(list) - 1; i >= 0; i-- {
		ok = draw(out, list[i], rects[i], all.Min) && ok
		for _, c := range children(list[i]) {
			if u.isSecret(c) {
				black(out, windowRect(c).Sub(all.Min))
			}
		}
	}
	return out, ok
}

func windowRect(hwnd uintptr) image.Rectangle {
	var rc windows.Rect
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	return image.Rect(int(rc.Left), int(rc.Top), int(rc.Right), int(rc.Bottom))
}

func black(img *image.RGBA, r image.Rectangle) {
	r = r.Intersect(img.Rect)
	for y := r.Min.Y; y < r.Max.Y; y++ {
		row := img.Pix[img.PixOffset(r.Min.X, y):img.PixOffset(r.Max.X, y)]
		for i := range row {
			row[i] = 0
			if i%4 == 3 {
				row[i] = 255
			}
		}
	}
}

type bitmapInfoHeader struct {
	size          uint32
	width, height int32
	planes, bits  uint16
	rest          [6]uint32
}

func draw(out *image.RGBA, hwnd uintptr, on image.Rectangle, origin image.Point) bool {
	at := on.Sub(origin)
	w, h := at.Dx(), at.Dy()
	screen, _, _ := procGetDC.Call(0)
	defer procReleaseDC.Call(0, screen)
	mem, _, _ := procCreateCompatibleDC.Call(screen)
	if mem == 0 {
		return false
	}
	defer procDeleteDC.Call(mem)
	bi := bitmapInfoHeader{width: int32(w), height: -int32(h), planes: 1, bits: 32}
	bi.size = uint32(unsafe.Sizeof(bi))
	var bits unsafe.Pointer
	bmp, _, _ := procCreateDIBSection.Call(screen, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		return false
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(mem, bmp)
	defer procSelectObject.Call(mem, old)
	const renderFullContent = 2
	if isWine() {
		procBitBlt.Call(mem, 0, 0, uintptr(w), uintptr(h), screen, uintptr(on.Min.X), uintptr(on.Min.Y), 0x00CC0020) // SRCCOPY
	} else if ok, _, _ := procPrintWindow.Call(hwnd, mem, renderFullContent); ok == 0 {
		return false
	}
	procGdiFlush.Call()
	src := unsafe.Slice((*byte)(bits), w*h*4)
	for y := range h {
		to := out.Pix[out.PixOffset(at.Min.X, at.Min.Y+y):]
		from := src[y*w*4 : (y+1)*w*4]
		for i := 0; i < len(from); i += 4 {
			to[i], to[i+1], to[i+2], to[i+3] = from[i+2], from[i+1], from[i], 255
		}
	}
	return true
}
