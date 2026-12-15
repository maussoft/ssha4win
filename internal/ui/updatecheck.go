//go:build windows

package ui

// The update check, the same in all 4win programs: on request it asks
// GitHub for the latest release and offers to install it when it is newer.
// The check and the download run in the background, behind a window with a
// progress bar and a Cancel button. msiexec shows the installer, and the
// MSI starts the program again when it is done. Nothing is checked
// automatically.
//
// Keep this file the same in all programs (only the import path of the
// update package differs): what differs goes in updateHooks.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"

	"github.com/maussoft/ssha4win/internal/update"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"golang.org/x/sys/windows"
)

// updateHooks is what a program gives the update check.
type updateHooks struct {
	version string                                // the running version
	owner   func() ui.Parent                      // the window the dialogs belong to
	modal   func(opts *ui.VarOptsModal) *ui.Modal // a modal window in the colours of the program
	msgBox  func(text string, flags co.MB) co.ID  // a message box of the program
	note    string                                // added to the question to install; may be empty
	hint    func() string                         // added when the check fails; may be nil
	confirm func() bool                           // asked before the download, such as to save; may be nil
	folder  func() (string, error)                // where the MSI goes; nil for the temp folder
	quit    func()                                // closes the program, so that the MSI can replace it
}

var updating bool // one update check at a time

// checkUpdates runs from the menu. installed() tells whether this is the
// copy the MSI installed: a portable copy cannot update itself (the MSI
// would install a second copy next to it), so it opens the download page.
func checkUpdates(h updateHooks) {
	if updating {
		return
	}
	updating = true
	defer func() { updating = false }()

	if !update.IsRelease(h.version) {
		h.msgBox("This is a development build ("+h.version+"). Updates are only for installed releases.", co.MB_ICONINFORMATION)
		return
	}
	var r update.Release
	var ok bool
	err := updateProgress(h, "Checking for updates", "Asking GitHub for the latest release...",
		func(ctx context.Context, _ func(done, total int64)) error {
			var err error
			r, ok, err = update.Latest(ctx, h.version)
			slog.Info("update check", "latest", r.Version, "err", err)
			return err
		})
	switch {
	case errors.Is(err, context.Canceled):
		return
	case err != nil:
		text := "Could not check for updates.\n\n" + err.Error()
		if h.hint != nil {
			if s := h.hint(); s != "" {
				text += "\n\n" + s
			}
		}
		h.msgBox(text, co.MB_ICONEXCLAMATION)
		return
	case !ok || !update.Newer(r.Version, h.version):
		h.msgBox(appName+" is up to date. You have the latest version ("+h.version+").", co.MB_ICONINFORMATION)
		return
	case !installed():
		if h.msgBox(fmt.Sprintf("%s %s is available (you have %s).\n\nThis copy is not installed, so it cannot update itself. Open the download page?",
			appName, r.Version, h.version), co.MB_YESNO|co.MB_ICONINFORMATION) == co.ID_YES {
			openDownloadPage(h)
		}
		return
	}
	text := fmt.Sprintf("%s %s is available (you have %s).\n\nDownload and install it now? %s closes during the installation and starts again when it is done.",
		appName, r.Version, h.version, appName)
	if h.note != "" {
		text += " " + h.note
	}
	if h.msgBox(text, co.MB_YESNO|co.MB_ICONINFORMATION) != co.ID_YES || (h.confirm != nil && !h.confirm()) {
		return
	}
	dir := os.TempDir()
	if h.folder != nil {
		dir, err = h.folder()
	}
	var path string
	if err == nil {
		err = updateProgress(h, "Downloading the update", r.MsiName,
			func(ctx context.Context, progress func(done, total int64)) error {
				var err error
				path, err = update.Download(ctx, r, dir, progress)
				slog.Info("update download", "file", r.MsiName, "err", err)
				return err
			})
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if err == nil {
		// msiexec from System32, not one found on the PATH. It shows the
		// installer; the MSI replaces the running program, so it closes.
		var system string
		if system, err = windows.GetSystemDirectory(); err == nil {
			err = exec.Command(filepath.Join(system, "msiexec.exe"), "/i", path,
				"/l*v", filepath.Join(dir, appName+"-update.log")).Start()
		}
	}
	if err != nil {
		h.msgBox("Could not install the update.\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
		return
	}
	h.quit()
}

func openDownloadPage(h updateHooks) {
	verb, _ := windows.UTF16PtrFromString("open")
	url, _ := windows.UTF16PtrFromString(repoURL + "/releases/latest")
	windows.ShellExecute(windows.Handle(h.owner().Hwnd()), verb, url, nil, nil, windows.SW_SHOWNORMAL)
}

// updateProgress runs work in the background while a window shows its
// progress, and returns its error. Cancel, Esc or closing the window
// cancels it; the error is then context.Canceled.
func updateProgress(h updateHooks, title, text string, work func(ctx context.Context, progress func(done, total int64)) error) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var done, total atomic.Int64
	result := make(chan error, 1)

	wnd := h.modal(ui.OptsModal().Title(title).Size(ui.Dpi(420, 132)))
	label := ui.NewStatic(wnd, ui.OptsStatic().Text(text).Position(ui.Dpi(14, 14)).Size(ui.Dpi(392, 20)).
		CtrlStyle(co.SS_LEFT|co.SS_NOPREFIX|co.SS_ENDELLIPSIS))
	bar := ui.NewProgressBar(wnd, ui.OptsProgressBar().Position(ui.Dpi(14, 40)).Size(ui.Dpi(392, 18)).Range(0, 1000))
	detail := ui.NewStatic(wnd, ui.OptsStatic().Position(ui.Dpi(14, 66)).Size(ui.Dpi(392, 20)).
		CtrlStyle(co.SS_LEFT|co.SS_NOPREFIX))
	btnCancel := ui.NewButton(wnd, ui.OptsButton().Text("Cancel").Position(ui.Dpi(322, 94)).Width(ui.DpiX(84)).
		CtrlId(uint16(co.ID_CANCEL)))

	const timerID = 1
	var err error
	finished, cancelled, marquee := false, false, true
	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		bar.SetMarquee(true)
		wnd.Hwnd().SetTimer(timerID, 100)
		go func() {
			result <- work(ctx, func(d, t int64) { done.Store(d); total.Store(t) })
		}()
		return 0
	})
	// The window looks at the work every 100 ms: the goroutine never
	// touches it, so it can close at any time.
	wnd.On().WmTimer(timerID, func() {
		select {
		case err = <-result:
			finished = true
			wnd.Hwnd().KillTimer(timerID)
			wnd.Hwnd().SendMessage(co.WM_CLOSE, 0, 0)
			return
		default:
		}
		if t := total.Load(); t > 0 && !cancelled {
			if marquee {
				bar.SetMarquee(false)
				marquee = false
			}
			d := done.Load()
			bar.SetPos(int(d * 1000 / t))
			s := fmt.Sprintf("%.1f MB of %.1f MB", float64(d)/(1<<20), float64(t)/(1<<20))
			if detail.Text() != s {
				detail.Hwnd().SetWindowText(s)
			}
		}
	})
	btnCancel.On().BnClicked(func() { // also Esc
		cancelled = true
		cancel()
		label.Hwnd().SetWindowText("Cancelling...")
		btnCancel.Hwnd().EnableWindow(false)
	})
	wnd.ShowModal()

	if !finished { // closed with the close button or Alt+F4
		cancelled = true
		cancel()
		err = <-result
	}
	if cancelled {
		return context.Canceled
	}
	return err
}
