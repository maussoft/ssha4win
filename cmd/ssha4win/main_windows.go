// Command ssha4win is an SSH agent for Windows that lives in the
// notification area: its menu unlocks and locks the keys.
//
//	ssha4win [--autostart]
//	ssha4win --relay
//
// --autostart is how Windows starts it when the user signs in: it does not
// stay when that is switched off in the settings, and it does not complain
// when it is running already.
//
// --relay shows nothing: it copies between standard input and output and
// the pipe of the agent that is running, and ends with the connection. WSL
// uses it to reach the agent, see the README.
package main

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/maussoft/ssha4win/internal/diag"
	"github.com/maussoft/ssha4win/internal/endpoint"
	"github.com/maussoft/ssha4win/internal/ui"
	"github.com/maussoft/ssha4win/internal/update"
	"github.com/rodrigocfd/windigo/co"
	wui "github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

const appName = "ssha4win"

// version is set at build time by release.sh (-ldflags -X main.version=...).
var version = "dev"

func main() {
	var opts ui.Options
	for _, arg := range os.Args[1:] {
		switch strings.ToLower(arg) {
		case "--autostart", "-autostart", "/autostart":
			opts.Autostart = true
		case "--demo", "-demo", "/demo":
			opts.Demo = true
		case "--relay", "-relay", "/relay":
			if err := endpoint.Relay(endpoint.PipeName, os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, appName+":", err)
				os.Exit(1)
			}
			return
		default:
			wui.MsgError(nil, appName, "Unknown argument", arg+"\n\nUsage: ssha4win [--autostart]\n            ssha4win --demo\n            ssha4win --relay")
			os.Exit(1)
		}
	}

	runtime.LockOSThread() // the Win32 GUI is single-threaded
	diag.Start(appName, version, update.Verify)

	defer func() {
		if r := recover(); r != nil {
			diag.Crash(r, debug.Stack())
			wui.MsgError(nil, appName, "ssha4win crashed", fmt.Sprintf("%v\n\n%s", r, debug.Stack()))
			os.Exit(2)
		}
	}()

	// COM is needed for the file dialog.
	win.CoInitializeEx(co.COINIT_APARTMENTTHREADED | co.COINIT_DISABLE_OLE1DDE)
	defer win.CoUninitialize()

	diag.Exit(ui.Run(version, opts))
}
