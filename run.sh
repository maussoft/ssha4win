#!/bin/bash
#
# go install github.com/tc-hib/go-winres@latest
# sudo apt install wine
#
# Cross compiles ssha4win.exe for Windows and runs it with Wine:
#
#   ./run.sh
#   ./run.sh --demo     # made up keys, for screenshots
#
# The icon appears in the system tray of the desktop, or in a small window
# of its own when the desktop has none. Wine keeps its own %APPDATA% and
# home folder: the settings are stored in
# ~/.wine/drive_c/users/$USER/AppData/Roaming/ssha4win and the keys are
# looked for in ~/.wine/drive_c/users/$USER/.ssh.
#
# The programs of this computer reach the agent in Wine through the relay
# that WSL uses too (needs socat):
#
#   socat UNIX-LISTEN:/tmp/ssha4win.sock,fork EXEC:"wine ssha4win.exe --relay" &
#   SSH_AUTH_SOCK=/tmp/ssha4win.sock ssh-add -l
set -e
cd "$(dirname "$0")"

# Check the dependencies.
missing=
command -v go >/dev/null || missing="$missing go"
command -v wine >/dev/null || missing="$missing wine"
winres=$(command -v go-winres || echo ~/go/bin/go-winres)
[ -x "$winres" ] || missing="$missing go-winres"
if [ -n "$missing" ]; then
	echo "missing:$missing" >&2
	echo "install with: sudo apt install golang wine" >&2
	echo "              go install github.com/tc-hib/go-winres@latest" >&2
	exit 1
fi

# Build the exe with icons, manifest and version info.
"$winres" make --arch amd64 --out cmd/ssha4win/rsrc
GOOS=windows GOARCH=amd64 go build -ldflags="-H windowsgui" -o ssha4win.exe ./cmd/ssha4win

# Run it.
exec wine ssha4win.exe "$@"
