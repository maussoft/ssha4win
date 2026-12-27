# ssha4win

An SSH agent for Windows that lives in the notification area. Its menu lists
your keys: one click unlocks a key (with its passphrase, if it has one) and
another click locks it again. Written in Go with
[Windigo](https://github.com/rodrigocfd/windigo).

It takes the place of the "OpenSSH Authentication Agent" of Windows and
listens where that one does, so `ssh`, Git and VS Code use it without any
setup. The difference is that you can see and decide when a key is usable.
The agent of Windows keeps every key you add, also after a restart, and has
no way to switch one off for a while. ssha4win keeps a decrypted key in
memory only, until you lock it, Windows is locked or the time you set is up.

![ssha4win](screenshot3.png)

## Features

- A key icon in the notification area: grey when every key is locked, green
  when a key is unlocked, and amber for a moment each time a key signs. A
  use of a key that you did not expect is hard to miss that way. The tooltip
  tells what the last use was, such as "Log in as git on github.com".
- The menu lists the keys with a check mark for the ones that are unlocked.
  Click a key to unlock or lock it. "Unlock all" asks for a passphrase once
  and tries it on every locked key, "Lock all" locks everything.
- "Add key from file" opens in your `.ssh` folder. On the first start the
  keys that ssh uses by itself (`id_ed25519`, `id_ecdsa`, `id_rsa`) are in
  the list already.
- Keys lock by themselves: when Windows is locked, goes to sleep or you sign
  out, and if you want after a number of minutes without use or a number of
  minutes after unlocking.
- "Ask before every use of a key" shows who wants to use which key for what,
  with Allow and Deny. With OpenSSH 8.9 and later the question names the
  server.
- Answers PuTTY and WinSCP too, as Pageant does.
- A relay for WSL, see below.
- Works with `ssh-add`: `-l` lists the unlocked keys, `-d`, `-D` and `-x`
  lock, and `ssh-add file` unlocks that key (`-t` and `-c` are followed).
- Follows the light and dark app mode of Windows.
- Checks for a newer release on request (Check for updates in the menu) and
  installs it, or opens the download page in a portable copy. Nothing is
  checked automatically.

Settings in the menu has the choices for locking and for the use of the keys:

![The settings of ssha4win](screenshot2.png)

## Using it

Start ssha4win and click the key in the notification area. Windows 11 hides
new icons behind the arrow; drag the key next to the clock to keep it in
view. Unlock a key and use `ssh` as always:

    ssh git@github.com

The `ssh.exe` of Windows (in `C:\Windows\System32\OpenSSH`) finds the agent by
itself, and so does VS Code, which uses that ssh. Git for Windows only does
when it uses the ssh of Windows and not the one that comes with it. That is a
choice in its installer ("Use external OpenSSH"), or afterwards:

    git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe

A locked key does not exist for these programs: `ssh-add -l` only lists the
unlocked ones, and ssh asks for the passphrase itself, or fails, when the key
it needs is locked.

Only one program can be the agent. The "OpenSSH Authentication Agent" service
of Windows is disabled unless you enabled it. When it runs, ssha4win says so
at start; stop it in an administrator PowerShell:

    Stop-Service ssh-agent
    Set-Service ssh-agent -StartupType Disabled

### What a request tells

Since OpenSSH 8.9 ssh tells the agent which server a login is for, by the
host key of that server. ssha4win looks the key up in your `known_hosts` to
show a name ("Log in as git on github.com"); a server that is in there with a
hashed name, or not at all, is shown by the fingerprint of its key. Older
versions of ssh and programs that are not OpenSSH only tell the user name. A
signature that Git makes for a commit (`gpg.format ssh`) is shown as "Sign a
Git commit or tag". When the request came in through agent forwarding, the
server it was forwarded to is shown too.

With "Ask before every use of a key" on, that is what the question shows,
here for a login by [srdp4win](https://github.com/maussoft/srdp4win):

![The question before a key is used](screenshot4.png)

All of this comes from the program that connects, so it is as trustworthy as
that program. It is there to recognise what you started yourself, not to
stop a program that lies.

### PuTTY and WinSCP

With "Answer PuTTY and WinSCP, as Pageant does" on, which is the default,
programs that look for Pageant find ssha4win. Only one program can be
Pageant: when PuTTY's own Pageant is running, ssha4win leaves it alone.
Keys in PuTTY's `.ppk` format cannot be added; export them in PuTTYgen with
Conversions, Export OpenSSH key.

### WSL

A program in WSL cannot open a named pipe of Windows, but it can start a
Windows program. `ssha4win.exe --relay` connects its standard input and
output to the agent that is running, and `socat` makes a Unix socket of
that. In `~/.bashrc` of the WSL distribution (after
`sudo apt install socat`, and with your own Windows user name in the path):

    export SSH_AUTH_SOCK=$HOME/.ssh/ssha4win.sock
    if ! ss -lx | grep -q "$SSH_AUTH_SOCK"; then
        rm -f "$SSH_AUTH_SOCK"
        relay="/mnt/c/Users/YOU/AppData/Local/Programs/ssha4win/ssha4win.exe --relay"
        (setsid socat UNIX-LISTEN:"$SSH_AUTH_SOCK",fork EXEC:"$relay" >/dev/null 2>&1 &)
    fi

`ssh-add -l` in WSL then lists the keys that are unlocked in Windows.

## Install

Download `ssha4win-<version>-amd64.msi` from the
[releases](https://github.com/maussoft/ssha4win/releases) and run it. It
installs `ssha4win.exe` in `%LOCALAPPDATA%\Programs\ssha4win` and adds a
"ssha4win" shortcut to the Start menu. It installs for the current user only,
so it does not need admin rights. Newer versions replace older ones. The
installer is signed by Maussoft B.V., see "Code signing" below.

After the install ssha4win starts each time you sign in to Windows, with all
keys locked. "Start ssha4win when I sign in to Windows" in the settings
switches that off. `ssha4win` also works in the Run box.

To use it without installing, download `ssha4win-<version>-amd64.exe`
instead and run it from anywhere. It is the same program the installer
installs. For Windows on ARM there is `ssha4win-<version>-arm64.exe`, a
native build that is only available as a portable exe; the installer works
there too, but runs the amd64 build emulated. A portable copy does not start
with Windows until you switch that on in the settings, the settings still go
to `%APPDATA%\ssha4win`, and Check for updates opens the download page
instead of installing.

Each release has a `SHA256SUMS` file. To check a download, compare its hash
with the one listed there, for example in PowerShell:

    Get-FileHash ssha4win-<version>-amd64.exe

### Code signing

The installer and the exes are signed with a Certum code signing certificate
issued to Maussoft B.V. To check, right-click the file in Explorer, choose
Properties and open the "Digital Signatures" tab. SmartScreen may still warn
about a new release until enough people have downloaded it ("More info", "Run
anyway"). Do not run a file that is not signed by Maussoft B.V. The source
and the build script are in this repository, so you can also build the exe
yourself.

It runs on 64-bit Windows 10 and 11.

## Security

- A decrypted key is only in the memory of ssha4win. It is never written to
  disk, and it is overwritten when the key is locked and when the program
  ends. Go does not promise that no copy is left behind, in memory that the
  garbage collector has not reused yet for example, so this is done as well
  as the language allows.
- The pipe only lets the user in who started ssha4win, from this computer.
  Any program that runs as you can ask for signatures while a key is
  unlocked, as with every SSH agent; it can never get the key itself. Lock
  the keys you do not use, or switch on "Ask before every use of a key".
- The question for a use stays above other windows and Deny is its default
  button, so typing in another window when it appears does not allow a use
  by accident.
- A key that is not encrypted on disk is no safer in ssha4win than its file:
  give it a passphrase with `ssh-keygen -p -f <file>`.
- `ssh-add -x` locks the keys but its password is not kept, so `ssh-add -X`
  cannot unlock: use the menu. A key that was added with a constraint that
  ssha4win does not have (`ssh-add -h`) is refused.

## Data

The settings and the names of the key files in the list are in
`%APPDATA%\ssha4win\settings.json`. Keys and passphrases are not stored
anywhere. The only network access is the update check you start yourself.

ssha4win keeps no log. When you record a problem in bugs4win, ssha4win sends to
it what you do and what it does, with pictures of its windows, until you stop the
recording. What you type in password boxes is left out.

## Build (on Linux)

Install the tools once:

    sudo apt install jq wixl msitools wine
    go install github.com/tc-hib/go-winres@latest

The icons, manifest (visual styles, DPI awareness) and version info are
compiled from `winres/` into `cmd/ssha4win/rsrc_windows_<arch>.syso`, which is
not committed. `run.sh` and `release.sh` generate it.

    go test ./...
    ./run.sh

`run.sh` builds `ssha4win.exe` and runs it with Wine. Wine has its own
`%APPDATA%` and home folder, so the settings and the `.ssh` folder there are
kept apart from a real install. The icon shows up in the system tray of the
desktop. The programs of the Linux desktop reach the agent in Wine through
the relay that WSL uses, see the top of `run.sh`.
`SSHA4WIN_THEME=dark ./run.sh` shows the dark colours.

`./run.sh --demo` starts it with keys that are made up, for screenshots, and
asks the question that comes before a key is used. No key or setting is read,
nothing is saved and other programs cannot reach the keys, so it can run next to
the real one.

`./screenshot.sh` makes the pictures in this readme, with `--demo`
in Wine and the title bar of Windows 11 drawn around it.

`go test ./...` tests the agent itself on Linux, with the `ssh` and `ssh-add`
of the computer if they are installed. The named pipe and the Pageant window
only exist on Windows; their tests run with Wine:

    GOOS=windows go test -c -o endpoint.test.exe ./internal/endpoint
    wine endpoint.test.exe

The icon is `winres/icon.svg`. After changing it, run `go run ./tools/genicon`
(needs Inkscape) to render the PNG files next to it, also the grey and the
amber key.

## Release

    ./release.sh          # 0.1.0 -> 0.1.1 (build, the default)
    ./release.sh minor    # 0.1.1 -> 0.2.0
    ./release.sh major    # 0.2.0 -> 1.0.0
    ./release.sh msi      # only build the MSI of the current version

`release.sh` needs a clean working tree. It raises the version in
`winres/winres.json` (`file_version`, as `major.minor.build.revision`; the
revision goes up on every release), runs the tests, builds
`dist/ssha4win-<version>-amd64.msi`, the portable
`dist/ssha4win-<version>-amd64.exe` and `dist/ssha4win-<version>-arm64.exe` and
`dist/SHA256SUMS`, commits and pushes the version bump and creates the GitHub
release with those four files. wixl cannot build an arm64 MSI, so arm64 is only
a portable exe. Besides the build tools above it needs the GitHub CLI (`gh`).
The installer is defined in `installer/ssha4win.wxs`. `release.sh` signs the
exes and the MSI with [ssctl](https://github.com/mevdschee/simplysign-go) and
the Certum certificate in SimplySign; run `ssctl login` first and log in with a
token from the SimplySign mobile app. SimplySign Desktop is not needed.

## Layout

- `internal/sshagent`: the agent. The list of keys and their lock state, the
  policy, the ssh-agent protocol and what a sign request is for. No user
  interface, tested on any platform. A key is behind the `Backend` interface,
  which only signs: `FileBackend` is a key file, and a key on a smart card or
  a phone can be another backend later.
- `internal/endpoint`: how clients reach the agent on Windows. `pipe.go` is
  the named pipe of OpenSSH and the relay for WSL, `pageant.go` the window of
  Pageant.
- `internal/ui`: the tray icon, its menu and the dialogs. `app.go` is the
  hidden window with the menu and the commands, `tray.go` the icon,
  `dialogs.go` the passphrase, the question for a use and the settings,
  `theme.go` light and dark.
- `internal/config`, `internal/update`: settings and the update check.
