#!/bin/bash
#
# go install github.com/tc-hib/go-winres@latest
# sudo apt install wine xvfb xdotool imagemagick python3-fonttools jq curl unzip
#
# Makes screenshot2.png and screenshot3.png and screenshot4.png, the pictures in the readme:
#
#   ./screenshot.sh           # writes them next to this script
#   ./screenshot.sh /tmp      # writes them somewhere else
#
# It builds ssha4win.exe and runs it with --demo in Wine, on an invisible display
# at 200% scaling. The pictures are of the settings, the menu and the question.
set -e
cd "$(dirname "$0")"
out=$(realpath "${1:-.}")
app=ssha4win

# ---- the same in all 4win apps, from here ----

# The dark desktop around the window: the same on all four sides, as a
# percentage of the width of the full picture.
margin=1.5
# The fonts and a Wine prefix, shared by the 4win apps. It can be deleted at
# any time.
cache=${XDG_CACHE_HOME:-$HOME/.cache}/4win-screenshot
fonts=$cache/fonts

missing=
for cmd in awk go wine Xvfb xdotool convert import python3 jq curl unzip flock; do
	command -v $cmd >/dev/null || missing="$missing $cmd"
done
python3 -c 'import fontTools' 2>/dev/null || missing="$missing python3-fonttools"
winres=$(command -v go-winres || echo ~/go/bin/go-winres)
[ -x "$winres" ] || missing="$missing go-winres"
if [ -n "$missing" ]; then
	echo "missing:$missing, see the top of $0" >&2
	exit 1
fi

# One at a time: the apps share the Wine prefix.
mkdir -p "$fonts"
exec 9>"$cache/lock"
flock 9

# The fonts of Windows may not be passed on, so without them others that look
# like them are used. To get the real ones, give it the install.wim of a Windows
# 11 ISO once (needs wimtools), they are kept in ~/.cache/4win-screenshot:
#
#   WINDOWS_WIM=/mnt/sources/install.wim ./screenshot.sh
windows=$cache/windows
if [ -n "$WINDOWS_WIM" ]; then
	command -v wimlib-imagex >/dev/null || { echo "missing: wimlib-imagex (wimtools)" >&2; exit 1; }
	rm -rf "$windows.tmp"
	wimlib-imagex extract "$WINDOWS_WIM" 1 --no-acls --dest-dir="$windows.tmp" \
		/Windows/Fonts/{segoeui,segoeuib,seguisb,seguisym,SegUIVar,consola,consolab,calibri,calibrib,calibrii}.ttf >/dev/null
	# Wine cannot use the variable font: make a regular and a semibold one of it.
	python3 - "$windows.tmp" <<'PY'
import sys
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
family = "Segoe UI Variable Text"
for file, weight, style in ("segvar", 400, "Regular"), ("segvarb", 600, "Bold"):
    f = TTFont(sys.argv[1] + "/SegUIVar.ttf")
    del f["GPOS"]  # fontTools trips over it, and GDI does not kern
    f = instantiateVariableFont(f, {"opsz": 10.5, "wght": weight})
    for i in 1, 2, 4, 6, 16, 17, 21, 22, 25:
        f["name"].removeNames(nameID=i)
    for i, s in {1: family, 2: style, 4: family + " " + style, 6: "SegoeUIVariableText-" + style}.items():
        f["name"].setName(s, i, 3, 1, 0x409)
    bold = style == "Bold"
    f["OS/2"].usWeightClass = 700 if bold else 400
    f["OS/2"].fsSelection = f["OS/2"].fsSelection & ~0x61 | (0x20 if bold else 0x40)
    f["head"].macStyle = int(bold)
    f.save(sys.argv[1] + "/" + file + ".ttf")
PY
	rm "$windows.tmp/SegUIVar.ttf"
	mkdir -p "$windows"
	mv "$windows.tmp"/*.ttf "$windows/"
	rmdir "$windows.tmp"
fi

# Wine has no Segoe UI, Consolas and Calibri. Selawik (of Microsoft),
# Inconsolata made as wide as Consolas, and Carlito take their places: their
# letters are as wide, so everything fits as it does on Windows.
fetch() { # url sha256 file
	[ -f "$3" ] && return
	curl -sfL --max-time 60 -o "$3.tmp" "$1"
	echo "$2  $3.tmp" | sha256sum -c --quiet
	mv "$3.tmp" "$3"
}
fetch https://github.com/microsoft/Selawik/releases/download/1.01/Selawik_Release.zip \
	3f62c51e05e3b5a1e6241cf92a371f0be2ea1183aa87b30718bbd40832a8d423 "$cache/selawik.zip"
google=https://raw.githubusercontent.com/google/fonts
fetch "$google/0b58fb370093f9a9f4ff785d94405710b79de67c/ofl/inconsolata/Inconsolata%5Bwdth,wght%5D.ttf" \
	23ded25b447074d00659392bf9b1123d89df55cb07b0ad9bfef3366d199b5fcb "$cache/inconsolata.ttf"
carlito=$google/605c9f29dd5770762bd7ee8ea8ac4ae7664b2b7b/ofl/carlito/Carlito
fetch "$carlito-Regular.ttf" f6418f708baede9789daef5d458c0f53d2a888af9820e8062934e504fedc6595 "$fonts/carlito.ttf"
fetch "$carlito-Bold.ttf" bb5d20f79b82599ec72983597437373a80f2d2085fa91fc144fd74e876a594db "$fonts/carlitob.ttf"
fetch "$carlito-Italic.ttf" 0b019225e58d702bfedcbd35c21696769f8ee115cb6343f84c2f240312450d1c "$fonts/carlitoi.ttf"
unzip -qoj "$cache/selawik.zip" selawk.ttf selawkb.ttf selawksb.ttf -d "$fonts"
# Consolas is 0.55 em wide; at 11 points and 200% its lines are 36 pixels high.
python3 - "$cache/inconsolata.ttf" "$fonts/mono.ttf" <<'PY'
import sys
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
f = instantiateVariableFont(TTFont(sys.argv[1]), {"wdth": 110, "wght": 400})
em = f["head"].unitsPerEm
up, down = round(em * 0.96), round(em * 0.262)
f["hhea"].ascent, f["hhea"].descent, f["hhea"].lineGap = up, -down, 0
o = f["OS/2"]
o.usWinAscent, o.usWinDescent = up, down
o.sTypoAscender, o.sTypoDescender, o.sTypoLineGap = up, -down, 0
for i in 16, 17, 21, 22, 25:
    f["name"].removeNames(nameID=i)
for i, s in {1: "Shot Mono", 2: "Regular", 4: "Shot Mono", 6: "ShotMono-Regular"}.items():
    f["name"].setName(s, i, 3, 1, 0x409)
f.save(sys.argv[2])
PY

# The regular and semibold font of the windows. The real fonts have a Wine
# prefix of their own.
prefix=$cache/prefix ui=$fonts/selawk.ttf semibold=$fonts/selawksb.ttf boldfile=selawkb.ttf family=Selawik
if [ -f "$windows/segoeui.ttf" ]; then
	fonts=$windows prefix=$cache/prefix-windows
	ui=$fonts/segoeui.ttf semibold=$fonts/seguisb.ttf boldfile=segoeuib.ttf family="Segoe UI"
fi

# Start the invisible display.
tmp=$(mktemp -d)
export WINEPREFIX=$prefix WINEDEBUG=-all LC_ALL=C.UTF-8
export WINEDLLOVERRIDES="winemenubuilder.exe=d;mscoree=;mshtml="
xvfb=
cleanup() {
	[ -z "$xvfb" ] || { wineserver -k || true; kill "$xvfb" || true; }
	rm -rf "$tmp"
}
trap cleanup EXIT
Xvfb -displayfd 3 -screen 0 2400x1600x24 3>"$tmp/display" >/dev/null 2>&1 9>&- &
xvfb=$!
for _ in {1..50}; do [ -s "$tmp/display" ] && break; sleep 0.1; done
DISPLAY=:$(cat "$tmp/display")
export DISPLAY
unset WAYLAND_DISPLAY

# Set up Wine: the fonts, the message font and colours of Windows 11, 200%
# scaling and a caret that does not blink.
[ -f "$WINEPREFIX/system.reg" ] || timeout 90 wineboot -i >/dev/null 2>&1 9>&-
cp "$fonts"/*.ttf "$WINEPREFIX/drive_c/windows/Fonts/"
# For weight 600 Windows takes the semibold font, but Wine the bold one: make
# the semibold font the bold one of the family. An app that uses weight 700 has
# bold=700 above.
[ "$bold" = 700 ] || python3 - "$semibold" "$WINEPREFIX/drive_c/windows/Fonts/$boldfile" "$family" <<'PY'
import sys
from fontTools.ttLib import TTFont
f = TTFont(sys.argv[1])
family = sys.argv[3]
for i in 1, 2, 4, 6, 16, 17, 21, 22:
    f["name"].removeNames(nameID=i)
for i, s in {1: family, 2: "Bold", 4: family + " Bold", 6: family.replace(" ", "") + "-Bold"}.items():
    f["name"].setName(s, i, 3, 1, 0x409)
f["OS/2"].usWeightClass = 700
f["OS/2"].fsSelection = f["OS/2"].fsSelection & ~0x40 | 0x20
f["head"].macStyle |= 1
f.save(sys.argv[2])
PY
python3 - "$family" >"$tmp/setup.reg" <<'PY'
import struct, sys
font = struct.pack("<5i8B", 9, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0) + "Segoe UI".encode("utf-16le").ljust(64, b"\0")
font = "hex:" + ",".join("%02x" % b for b in font)
# Selawik has no Greek, such as the sum sign.
link = ",".join("%02x" % b for b in b"carlito.ttf,Carlito\0\0")
print("REGEDIT4")
if sys.argv[1] == "Selawik":
    print(r'''
[HKEY_CURRENT_USER\Software\Wine\Fonts\Replacements]
"Segoe UI"="Selawik"
"Segoe UI Semibold"="Selawik Semibold"
"Consolas"="Shot Mono"
"Calibri"="Carlito"

[HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\FontLink\SystemLink]
"Selawik"=hex(7):LINK
"Selawik Bold"=hex(7):LINK'''.replace("LINK", link))
print(r'''

[HKEY_CURRENT_USER\Control Panel\Desktop]
"LogPixels"=dword:000000c0
"FontSmoothing"="2"
"FontSmoothingType"=dword:00000001
"CursorBlinkRate"="-1"

[HKEY_CURRENT_USER\Control Panel\Colors]
"Hilight"="0 120 215"

[HKEY_CURRENT_USER\Control Panel\Desktop\WindowMetrics]''')
for name in "CaptionFont", "SmCaptionFont", "MenuFont", "StatusFont", "MessageFont", "IconFont":
    print('"%s"=%s' % (name, font))
PY
timeout 60 wine regedit /S "$(winepath -w "$tmp/setup.reg" 2>/dev/null 9>&-)" 9>&-

# The colours of the app and of what is drawn around it: light or dark.
theme=light

# start_app starts the app with --demo.
start_app() { # arguments...
	env "${app^^}_THEME=$theme" wine "$app.exe" --demo "$@" >/dev/null 2>&1 9>&- &
}

# find_window waits for a window with a name that matches, and makes it the
# one that the functions below work on.
find_window() { # pattern
	id=
	for _ in {1..80}; do
		id=$(xdotool search --onlyvisible --name "$1" 2>/dev/null | head -1) || true
		[ -z "$id" ] || break
		sleep 0.25
	done
	[ -n "$id" ] || { echo "$app did not open a window named $1" >&2; exit 1; }
}

# open_app starts the app and waits for its window, which gets the given size
# in pixels (twice that of 100% scaling). Without one it keeps its own size.
open_app() { # [width height]
	start_app
	find_window "$app"
	[ -z "$1" ] || xdotool windowsize "$id" "$1" "$2"
	xdotool windowfocus "$id" mousemove 2390 1590
	sleep 2
}

# close_app ends the app, to start it again.
close_app() {
	wineserver -k || true
	sleep 1
}

# tray_menu opens the menu of the icon in the notification area, which is a
# small window at the top left here, and makes it the window to work on.
tray_menu() {
	local before now new HEIGHT
	before=$(xdotool search --onlyvisible --name '.*' 2>/dev/null | sort)
	xdotool mousemove 21 72 click 1
	for _ in {1..40}; do
		sleep 0.25
		now=$(xdotool search --onlyvisible --name '.*' 2>/dev/null | sort)
		id=
		for new in $(comm -13 <(echo "$before") <(echo "$now")); do
			# A menu, and not the tip of the icon, which is low and goes away.
			eval "$(xdotool getwindowgeometry --shell "$new" 2>/dev/null | grep HEIGHT || echo HEIGHT=0)"
			[ "$HEIGHT" -lt 200 ] || id=$new
		done
		[ -z "$id" ] || break
	done
	[ -n "$id" ] || { echo "$app did not open its menu" >&2; exit 1; }
	xdotool mousemove 2390 1590
	sleep 1
}

# click clicks at a place in the window and moves the mouse away.
click() { # x y
	xdotool mousemove --window "$id" "$1" "$2" click 1 mousemove 2390 1590
	sleep 1
}

# grab takes the picture of the window, with no other window in front of it.
grab() { # out.png
	xdotool windowraise "$id"
	sleep 0.5
	import -window "$id" "$1"
}

# bar draws a scroll bar as the thin line of Windows 11, where Wine has the
# thumb between two arrow buttons of 34 pixels. x and y are of its top left. A
# horizontal one includes the corner next to the vertical one.
bar() { # picture.png v|h x y length
	local x=$3 y=$4 len=$5 box n pos area thumb corners
	# Is it there? The arrow buttons have a grey line around them.
	if [ "$2" = v ]; then
		corners="%[fx:max(p{$((x + 17)),$y}.r,p{$((x + 17)),$((y + len - 1))}.r)<0.9]"
		area=1x$((len - 68))+$((x + 17))+$((y + 34))
	else
		corners="%[fx:max(p{$x,$((y + 17))}.r,p{$((x + len - 1)),$((y + 17))}.r)<0.9]"
		area=$((len - 68))x1+$((x + 34))+$((y + 17))
	fi
	[ "$(convert "$1" -format "$corners" info:)" = 1 ] || {
		echo "there is no scroll bar at $x,$y of $5 pixels: did the window of $app change?" >&2
		exit 1
	}
	# The thumb is the white part between the buttons, if there is any.
	box=$(convert "$1" -crop "$area" +repage -colorspace gray -threshold 99% \
		-bordercolor black -border 1 -format '%@' info: 2>/dev/null)
	thumb=()
	if [ "$2" = v ]; then
		IFS=x+ read -r _ n _ pos <<<"$box"
		pos=$((y + 33 + pos))
		[ "$n" -lt 4 ] || [ "$n" -ge $((len - 68)) ] || thumb=(-fill '#858585' -draw "rectangle $((x + 16)),$pos $((x + 19)),$((pos + n - 1))")
		convert "$1" -fill '#f0f0f0' -draw "rectangle $x,$y $((x + 33)),$((y + len - 1))" "${thumb[@]}" "$1"
	else
		IFS=x+ read -r n _ pos _ <<<"$box"
		pos=$((x + 33 + pos))
		[ "$n" -lt 4 ] || [ "$n" -ge $((len - 68)) ] || thumb=(-fill '#858585' -draw "rectangle $pos,$((y + 16)) $((pos + n - 1)),$((y + 19))")
		convert "$1" -fill '#f0f0f0' -draw "rectangle $x,$y $((x + len + 33)),$((y + 33))" "${thumb[@]}" "$1"
	fi
}

# menu replaces the menu bar of Wine, which is 37 pixels high, always white and
# underlines the shortcut letters, by that of Windows 11: 38 pixels and a line.
menu() { # picture.png label...
	local pic=$1 w h x=14 n label back=white line='#efefef' text=black draw=()
	shift
	[ "$theme" = light ] || { back='#202020' line='#3a3a3a' text=white; }
	for label in "$@"; do
		grep -rqE "\"${label:0:1}?&?${label:0:1}?&?${label:1}\"" --include='*.go' internal/ui || {
			echo "$app has no menu $label any more: change it in $0 as well" >&2
			exit 1
		}
		draw+=(-annotate "+$x+28" "$label")
		n=$(convert -debug annotate xc: -font "$ui" -pointsize 24 -annotate 0 "$label" null: 2>&1 |
			sed -n 's/.* width: \([0-9]*\).*/\1/p' | tail -1)
		x=$((x + n + 28))
	done
	read -r w h < <(identify -format '%w %h\n' "$pic")
	convert -size "${w}x$((h + 3))" xc:"$back" \
		\( "$pic" -crop "${w}x$((h - 37))+0+37" +repage \) -geometry +0+40 -composite \
		-fill "$line" -draw "rectangle 0,38 $((w - 1)),39" \
		-font "$ui" -pointsize 24 -fill "$text" "${draw[@]}" "$pic"
}

# popup replaces a popup menu of Wine by that of Windows 11: round corners, thin
# ticks and no underlined letters. A label starts with + when it has a tick, with
# ~ when it is grey and with > when it opens another menu; - is a line. The menu
# that the app opened has to have the same rows.
popup() { # picture.png label...
	local pic=$1 w h width=0 y=8 from=3 row n ink kind label seen draw=()
	shift
	read -r w h < <(identify -format '%w %h\n' "$pic")
	for row in "$@"; do
		if [ "$row" = - ]; then
			draw+=(-fill '#dcdcdc' -draw "rectangle 2,$((y + 7)) LINE,$((y + 8))")
			y=$((y + 16)) from=$((from + 18))
			continue
		fi
		kind= label=$row
		case $row in [+~\>]*) kind=${row:0:1} label=${row:1} ;; esac
		n=$(convert -debug annotate xc: -font "$ui" -pointsize 24 -annotate 0 "$label" null: 2>&1 |
			sed -n 's/.* width: \([0-9]*\).*/\1/p' | tail -1)
		[ "$n" -le "$width" ] || width=$n
		# What Wine shows in this row: the text, and at its sides a tick or an arrow.
		ink=$(convert "$pic" -crop "$((w - 60))x34+34+$((from + 1))" +repage -colorspace gray -negate -threshold 25% -format '%@' info: 2>/dev/null)
		ink=${ink%%x*}
		seen=
		[ "$(dark "$pic" 28x34+5+$((from + 1)))" = 0 ] || seen=+
		[ "$(dark "$pic" 14x34+$((w - 18))+$((from + 1)))" = 0 ] || seen=\>
		[ "$(dark "$pic" $((w - 60))x34+34+$((from + 1)))" = 1 ] || seen=\~
		if [ "$seen" != "$kind" ] || [ $((ink - n)) -gt 6 ] || [ $((n - ink)) -gt 6 ]; then
			echo "the menu of $app has no \"$row\" at that place any more: change it in $0 as well" >&2
			exit 1
		fi
		case $kind in
		+) draw+=(-fill none -stroke '#1a1a1a' -strokewidth 2 -draw "polyline 22,$((y + 23)) 29,$((y + 30)) 43,$((y + 15))" -stroke none) ;;
		\>) draw+=(-fill none -stroke '#1a1a1a' -strokewidth 2 -draw "translate RIGHT,$y polyline 0,15 7,22 0,29" -stroke none) ;;
		esac
		n='#1a1a1a'
		[ "$kind" != \~ ] || n='#9b9b9b'
		draw+=(-fill "$n" -annotate "+64+$((y + 30))" "$label")
		y=$((y + 44)) from=$((from + 36))
	done
	[ $((from + 3)) = "$h" ] || {
		echo "the menu of $app has other rows: change it in $0 as well" >&2
		exit 1
	}
	w=$((64 + width + 64)) h=$((y + 8))
	draw=("${draw[@]//LINE/$((w - 3))}")
	draw=("${draw[@]//RIGHT/$((w - 32))}")
	convert -size "${w}x$h" xc:none -fill '#f9f9f9' -stroke '#c8c8c8' -strokewidth 2 \
		-draw "roundrectangle 1,1 $((w - 2)),$((h - 2)) 15,15" -stroke none \
		-font "$ui" -pointsize 24 "${draw[@]}" "$pic"
}

# dark tells if a part of a picture has black in it: 1 or 0.
dark() { # picture.png area
	convert "$1" -crop "$2" +repage -colorspace gray -format '%[fx:minima<0.3]' info:
}

# desk puts the desktop around a picture.
desk() { # in.png out.png
	local w h m
	read -r w h < <(identify -format '%w %h\n' "$1")
	m=$(awk -v w="$w" -v p="$margin" 'BEGIN { printf "%.0f", w * p / (100 - 2 * p) }')
	convert -size "$((w + 2 * m))x$((h + 2 * m))" gradient:'#4a4846'-'#3f3e3c' \
		"$1" -geometry "+$m+$m" -composite \
		-depth 8 -strip "$2"
	ls -l "$2"
}

# frame adds the title bar of Windows 11, which Wine does not draw here, and
# the desktop around the window. A dialog has a close button only, and a window
# of a fixed size a grey button to maximize it.
frame() { # in.png out.png title [dialog|fixed]
	local w h back='#f3f3f3' text='#1a1a1a' max draw=()
	[ "$theme" = light ] || { back='#202020' text='#ffffff'; }
	max=$text
	[ "$4" != fixed ] || max='#b8b8b8'
	read -r w h < <(identify -format '%w %h\n' "$1")
	[ "$4" = dialog ] || draw=(
		-draw "line $((w - 240)),28 $((w - 220)),28"
		-stroke "$max" -draw "roundrectangle $((w - 148)),18 $((w - 128)),38 2,2")
	convert -size "${w}x$((h + 60))" xc:"$back" \
		"$1" -geometry +0+60 -composite \
		\( winres/icon.png -resize 32x32 \) -geometry +16+12 -composite \
		-font "$ui" -pointsize 24 -fill "$text" -annotate +60+38 "$3" \
		-fill none -stroke "$text" -strokewidth 2 \
		-draw "line $((w - 56)),18 $((w - 36)),38 line $((w - 36)),18 $((w - 56)),38" \
		"${draw[@]}" "$tmp/window.png"
	desk "$tmp/window.png" "$2"
}

# Build the exe with icon, manifest and version info.
version=$(jq -r '.RT_VERSION["#1"]["0000"].fixed.file_version' winres/winres.json)
main=./cmd/$app
[ -d "$main" ] || main=.
"$winres" make --in winres/winres.json --arch amd64 --out "$main/rsrc"
GOOS=windows GOARCH=amd64 go build -ldflags="-H windowsgui -X main.version=${version%.*}" -o "$app.exe" "$main"

# ---- the same in all 4win apps, up to here ----

open_app
grab "$tmp/question.png"
frame "$tmp/question.png" "$out/screenshot4.png" "$app" dialog
xdotool key Escape
sleep 1
tray_menu
grab "$tmp/menu.png"
popup "$tmp/menu.png" \
	"+id_ed25519 (ED25519)" "+git-signing (ED25519)" "id_ecdsa_work (ECDSA)" - \
	"Unlock all..." "Lock all" - \
	"Add key from file..." ">Remove key" - \
	"Settings..." "Check for updates..." "About ssha4win" - \
	"Quit"
desk "$tmp/menu.png" "$out/screenshot3.png"
click 100 326
find_window "$app settings"
sleep 1
grab "$tmp/settings.png"
frame "$tmp/settings.png" "$out/screenshot2.png" "$app settings" dialog
