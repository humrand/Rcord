#!/usr/bin/env bash
# Builds Rcord-x86_64.AppImage (bundles tor for the default Tor tunnel and the bore -> Tor fallback). Build on an older distro (e.g. Debian 12 / Ubuntu 22.04)
# if you want the AppImage to run on as many systems as possible (glibc compatibility).
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release

rm -rf AppDir
mkdir -p AppDir/usr/bin
cp target/release/rcord AppDir/usr/bin/rcord

# ---- bundle `tor` (free, open source) for the fallback tunnel used when bore is down ----
# Needs the tor package on the build machine:  sudo apt install tor
TOR_BIN="$(command -v tor || true)"
[ -z "$TOR_BIN" ] && [ -x /usr/sbin/tor ] && TOR_BIN=/usr/sbin/tor
if [ -z "$TOR_BIN" ]; then
  echo "ERROR: 'tor' not found. Install it first (sudo apt install tor) so it can be bundled." >&2
  exit 1
fi
mkdir -p AppDir/usr/lib
cp -L "$TOR_BIN" AppDir/usr/bin/tor
# copy every shared library tor needs, except the core glibc ones (those must come from the host)
ldd "$TOR_BIN" | awk '/=> \//{print $3}' | while read -r lib; do
  case "$(basename "$lib")" in
    libc.so*|libm.so*|libdl.so*|libpthread.so*|librt.so*|libresolv.so*|libutil.so*|ld-linux*) ;;
    *) cp -L "$lib" AppDir/usr/lib/ ;;
  esac
done
if command -v patchelf >/dev/null 2>&1; then
  patchelf --set-rpath '$ORIGIN/../lib' AppDir/usr/bin/tor || true
fi

cat > AppDir/rcord.svg <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <rect width="256" height="256" rx="56" fill="#5865f2"/>
  <path d="M64 80h128a16 16 0 0 1 16 16v64a16 16 0 0 1-16 16h-72l-36 28v-28H64a16 16 0 0 1-16-16V96a16 16 0 0 1 16-16z" fill="#fff"/>
</svg>
SVG
ln -sf rcord.svg AppDir/.DirIcon

cat > AppDir/rcord.desktop <<'DESK'
[Desktop Entry]
Type=Application
Name=rcord
Comment=Self-hosted chat
Exec=rcord
Icon=rcord
Categories=Network;Chat;
Terminal=false
DESK

# AppRun: no GPU shader caches (they would be written to hidden folders like ~/.cache or ~/.nv)
cat > AppDir/AppRun <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
export APPDIR="$HERE"
export MESA_SHADER_CACHE_DISABLE=true
export MESA_GLSL_CACHE_DISABLE=true
export __GL_SHADER_DISK_CACHE=0
exec "$HERE/usr/bin/rcord" "$@"
RUN
chmod +x AppDir/AppRun

if [ ! -x appimagetool ]; then
  curl -fL -o appimagetool \
    https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage
  chmod +x appimagetool
fi

ARCH=x86_64 ./appimagetool --appimage-extract-and-run AppDir Rcord-x86_64.AppImage
echo "Done: $(pwd)/Rcord-x86_64.AppImage"
