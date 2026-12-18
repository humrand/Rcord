#!/bin/bash
# Builds Rcord-android-arm64.apk on Ubuntu 24.04 (x86_64). Needs network the first time.
# Toolchain used for the published APK:
#   - Rust 1.100.1 + rust-std-aarch64-linux-android (conda-forge: micromamba create -p /tmp/rw -c conda-forge rust=1.100.1 rust-std-aarch64-linux-android=1.100.1)
#   - Android NDK r29 *sysroot only* (headers + stub libs + clang runtime), taken from the NDK tree repackaged at
#     github.com/lzhiyong/termux-ndk (release "android-ndk"). The official NDK (dl.google.com) was not reachable. Prefer the
#     official NDK if you can: set NDK to its toolchains/llvm/prebuilt/linux-x86_64 folder.
#   - apt: clang lld llvm default-jre-headless aapt apksigner zipalign android-sdk-platform-23
set -euo pipefail
NDK=${NDK:-/opt/ndk/toolchains/llvm/prebuilt/linux-x86_64}
API=28
mkdir -p /opt/ndk/bin
cat > /opt/ndk/bin/clang$API <<W
#!/bin/sh
exec clang --target=aarch64-linux-android$API --sysroot=$NDK/sysroot -fuse-ld=lld -L$NDK/lib/clang/21/lib/linux/aarch64 -L$NDK/lib/clang/21/lib/linux -Wno-unused-command-line-argument "\$@"
W
cat > /opt/ndk/bin/clang$API++ <<W
#!/bin/sh
exec clang++ --target=aarch64-linux-android$API --sysroot=$NDK/sysroot -stdlib=libc++ -nostdinc++ -isystem $NDK/sysroot/usr/include/c++/v1 -fuse-ld=lld -L$NDK/lib/clang/21/lib/linux/aarch64 -L$NDK/lib/clang/21/lib/linux -Wno-unused-command-line-argument "\$@"
W
chmod +x /opt/ndk/bin/clang$API /opt/ndk/bin/clang$API++
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=/opt/ndk/bin/clang$API
export CC_aarch64_linux_android=/opt/ndk/bin/clang$API CXX_aarch64_linux_android=/opt/ndk/bin/clang$API++
export AR_aarch64_linux_android=llvm-ar RANLIB_aarch64_linux_android=llvm-ranlib
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,--build-id=sha1 -C link-arg=$NDK/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"
cargo rustc --lib --crate-type cdylib --release --target aarch64-linux-android
SO=target/aarch64-linux-android/release/librcord_app.so
# --- package: NativeActivity (no Java code), signed with a key you should replace by your own ---
W=$(mktemp -d); mkdir -p $W/res $W/stage/lib/arm64-v8a
for d in mdpi:48 hdpi:72 xhdpi:96 xxhdpi:144 xxxhdpi:192; do n=${d%%:*}; s=${d##*:}; mkdir -p $W/res/mipmap-$n
  convert -size 512x512 xc:none -fill '#5865f2' -draw "roundrectangle 0,0 511,511 110,110" -fill white -draw "roundrectangle 96,120 416,336 54,54" -draw "polygon 170,320 170,410 260,330" -fill '#5865f2' -draw "circle 196,228 196,206" -draw "circle 256,228 256,206" -draw "circle 316,228 316,206" -resize ${s}x${s} $W/res/mipmap-$n/ic_launcher.png; done
cp android/AndroidManifest.xml $W/
cp $SO $NDK/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so $W/stage/lib/arm64-v8a/
aapt package -f -M $W/AndroidManifest.xml -S $W/res -I /usr/lib/android-sdk/platforms/android-23/android.jar -F $W/unsigned.apk
(cd $W/stage && aapt add $W/unsigned.apk lib/arm64-v8a/librcord_app.so lib/arm64-v8a/libc++_shared.so)
zipalign -f -p 4 $W/unsigned.apk $W/aligned.apk
[ -f rcord-release.jks ] || keytool -genkeypair -keystore rcord-release.jks -storepass changeit -keypass changeit -alias rcord -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Rcord"
apksigner sign --ks rcord-release.jks --ks-pass pass:${KS_PASS:-changeit} --key-pass pass:${KS_PASS:-changeit} --ks-key-alias rcord --out Rcord-android-arm64.apk $W/aligned.apk
echo "Done: Rcord-android-arm64.apk"
