#!/bin/bash
# Builds libtor.so (Tor 0.4.9.11 for Android arm64) with the same toolchain as build-android.sh. Sources: Ubuntu 24.04
# archive (apt-get source tor openssl libevent: patched, signed index). zlib comes from the NDK (Android has libz.so).
# Needs /opt/ndk/bin/aarch64-linux-android28-clang-exe (clang --target=aarch64-linux-android28 --sysroot=<ndk sysroot>
# -fuse-ld=lld -rtlib=compiler-rt -L<ndk>/lib/clang/21/lib/linux/aarch64) and the NDK builtins linked into clang's resource dir.
set -euo pipefail
P=/opt/androidlibs; N=/opt/ndk/toolchains/llvm/prebuilt/linux-x86_64
export CC=/opt/ndk/bin/aarch64-linux-android28-clang-exe AR=llvm-ar RANLIB=llvm-ranlib STRIP=llvm-strip
# OpenSSL: no asm (mingw/bionic issues), no async/ktls/engine (not in bionic), secure_getenv is not in bionic
(cd openssl-3.0.13 && ./Configure linux-aarch64 no-asm no-shared no-tests no-module no-ssl3 no-engine no-async no-dso no-ktls \
   -fPIC -D__ANDROID_API__=28 -Dsecure_getenv=getenv --prefix=$P --openssldir=$P/ssl && make -j2 build_libs && make install_dev && mkdir -p $P/lib && cp -a $P/lib64/*.a $P/lib/)
(cd libevent-2.1.12-stable && autoreconf -fi && CFLAGS="-fPIC -D__ANDROID_API__=28" ./configure --host=aarch64-linux-android \
   --disable-shared --enable-static --disable-openssl --disable-samples --disable-libevent-regress --prefix=$P && make -j2 && make install)
(cd tor-0.4.9.11 && CFLAGS="-fPIE -D__ANDROID_API__=28" CPPFLAGS="-I$P/include" LDFLAGS="-pie -L$P/lib -L$N/sysroot/usr/lib/aarch64-linux-android/28" \
   ./configure --host=aarch64-linux-android --prefix=$P/tor --disable-tool-name-check --disable-asciidoc --disable-unittests --disable-manpage \
   --disable-html-manual --disable-systemd --disable-lzma --disable-zstd --disable-seccomp --disable-libscrypt --with-libevent-dir=$P --with-openssl-dir=$P \
   && make -j2 src/app/tor && llvm-strip --strip-all -o libtor.so src/app/tor)
echo "Done: tor-0.4.9.11/libtor.so (goes to lib/arm64-v8a/libtor.so in the APK)"
