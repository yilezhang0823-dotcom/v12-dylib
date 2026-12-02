#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:-$root/build}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
dylib="$output/V12Direct.dylib"

sdk_path="$(xcrun --sdk iphoneos --show-sdk-path)"
target="arm64-apple-ios15.0"

xcrun --sdk iphoneos clang -target "$target" -isysroot "$sdk_path" \
    -fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter -O2 -dynamiclib \
    -framework Foundation -framework UIKit -framework Security \
    -install_name '@rpath/V12Direct.dylib' \
    -current_version 1.0.0 -compatibility_version 1.0.0 \
    "$root/Sources/V12Direct.m" -o "$dylib"

xcrun lipo -verify_arch arm64 "$dylib"
xcrun nm -gU "$dylib" | grep ' _OBJC_CLASS_\$_V12DirectClient$'
xcrun otool -L "$dylib"

xcrun --sdk iphoneos clang -target "$target" -isysroot "$sdk_path" \
    -fobjc-arc -I "$root/Sources" -fsyntax-only -x objective-c - <<'SOURCE'
#import "V12Direct.h"
V12DirectClient *CreateClient(void) {
    return [V12DirectClient sharedClient];
}
SOURCE

printf 'Built %s\n' "$dylib"
