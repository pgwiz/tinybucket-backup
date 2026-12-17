#!/usr/bin/env bash
# Build the TinyBucket Backup Android APK without Gradle:
# aapt2 (resources+manifest) -> javac -> d8 (dex) -> zipalign -> apksigner.
#
# Requirements: JDK 17 and an Android SDK with platform 34 + build-tools 34.0.0.
#   ANDROID_HOME  SDK location (default: ~/android-sdk)
#   JAVA_HOME     JDK location (default: whatever `javac` is on PATH)
# Usage: ./build-apk.sh [output.apk]
#   default output: <repo>/../releases/tinybucket-backup-debug.apk
# The APK is debug-signed with a locally generated key in .build/ (gitignored).
# It is for sideload testing, not Play Store release.
set -euo pipefail

ANDROID_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$ANDROID_DIR")"
ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
PLATFORM_JAR="$ANDROID_HOME/platforms/android-34/android.jar"
BUILD_TOOLS="$ANDROID_HOME/build-tools/34.0.0"
OUT="${1:-$REPO_DIR/../releases/tinybucket-backup-debug.apk}"
BUILD_DIR="$ANDROID_DIR/.build"
KEYSTORE="$BUILD_DIR/debug.keystore"

if [ -n "${JAVA_HOME:-}" ]; then
  JAVAC="$JAVA_HOME/bin/javac"; KEYTOOL="$JAVA_HOME/bin/keytool"
else
  JAVAC="$(command -v javac)"; KEYTOOL="$(command -v keytool)"
fi

for f in "$PLATFORM_JAR" "$BUILD_TOOLS/aapt2" "$BUILD_TOOLS/d8" \
         "$BUILD_TOOLS/zipalign" "$BUILD_TOOLS/apksigner"; do
  if [ ! -e "$f" ]; then
    echo "Missing $f" >&2
    echo "Install JDK 17 + Android cmdline-tools, then:" >&2
    echo "  sdkmanager --sdk_root=\"$ANDROID_HOME\" 'platforms;android-34' 'build-tools;34.0.0'" >&2
    exit 1
  fi
done

rm -rf "$BUILD_DIR/classes" "$BUILD_DIR/gen" "$BUILD_DIR/dex"
mkdir -p "$BUILD_DIR/classes" "$BUILD_DIR/gen" "$BUILD_DIR/dex" "$(dirname "$OUT")"

echo "==> aapt2 compile + link"
"$BUILD_TOOLS/aapt2" compile --dir "$ANDROID_DIR/res" -o "$BUILD_DIR/res.zip"
"$BUILD_TOOLS/aapt2" link \
  -o "$BUILD_DIR/unsigned.apk" \
  -I "$PLATFORM_JAR" \
  --manifest "$ANDROID_DIR/AndroidManifest.xml" \
  --java "$BUILD_DIR/gen" \
  --min-sdk-version 26 --target-sdk-version 34 \
  "$BUILD_DIR/res.zip"

echo "==> javac"
# shellcheck disable=SC2046
"$JAVAC" -source 8 -target 8 -encoding UTF-8 \
  -classpath "$PLATFORM_JAR" \
  -d "$BUILD_DIR/classes" \
  $(find "$ANDROID_DIR/src" "$BUILD_DIR/gen" -name '*.java')

echo "==> d8"
# shellcheck disable=SC2046
"$BUILD_TOOLS/d8" --lib "$PLATFORM_JAR" --min-api 26 \
  --output "$BUILD_DIR/dex" \
  $(find "$BUILD_DIR/classes" -name '*.class')

echo "==> package + zipalign"
cp "$BUILD_DIR/unsigned.apk" "$BUILD_DIR/with-dex.apk"
(cd "$BUILD_DIR/dex" && zip -q "$BUILD_DIR/with-dex.apk" classes.dex)
"$BUILD_TOOLS/zipalign" -f 4 "$BUILD_DIR/with-dex.apk" "$BUILD_DIR/aligned.apk"

if [ ! -f "$KEYSTORE" ]; then
  echo "==> generating debug keystore"
  "$KEYTOOL" -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi

echo "==> apksigner (debug)"
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
  --ks-key-alias androiddebugkey \
  --out "$OUT" "$BUILD_DIR/aligned.apk"
"$BUILD_TOOLS/apksigner" verify --verbose "$OUT" | head -5

echo "APK: $OUT"
ls -lh "$OUT"
sha256sum "$OUT"
