#!/usr/bin/env bash
set -euo pipefail

# MirrorStation v4.0.16 Full Native APK Builder (aapt2 + javac + d8 + zipalign + apksigner)

KEYSTORE="${1:-${KEYSTORE_PATH:-}}"
STORE_PASS="${2:-${KEYSTORE_PASS:-}}"
KEY_ALIAS="${3:-${KEY_ALIAS:-}}"
KEY_PASS="${4:-${KEY_PASS:-}}"
OUT_APK="${5:-jingzhan-v4.0.16-full-native.apk}"

if [ -z "$KEYSTORE" ] || [ ! -f "$KEYSTORE" ]; then
  echo "ERROR: Keystore file missing. Pass path as arg 1 or set KEYSTORE_PATH." >&2
  exit 1
fi
if [ -z "$STORE_PASS" ] || [ -z "$KEY_ALIAS" ] || [ -z "$KEY_PASS" ]; then
  echo "ERROR: Signing credentials missing. Set KEYSTORE_PASS, KEY_ALIAS, KEY_PASS." >&2
  exit 1
fi

SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
if [ -f "$SDK_ROOT/platforms/android-34/android.jar" ]; then
  ANDROID_JAR="$SDK_ROOT/platforms/android-34/android.jar"
else
  ANDROID_JAR="$(find "$SDK_ROOT/platforms" -name "android.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [ -d "$SDK_ROOT/build-tools/34.0.0" ]; then
  BUILD_TOOLS="$SDK_ROOT/build-tools/34.0.0"
else
  BUILD_TOOLS="$(find "$SDK_ROOT/build-tools" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort -V | tail -n 1 || true)"
fi

AAPT2_BIN="${BUILD_TOOLS:+$BUILD_TOOLS/aapt2}"
D8_BIN="${BUILD_TOOLS:+$BUILD_TOOLS/d8}"
ZIPALIGN_BIN="${BUILD_TOOLS:+$BUILD_TOOLS/zipalign}"
APKSIGNER_BIN="${BUILD_TOOLS:+$BUILD_TOOLS/apksigner}"

[ -x "${AAPT2_BIN:-}" ] || AAPT2_BIN="$(command -v aapt2)"
[ -x "${D8_BIN:-}" ] || D8_BIN="$(command -v d8)"
[ -x "${ZIPALIGN_BIN:-}" ] || ZIPALIGN_BIN="$(command -v zipalign)"
[ -x "${APKSIGNER_BIN:-}" ] || APKSIGNER_BIN="$(command -v apksigner)"

if [ -z "$ANDROID_JAR" ]; then
  echo "ERROR: android.jar not found. Set ANDROID_HOME or ANDROID_SDK_ROOT." >&2
  exit 1
fi

echo "Using ANDROID_JAR : $ANDROID_JAR"
echo "Using BUILD_TOOLS : ${BUILD_TOOLS:-PATH}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$WORK_DIR/gen" "$WORK_DIR/classes" "$WORK_DIR/dex" "$WORK_DIR/assets"
cp design-final.html "$WORK_DIR/assets/design-final.html"

echo "[1/5] Compiling resources with aapt2..."
"$AAPT2_BIN" compile --dir native-patch/res -o "$WORK_DIR/res.zip"

echo "[2/5] Linking AndroidManifest.xml + resources + assets -> R.java & APK..."
"$AAPT2_BIN" link \
  -I "$ANDROID_JAR" \
  --manifest native-patch/AndroidManifest.xml \
  --java "$WORK_DIR/gen" \
  -A "$WORK_DIR/assets" \
  -o "$WORK_DIR/unsigned.apk" \
  "$WORK_DIR/res.zip"

echo "[3/5] Compiling Java sources..."
mapfile -t JAVA_FILES < <(find native-patch/src "$WORK_DIR/gen" -name "*.java" | sort)
javac -source 1.8 -target 1.8 -encoding UTF-8 \
  -cp "$ANDROID_JAR" \
  -d "$WORK_DIR/classes" \
  "${JAVA_FILES[@]}"

echo "[4/5] Converting .class -> classes.dex via d8 & packing..."
mapfile -t CLASS_FILES < <(find "$WORK_DIR/classes" -name "*.class" | sort)
"$D8_BIN" --min-api 24 --lib "$ANDROID_JAR" --output "$WORK_DIR/dex" "${CLASS_FILES[@]}"
zip -q -j "$WORK_DIR/unsigned.apk" "$WORK_DIR/dex/classes.dex"
"$ZIPALIGN_BIN" -f -p 4 "$WORK_DIR/unsigned.apk" "$WORK_DIR/aligned.apk"

echo "[5/5] Signing & verifying APK (v1 + v2)..."
export STORE_PASS KEY_PASS
"$APKSIGNER_BIN" sign \
  --ks "$KEYSTORE" \
  --ks-pass "env:STORE_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --key-pass "env:KEY_PASS" \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --out "$OUT_APK" \
  "$WORK_DIR/aligned.apk"

"$APKSIGNER_BIN" verify --verbose "$OUT_APK"
echo "DONE! Full native APK ready: $OUT_APK"
