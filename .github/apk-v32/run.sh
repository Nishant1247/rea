#!/usr/bin/env bash
# Usage: run.sh <rea checkout> ; signs hybrid APKs into $WORK and inspects them.
set -euo pipefail
SDK=${ANDROID_HOME:?}
BT=$SDK/build-tools/37.0.0
AJ=$SDK/platforms/android-37.0/android.jar
WORK=${WORK:?}
mkdir -p "$WORK" && cd "$WORK"
if [ ! -f hybrid65.apk ]; then
  key() { keytool -genkeypair -keystore "$1.p12" -storepass android -alias k -keyalg "$2" ${3:+-keysize $3} -validity 3650 -dname "CN=$1" >/dev/null 2>&1; }
  ks() { echo --ks "$1.p12" --ks-pass pass:android; }
  key k0 RSA 2048; key k1 RSA 3072; key pq65 ML-DSA-65; key pq87 ML-DSA-87
  echo '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.hybrid"><uses-sdk android:minSdkVersion="28" android:targetSdkVersion="37"/><application android:hasCode="false"/></manifest>' > AndroidManifest.xml
  "$BT/aapt2" link -o base.apk --manifest AndroidManifest.xml -I "$AJ"
  "$BT/apksigner" rotate --out lin1 --old-signer $(ks k0) --new-signer $(ks k1)
  for n in 65 87; do
    "$BT/apksigner" rotate --out lin$n --old-signer $(ks k0) --new-signer $(ks pq$n)
    "$BT/apksigner" sign $(ks k0) \
      --next-signer $(ks k1) --hybrid-signer-role classical --signer-lineage lin1 \
      --next-signer $(ks pq$n) --hybrid-signer-role pqc --signer-lineage lin$n \
      --out hybrid$n.apk base.apk
  done
  python3 -I - <<'PY'
data = open("hybrid65.apk", "rb").read()
block = (0x70E1C89F).to_bytes(4, "little")
at = data.rfind(block)
assert at >= 0
open("stripped.apk", "wb").write(data[:at] + (0x70E1C89E).to_bytes(4, "little") + data[at + 4:])
PY
fi
