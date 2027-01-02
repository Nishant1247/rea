import json
import os
import subprocess
import sys

rea, mode = sys.argv[1], sys.argv[2]
work = os.environ["WORK"]
apksigner = os.path.join(os.environ["ANDROID_HOME"], "build-tools/37.0.0/apksigner")
summary = os.environ.get("GITHUB_STEP_SUMMARY")
rows = []
failures = []


def expect(name, actual, wanted):
    if actual != wanted:
        failures.append(f"{name}: expected {wanted!r}, got {actual!r}")


for apk in ("hybrid65", "hybrid87", "stripped"):
    path = os.path.join(work, apk + ".apk")
    oracle = subprocess.run([apksigner, "verify", path], capture_output=True).returncode == 0
    out = subprocess.run(
        ["node", os.path.join(rea, "scripts/rea.mjs"), "inspect-apk-signature", path, "--format", "json"],
        capture_output=True, text=True, check=True,
    ).stdout
    evidence = json.loads(out)
    report = evidence["normalized_result"]
    v32 = report["schemes"].get("v3.2")
    strongest = report["posture"]["strongest_scheme"]
    matches = [d["matches_apk"] for s in (v32 or {}).get("signers", []) for d in s["digests"]]
    warned = any("v3.2 block is required" in note for note in evidence.get("limitations", []))
    shown = "not reported" if v32 is None else f"present={v32['present']}, signers={len(v32['signers'])}"
    rows.append((apk, "verifies" if oracle else "DOES NOT VERIFY", strongest, shown, str(matches), str(warned)))
    intact = apk != "stripped"
    expect(f"{apk} apksigner", oracle, intact)
    if mode == "before":
        expect(f"{apk} v3.2 field", v32, None)
        expect(f"{apk} strongest", strongest, "v3")
        expect(f"{apk} warning", warned, False)
    else:
        expect(f"{apk} present", v32["present"], intact)
        expect(f"{apk} signers", len(v32["signers"]), 2 if intact else 0)
        expect(f"{apk} strongest", strongest, "v3.2" if intact else "v3")
        expect(f"{apk} digests", matches, [True, True] if intact else [])
        expect(f"{apk} warning", warned, not intact)

title = "Before the fix (main)" if mode == "before" else "After the fix (PR branch)"
text = f"### {title}\n\n| APK | apksigner | REA strongest | REA v3.2 | digests match | missing-block warning |\n|---|---|---|---|---|---|\n"
text += "".join("| " + " | ".join(r) + " |\n" for r in rows)
print(text)
if summary:
    open(summary, "a").write(text + "\n")
if failures:
    sys.exit("\n".join(failures))
