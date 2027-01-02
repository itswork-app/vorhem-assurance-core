#!/usr/bin/env bash
# Internal gate: invoked with the executable from the fresh trusted build.
set -euo pipefail
umask 077
[[ $# -eq 2 ]] || exit 2
VA=$1
OUT=$2
SCRIPT_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ "$VA" = /* && -f "$VA" && ! -L "$VA" && -x "$VA" ]] || exit 2
[[ "$OUT" = /* && -d "$OUT" && ! -L "$OUT" ]] || exit 2
TARGET="$(python3 -I "$SCRIPT_DIR/validate-target.py")"
python3 -I - "$OUT" <<'PYCODE'
import os, sys
from pathlib import Path
out = Path(sys.argv[1])
temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
if out.resolve(strict=True) != out or out == temp or not out.is_relative_to(temp) or any(out.iterdir()):
    print("assurance: require a fresh private output directory", file=sys.stderr)
    sys.exit(2)
PYCODE
# Never overwrite a pre-existing report/log, even inside the private directory.
set -o noclobber
SCAN_RC=0
"$VA" scan --repo "$TARGET" --commit "$ASSURANCE_TARGET_SHA" --repository "$ASSURANCE_REPOSITORY_LABEL" >"$OUT/report.json" 2>"$OUT/scan.err" || SCAN_RC=$?
printf 'assurance scan exit=%s\n' "$SCAN_RC"
case "$SCAN_RC" in
    0|1|3) [[ -s "$OUT/report.json" ]] || exit 4 ;;
    *) exit "$SCAN_RC" ;;
esac
REPORT_RC=0
"$VA" verify-report --report "$OUT/report.json" >"$OUT/report.log" 2>"$OUT/report.err" || REPORT_RC=$?
printf 'assurance verify-report exit=%s\n' "$REPORT_RC"
[[ "$REPORT_RC" -eq 0 ]] || exit "$REPORT_RC"
python3 -I - "$OUT/report.json" "$ASSURANCE_TARGET_SHA" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        record = json.load(f)
    if record["subject"]["commit_sha"] != sys.argv[2]:
        raise ValueError()
except (OSError, ValueError, KeyError, TypeError):
    print("assurance: report subject mismatch", file=sys.stderr)
    sys.exit(4)
PY
SOURCE_RC=0
"$VA" verify-source --repo "$TARGET" --report "$OUT/report.json" >"$OUT/source.log" 2>"$OUT/source.err" || SOURCE_RC=$?
printf 'assurance verify-source exit=%s\n' "$SOURCE_RC"
# Recheck the checkout after assessment; no success if the selected revision moved.
python3 -I "$SCRIPT_DIR/validate-target.py" >/dev/null
# Prefer integrity/usage errors over adverse/limited outcomes. None can pass.
case "$SOURCE_RC" in
    0|3) ;;
    *) exit "$SOURCE_RC" ;;
esac
if [[ "$SCAN_RC" -ne 0 ]]; then exit "$SCAN_RC"; fi
exit "$SOURCE_RC"
