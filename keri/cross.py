"""Compare two producer fixtures across the two installed KERIpy releases.
Arguments are isolated Python interpreters, in GLEIF then upstream order.
"""
import json
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

BASE = Path(__file__).resolve().parent
if not __debug__:
    raise RuntimeError("Assertions are required")


def compare(python1, python2):
    runs = []
    for fixture, origin, options in [
        ("classical", "1.2.17", []),
        ("upstream", "1.3.6", ["--upstream-input"]),
    ]:
        digest = sha256((BASE / (fixture + ".json")).read_bytes()).hexdigest()
        reference = None
        for py, expected in [(python1, "1.2.17"), (python2, "1.3.6")]:
            command = [py, str(BASE / "replay.py"), *options]
            data = subprocess.check_output(command, timeout=120)
            parsed = json.loads(data)
            assert parsed.pop("version") == expected
            assert parsed["fixtureSha256"] == digest
            if reference is None:
                reference = parsed
            else:
                assert parsed == reference
            assert len(parsed["decisions"]) == 7 and len(parsed["delayed"]) == 4
            normalized = json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode()
            runs.append(dict(
                fixture=fixture,
                producer=origin,
                reader=expected,
                fixtureSha256=digest,
                outputSha256=sha256(data).hexdigest(),
                excludingReaderVersion=sha256(normalized).hexdigest(),
                finalEvent=parsed["rebuilt"]["said"],
                sequence=parsed["rebuilt"]["sn"],
            ))
    return runs


if __name__ == "__main__":
    if len(sys.argv)!=3:
        raise SystemExit('Usage: python3 keri/cross.py GLEIF_PYTHON UPSTREAM_PYTHON')
    print(json.dumps(compare(*sys.argv[1:]), indent=2, sort_keys=True))
