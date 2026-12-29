"""Reproduce the 45-case selection from two original files with no packages.
Counts labels only. Use run.mjs to check signatures. No network without --fetch.
"""
import collections
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

BASE = (
    "https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
    "3adf0837732eab0f801b387692b2db2166687208/"
    "gen-val/json-files/ML-DSA-sigVer-FIPS204/"
)
DIGESTS = {
    "prompt": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    "expectedResults": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
}


def read(name, source):
    filename = name + ".json"
    if source == "--fetch":
        with urllib.request.urlopen(BASE + filename, timeout=45) as response:
            data = response.read(4000000)
    else:
        data = (Path(source) / filename).read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGESTS[name]:
        raise ValueError("Unexpected bytes in " + filename)
    return json.loads(data)


def analyze(source):
    prompt, answers = [read(name, source) for name in DIGESTS]
    assert prompt["vsId"] == answers["vsId"] == 42
    labels = {
        (g["tgId"], t["tcId"]): t["testPassed"]
        for g in answers["testGroups"] for t in g["tests"]
    }
    assert len(labels) == 180 and all(type(x) is bool for x in labels.values())
    counts = collections.Counter()
    for group in prompt["testGroups"]:
        if group["signatureInterface"] != "external" or group["preHash"] != "pure":
            continue
        alg = group["parameterSet"]
        for test in group["tests"]:
            key = (group["tgId"], test["tcId"])
            length = len(bytes.fromhex(test["context"]))
            assert 0 <= length <= 255
            bucket = str(length) if length in (0, 255) else "1..254"
            counts[alg, bucket, labels[key]] += 1
            if length in (0, 255):
                print(alg, "bytes", length, "IDs", key, "expected", labels[key])
    assert sum(counts.values()) == 45
    print("algorithm  length  accept  reject")
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
        for bucket in ["0", "1..254", "255"]:
            print(alg, bucket.rjust(6), str(counts[alg, bucket, True]).rjust(6),
                  str(counts[alg, bucket, False]).rjust(6))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("Run python3 count.py INPUT_DIRECTORY or python3 count.py --fetch")
    analyze(sys.argv[1])
