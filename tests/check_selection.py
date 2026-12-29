"""Recalculate the two-table comparison at 59291f9c. No verifier or network."""
import csv
import hashlib
from pathlib import Path


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read(name, digest):
    path = Path(__file__).resolve().parents[1] / "results" / name
    check(hashlib.sha256(path.read_bytes()).hexdigest() == digest, name + " changed")
    with path.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    check(len({r["id"] for r in rows}) == len(rows), name + " has duplicate IDs")
    return rows


def key(row):
    return row["id"], row["inputId"]


def main():
    selected = read("selected51.tsv", "8ea96e16eebd6cb35cad49db28ddee0c7ff28f27c670f6d75e439c64f2be3fb5")
    runner = read("restricted-runner.tsv", "e48ebe1b76cea3631e220fc7787ce4c31a88860f50a1257d070d1f26a7468543")
    ran = [r for r in runner if r["result"] != "unsupported"]
    check((len(selected), len(runner), len(ran)) == (51, 75, 16), "unexpected scope")
    # Apply the execution filter before joining. Do not prefilter by selected ID.
    joined = [(s, r) for s in selected for r in ran if s["inputId"] == r["inputId"]]
    exact = [(s, r) for s, r in joined if key(s) == key(r)]
    extra = [(s, r) for s, r in joined if key(s) != key(r)]
    check({s["id"] for s, _ in joined} == {s["id"] for s, _ in exact}, "ID sets differ")
    pairs = sorted((s["id"], r["id"]) for s, r in extra)
    check(pairs == [(f"wy{p}.2", f"wy{p}.1") for p in (44, 65, 87)], "unexpected extra pairs")
    for s, r in extra:
        check((s["form"], r["form"]) == ("explicit", "omitted") and
              s["ctxBytes"] == r["ctxBytes"] == "0" and s["alg"] == r["alg"], s["id"])
    for s, r in exact:
        check(s["expected"] == s["result"] == r["result"] == r["expected"], s["id"])
    by_key = {key(r): r for r in runner}
    print("set\tselected\tinputId\tkeyed\taccepted\trejected\tunsupported")
    expected = {
        "ML-DSA-44": (17, 4, 3, 1, 2, 14),
        "ML-DSA-65": (17, 3, 2, 1, 1, 15),
        "ML-DSA-87": (17, 3, 2, 1, 1, 15),
        "All": (51, 10, 7, 3, 4, 44),
    }
    for alg, row in expected.items():
        group = [s for s in selected if alg == "All" or s["alg"] == alg]
        results = [by_key[key(s)]["result"] for s in group]
        counts = (len(group), sum(s in group for s, _ in joined), sum(s in group for s, _ in exact),
                  results.count("accept"), results.count("reject"), results.count("unsupported"))
        check(counts == row, f"{alg} {counts}")
        print(alg, *counts, sep="\t")
    print("Selected ID -> additional runner ID")
    for a, b in pairs:
        print(a, "->", b)


if __name__ == "__main__":
    main()
