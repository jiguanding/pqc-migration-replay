"""Compare only the seven common signer subsets. The wire formats differ."""

import csv
import json
from pathlib import Path
import sys

if not __debug__:
    raise RuntimeError("Assertions are required")


def check(keri_path, mask_path):
    keri = json.loads(Path(keri_path).read_text())
    with Path(mask_path).open(newline="") as f:
        masks = list(csv.DictReader(f, delimiter="\t"))
    matched = 0
    for observation in keri["decisions"]:
        signers = observation["signers"]
        candidates = [
            r
            for r in masks
            if r["event"] == "R"
            and all(r[a] == ("both" if a in signers else "none") for a in "CAD")
        ]
        assert len(candidates) == 1
        r = candidates[0]
        mapped = {
            "R": "applied",
            "prior_threshold": "withheld_prior",
            "current_threshold": "withheld_current",
        }[r["reason"]]
        assert observation["result"] == mapped, (signers, mapped)
        assert observation["sn"] == int(r["status"] == "accept")
        matched += 1
    assert matched == 7 and len({r["signers"] for r in keri["decisions"]}) == 7
    assert {(x["first"], x["then"]) for x in keri["delayed"]} == {
        ("CD", "A"),
        ("AD", "C"),
        ("C", "A"),
        ("A", "C"),
    }
    assert all(
        x["escrow"] == [1, 1, 0] and x["savedEvents"] == 3 and x["coldReplay"]
        for x in keri["delayed"]
    )
    print(
        "Seven common signer subsets agree at the threshold level. Four cold replays agree."
    )


if __name__ == "__main__":
    check(*sys.argv[1:])
