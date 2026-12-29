"""Second decision model for this fixed experiment. Python 3.9+, stdlib only.
Reconstructs all snapshots from their accepted prefixes and checks evidence
bindings. Reads provider observations. This is not another crypto engine.
"""

import hashlib
import itertools
import json
import csv
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("Do not disable assertions")

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]) if len(sys.argv) == 2 else ROOT / "output"


def read(name, base=OUT):
    return json.loads((base / name).read_text(encoding="utf-8"))


def table(name):
    with (OUT / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canon(obj):
    return sha(json.dumps(obj, separators=(",", ":")).encode("ascii"))


fixture = read("fixtures/replay.json", ROOT)
messages = {n: bytes.fromhex(v) for n, v in fixture["messages"].items()}
body = {n: json.loads(v) for n, v in messages.items()}
hashes = {n: sha(v) for n, v in messages.items()}
suite = ["Ed25519", "ML-DSA-65"]
raw = table("observations.tsv")
obs = {r["id"]: r for r in raw}
assert len(obs) == len(raw)
for row in raw:
    engines = [a for a in ("openssl", "noble", "circl") if a in row]
    assert engines and row["expected"] in ("true", "false")
    assert all(row[a] == row["expected"] for a in engines), row["id"]
proof = {}
for t in fixture["checks"]:
    name, actor, alg = t["msg"], t["signer"], t["alg"]
    assert t["ctx"] == (None if alg == suite[0] else b"migration-replay/v1".hex())
    unique = canon(
        [
            alg,
            fixture["keys"][actor][alg],
            messages[name].hex(),
            t["sig"],
            t["ctx"] or "",
        ]
    )
    row = obs[t["id"]]
    assert row["inputId"] == unique and row["alg"] == alg
    ok = row["openssl"] == "true"
    assert ok is t["expected"]
    if t["id"].endswith(".other"):
        assert not ok and (name, actor, alg) == ("J", "A", suite[1])
    else:
        assert (name, actor, alg) not in proof
        proof[name, actor, alg] = ok


def signed(name, actor):
    assert proof[name, actor, "Ed25519"]


def committed(actor):
    return canon([fixture["keys"][actor][alg] for alg in suite])


def snapshot(names, route, receipts):
    # The state is defined by the latest establishment in the committed prefix.
    latest = next((n for n in reversed(names) if n != "J"), None)
    b = body[latest] if latest else {}
    return dict(
        history=[hashes[n] for n in names],
        actors=b.get("actors", []),
        threshold=b.get("threshold", 0),
        next=b.get("next", []),
        nextThreshold=b.get("nextThreshold", 0),
        profile=b.get("profile", "none"),
        witness="w2" if route else "w1",
        route=route,
        receipts=sorted(receipts),
    )


def event(prefix, s):
    n = s["event"]
    b = body[n]
    if n in prefix:
        return "noop/already_applied"
    if (b["seq"], b["prev"]) != (len(prefix), hashes[prefix[-1]] if prefix else None):
        return "reject/not_successor"
    assert b["issuer"] == "issuer-7" and b["lab"] == "migration-1"
    if n == "H":
        signed("H", "old")
        assert b["profile"] == "legacy" and b["next"] == list(map(committed, "ABC"))
        return "accept/H"
    assert b["profile"] == "dual"
    if n in ("R", "X"):
        m = s.get("marker", "B" if n == "R" else "BX")
        if m is None:
            return "hold/no_boundary"
        signed(m, "boundary")
        assert body[m]["prev"] == hashes["H"] and body[m]["required"] == suite
        if body[m]["activation"] != hashes[n]:
            return "reject/boundary_binding"
    if n != "J":
        d = s.get("delegation", {"R": "D", "X": "DX", "U": "DU"}[n])
        if d is None:
            return "hold/no_delegation"
        signed(d, "delegate")
        assert body[d]["active"]
        if body[d]["target"] != hashes[n]:
            return "reject/delegation_binding"
        if n == "U":
            if not s.get("approved"):
                return "hold/no_recovery_approval"
            signed("recoveryOK", "boundary")
            assert (
                body["recoveryOK"]["target"] == hashes[n]
                and body["recoveryOK"]["after"] == hashes["J"]
            )
    signing = body["R"] if n == "J" else b
    assert signing["publicKeys"] == [fixture["keys"][a] for a in signing["actors"]]
    default = {"R": "CA", "J": "CA", "X": "CX", "U": "FE"}[n]
    offered = s.get("proofs", dict.fromkeys(default, "both"))
    if s.get("noML"):
        return "hold/unsupported"
    if "other" in offered.values():
        return "reject/invalid_component"
    if s.get("duplicate"):
        return "reject/duplicate"
    qualifying = set()
    for actor, kind in offered.items():
        assert actor in signing["actors"]
        if kind in ("ed", "both"):
            assert proof[n, actor, suite[0]]
        if kind in ("ml", "both"):
            assert proof[n, actor, suite[1]]
        if kind == "both":
            qualifying.add(actor)
    # Count prior authority using set intersection on key material, then
    # check the claimed indices separately. The JS evaluator walks indices.
    if n != "J":
        prev = body["R" if n == "U" else "H"]
        prior = prev["next"]
        for actor, idx in zip(b["actors"], b["priorIndex"]):
            if idx is not None and committed(actor) != prior[idx]:
                return "reject/prior_key"
        eligible = set(prior).intersection(map(committed, qualifying))
    if len(qualifying) < signing["threshold"]:
        return "reject/current_threshold"
    if n != "J" and len(eligible) < prev["nextThreshold"]:
        return "reject/prior_threshold"
    return "accept/" + n


def transfer(prefix, receipts, s):
    if "J" not in prefix:
        return "hold/incomplete_history"
    if not all(s.get(k) for k in ["role", "limit", "roleHead", "limitHead"]):
        return "hold/no_live_head"
    if any(s[a] != s[a + "Head"] for a in ("role", "limit")):
        return "hold/stale_snapshot"
    signed(s["role"], "registry")
    signed(s["limit"], "mandate")
    r, m = body[s["role"]], body[s["limit"]]
    tick = s.get("now", 120)
    if any(tick > b["validThrough"] for b in (r, m)):
        return "hold/expired_evidence"
    if not r["active"]:
        return "deny/revoked"
    req = s.get("request", "request")
    b = body[req]
    if any(b[k] != v for k, v in s.get("change", {}).items()):
        return "deny/changed_intent"
    assert b["subject"] == r["subject"] and r["role"] == m["role"]
    if b["amount"] > m["ceiling"] or not all(
        b[k] == m[k] for k in ["network", "payee", "asset"]
    ):
        return "deny/mandate"
    if (b["roleRevision"], b["mandateRevision"]) != (r["revision"], m["revision"]):
        return "deny/new_approval"
    if tick > b["validThrough"]:
        return "deny/expired_intent"
    if not s["approval"]:
        return "deny/missing_consent"
    if not s["accountPair"]:
        return "deny/account_pair"
    signed(req, "approver")
    assert all(proof[req, "holder", k] for k in suite)
    if req in receipts:
        return "noop/used_reference"
    if not (s.get("journalHead") and s.get("journal")):
        return "hold/journal_offline"
    if s["journal"] != s["journalHead"]:
        return "hold/journal_stale"
    signed(s["journal"], "journal")
    j = body[s["journal"]]
    assert j["account"] == r["subject"] and j["validThrough"] >= tick
    if req in j["spent"]:
        return "noop/remote_receipt"
    return "release/approved"


def check_replay():
    scenarios = read("fixtures/scenarios.json", ROOT)
    stream = read("trace.json")
    final = read("states.json")
    counter = 0
    for case in scenarios:
        key = case["id"]
        prefix, route, receipts = [], None, set()
        for i, step in enumerate(case["steps"], start=1):
            before = canon(snapshot(prefix, route, receipts))
            if "event" in step:
                verdict = event(prefix, step)
                if verdict.startswith("accept/"):
                    prefix.append(step["event"])
            elif "release" in step:
                verdict = transfer(prefix, receipts, step["release"])
                if verdict.startswith("release/"):
                    receipts.add(step["release"].get("request", "request"))
            elif "clause" in step:
                actors = set(step["clause"])
                assert all(proof["weighted", a, k] for a in actors for k in suite)
                verdict = "observe/met" if set("ABCD") <= actors else "reject/clause"
            elif "directory" in step:
                signed("directory2", "directory")
                assert not route and body["directory2"]["after"] == "w2"
                route = body["directory2"]["route"]
                verdict = "accept/directory_updated"
            else:
                assert step["restart"]
                verdict = "observe/reloaded"
            row = stream[counter]
            counter += 1
            assert (row["case"], row["step"]) == (key, i)
            assert verdict == row["status"] + "/" + row["reason"] == step["expect"], (
                key,
                i,
                verdict,
            )
            assert (
                before == row["before"]
                and canon(snapshot(prefix, route, receipts)) == row["after"]
            ), (key, i)
        assert snapshot(prefix, route, receipts) == final[key]
    assert len(final) == len(scenarios) == 40 and counter == len(stream) == 188
    assert all(
        len({r["after"] for r in stream if r["case"] == k and r["status"] == "release"})
        <= 1
        for k in final
    )
    assert final["R22"]["receipts"] == [] and final["R23"]["receipts"] == ["renewed"]
    return counter, canon(final["T02"])


def check_tables(target):
    schedules = table("schedules.tsv")
    assert len(schedules) == 48
    assert {(r["order"], int(r["mask"])) for r in schedules} == set(
        itertools.product(["".join(x) for x in itertools.permutations("BDM")], range(8))
    )
    for r in schedules:
        assert r["after"] == target
        wanted = []
        for i in range(3):
            missing = set("BDM") - set(r["order"][:i])
            wanted.append(
                "no_boundary"
                if "B" in missing
                else "no_delegation" if "D" in missing else "unsupported"
            )
        assert r["held"].split("|") == wanted
    mask = table("masks.tsv")
    assert len(mask) == 128
    universe = set(itertools.product(["both", "none", "ed", "ml"], repeat=3))
    for n in ("R", "J"):
        assert {(r["C"], r["A"], r["D"]) for r in mask if r["event"] == n} == universe
    for r in mask:
        eligible = {a for a in "CAD" if r[a] == "both"}
        passed = len(eligible) >= 2 and (r["event"] == "J" or set("AC") <= eligible)
        assert passed == (r["status"] == "accept")
    weights = table("weights.tsv")
    assert len(weights) == 16
    assert {tuple(r[a] for a in "ABCD") for r in weights} == set(
        itertools.product(["both", "none"], repeat=4)
    )
    assert all(
        (r["result"] == "met") == all(r[a] == "both" for a in "ABCD") for r in weights
    )


def check_grid():
    rows = table("scope-full.tsv")
    assert len(rows) == 75 and len({r["id"] for r in rows}) == 75
    for r in rows:
        raw = obs[r["id"]]
        assert r["inputId"] == raw["inputId"] and r["match"] == "yes"
        assert (r["result"] == "accept") == (raw["openssl"] == "true")
    base = {r["id"] for r in rows if r["source"] == "ACVP"}
    chosen = {r["id"] for r in table("selected51.tsv")}
    assert len(base) == 45 and len(chosen) == 51 and base < chosen
    extra = {"wy44.2", "wy65.2", "wy87.2", "wy65.4", "wy87.4", "x44.2-4"}
    assert chosen - base == extra

    def signatures(keys):
        return {
            (r["alg"], min(1, n) if n < 255 else 255, r["expected"])
            for r in rows
            if r["id"] in keys
            for n in [int(r["ctxBytes"])]
        }

    required = set(
        itertools.product(
            ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], [0, 1, 255], ["accept", "reject"]
        )
    )
    assert len(required - signatures(base)) == 6 and signatures(chosen) == required
    assert all(len(required - signatures(chosen - {k})) == 1 for k in extra)
    assert {r["id"] for r in rows if r["ctxBytes"] == "0" and r["id"] in base} == {
        "a1.2",
        "a1.6",
        "a3.40",
        "a5.72",
    }
    assert len({r["inputId"] for r in rows}) == 72
    assert len({r["inputId"] for r in rows if r["ctxBytes"] == "0"}) == 13
    granular = table("sensitivity.tsv")
    supplement = read("fixtures/adjacent.json", ROOT)
    extras = table("adjacent.tsv")
    assert len(extras) == 12
    for t in supplement["checks"]:
        pk = supplement["keys"][t["signer"]][t["alg"]]
        m = supplement["messages"][t["msg"]]
        assert canon([t["alg"], pk, m, t["sig"], t["ctx"]]) == obs[t["id"]]["inputId"]
        _, param, origin, length = t["id"].split(".")
        assert bytes.fromhex(t["ctx"]) == bytes(range(int(length)))
        assert (
            (origin == length) == t["expected"] == (obs[t["id"]]["openssl"] == "true")
        )
    for phase, keys in [
        ("base45", base),
        ("plus6", chosen),
        ("extended75", {r["id"] for r in rows}),
        ("paired63", chosen | {r["id"] for r in extras}),
    ]:
        for cell in (r for r in granular if r["phase"] == phase):
            lengths = (
                range(2, 254) if cell["bucket"] == "2..253" else [int(cell["bucket"])]
            )
            observed = [
                r["expected"]
                for r in rows + extras
                if r["id"] in keys
                and r["alg"] == cell["alg"]
                and int(r["ctxBytes"]) in lengths
            ]
            assert observed.count("accept") == int(cell["positive"])
            assert observed.count("reject") == int(cell["negative"])
            assert (len(set(observed)) == 2) == (cell["witnessed"] == "true")
    assert len(granular) == 60
    assert (
        len(
            [
                c
                for c in granular
                if c["phase"] == "paired63" and c["witnessed"] == "true"
            ]
        )
        == 15
    )
    limited = table("restricted-runner.tsv")
    assert (
        sum(r["result"] == "unsupported" and r["match"] == "n/a" for r in limited) == 59
    )
    assert sum(r["result"] == "out_of_scope" for r in table("scope-empty.tsv")) == 59


if __name__ == "__main__":
    steps, head = check_replay()
    check_tables(head)
    if len(raw) > len(fixture["checks"]):
        check_grid()
        print(
            "Verified the 75-row coverage analysis and all six leave-one-out controls"
        )
    print(
        "Recomputed",
        steps,
        "decisions and state transitions, 128 signer masks, 16 clauses and 48 schedules",
    )
