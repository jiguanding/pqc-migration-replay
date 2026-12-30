# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the plan independently, validate the raw receipts and emit counts.

Run with Python 3.9+ from the repository root. Only the standard library is used.
The JSON fixtures and the two old manifests are read locally. No verifier runs here.
"""
import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

MODES = ("each", "first", "last", "forms", "fill")
ENGINES = ("node", "noble", "circl", "sun")
SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
FILES = {"js.tsv": ENGINES[:2], "go.tsv": ("circl",), "jdk.tsv": ("sun",)}
SOURCES = Path(os.environ.get("VECTOR_DIR", ".inputs"))
HEADER = "dataset mode id algorithm inputId original shape bytes selected expected representative"
SELECTION = "8ea96e16eebd6cb35cad49db28ddee0c7ff28f27c670f6d75e439c64f2be3fb5"
LIMITED = "e48ebe1b76cea3631e220fc7787ce4c31a88860f50a1257d070d1f26a7468543"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read_tsv(path, digest):
    require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, str(path))
    with path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    result = {r["id"]: r for r in rows}
    require(len(rows) == len(result), "repeated ID")
    return result


def write(path, fields, rows):
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(fields.split())
        w.writerows(rows)


def dataset():
    sources = {}
    for name, spec in json.loads(Path("data/sources.json").read_text()).items():
        raw = (SOURCES / (name + ".json")).read_bytes()
        require(len(raw) == spec["bytes"], name + " length")
        require(hashlib.sha256(raw).hexdigest() == spec["sha256"], name + " digest")
        sources[name] = json.loads(raw)

    replay, positive, notes = {}, {}, {}
    answers = {
        (g["tgId"], t["tcId"]): t["testPassed"]
        for g in sources["expectedResults"]["testGroups"]
        for t in g["tests"]
    }
    for g in sources["prompt"]["testGroups"]:
        if (g["signatureInterface"], g.get("preHash")) != ("external", "pure"):
            continue
        for t in g["tests"]:
            key = g["tgId"], t["tcId"]
            replay["a%d.%d" % key] = (
                g["parameterSet"],
                t["pk"],
                t["message"],
                t["signature"],
                t["context"],
                answers[key],
            )
    require(len(replay) == 45, "ACVP scope")
    for alg in SETS:
        n = alg[-2:]
        src = sources["wy" + n]
        cases = [(t["tcId"], g["publicKey"], t) for g in src["testGroups"] for t in g["tests"]]
        require(len({k for k, _, _ in cases}) == len(cases) == src["numberOfTests"], alg)
        for tc, pk, t in sorted(cases):
            if t["result"] != "valid":
                continue
            key = "wy%s.%d" % (n, tc)
            positive[key] = (alg, pk, t["msg"], t["sig"], t.get("ctx"), True)
            notes[key] = t["comment"], tuple(sorted(set(t["flags"])))
            if tc <= 4:
                replay[key] = positive[key]
    # Reconstruct the IDs and metadata of the existing local controls.
    # They are excluded from W and are never attributed to a corpus publisher.
    for key, r in list(replay.items()):
        if not key.startswith("wy") or not key.endswith((".2", ".3", ".4")):
            continue
        for to in "234":
            if to == key[-1]:
                continue
            replay["x" + key[2:] + "-" + to] = r[:4] + (positive[key[:-1] + to][4], False)
    require(
        (len(replay), len(positive), len(replay.keys() & positive.keys())) == (75, 227, 12),
        "wrong populations",
    )
    return {"R": dict(sorted(replay.items())), "W": positive}, notes


def effective(r):
    alg, pk, msg, sig, ctx, _ = r
    return (alg, *(bytes.fromhex(x) for x in (pk, msg, sig, ctx or "")))


def fingerprint(value):
    items = [value[0]] + [b.hex() for b in value[1:]]
    raw = json.dumps(items, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def form(r):
    return "omitted" if r[4] is None else ("empty" if not r[4] else "nonempty")


def reconstruct():
    pools, notes = dataset()
    selected = read_tsv(Path("results/selected51.tsv"), SELECTION)
    restricted = read_tsv(Path("results/restricted-runner.tsv"), LIMITED)
    require(
        selected.keys() <= restricted.keys() == pools["R"].keys() and len(selected) == 51,
        "selection or restricted pool",
    )
    plan, aliases = {}, []
    for pool, rows in pools.items():
        raw = {i: effective(r) for i, r in rows.items()}
        ids = {i: fingerprint(v) for i, v in raw.items()}
        require(len(set(ids.values())) == len(set(raw.values())), "non-unique input label")
        if pool == "R":
            for manifest in (selected, restricted):
                require(all(o["inputId"] == ids[i] for i, o in manifest.items()), "manifest mismatch")
        for policy in MODES + ("labels",) if pool == "W" else MODES:
            groups = defaultdict(list)
            for i, r in rows.items():
                group = raw[i] if policy != "forms" else (raw[i], form(r))
                if policy == "labels":
                    group = (raw[i], form(r), notes[i][1])
                groups[group].append(i)
            for members in groups.values():
                rep = members[-1] if policy == "last" else members[0]
                require(len({rows[i][5] for i in members}) == 1, "incompatible oracles")
                if pool == "W" and policy == "first" and len(members) > 1:
                    aliases.append(
                        [
                            rows[rep][0],
                            ids[rep],
                            len(members),
                            ",".join(members),
                            len({form(rows[i]) for i in members}),
                            len({notes[i][0] for i in members}),
                            len({notes[i][1] for i in members}),
                        ]
                    )
                for i in members:
                    r = rows[i]
                    src = form(r)
                    call = "empty" if policy == "fill" and src == "omitted" else src
                    pick = i if policy in ("each", "fill") else rep
                    plan[pool, policy, i] = [
                        r[0],
                        ids[i],
                        src,
                        call,
                        str(len(raw[i][-1])),
                        str(int(pool == "W" or i in selected)),
                        "accept" if r[-1] else "reject",
                        pick,
                    ]
    ran = [(i, r["inputId"]) for i, r in restricted.items() if r["result"] != "unsupported"]
    join = [(a, b, fp) for a, r in selected.items() for b, fp in ran if r["inputId"] == fp]
    require(
        (len(ran), len(join), len({a for a, _, _ in join}), sum(a == b for a, b, _ in join))
        == (16, 10, 7, 7),
        "prior join",
    )
    return plan, aliases, join


def verify_plan(path, plan):
    with path.open() as f:
        table = csv.reader(f, delimiter="\t")
        require(next(table) == HEADER.split(), "plan columns")
        seen = set()
        for r in table:
            k = tuple(r[:3])
            require(k not in seen and plan.get(k) == r[3:], "wrong or repeated plan row " + str(k))
            seen.add(k)
        require(plan.keys() == seen, "missing plan rows")


def observations(folder):
    for file, allowed in FILES.items():
        with (folder / file).open() as f:
            for line in csv.reader(f, delimiter="\t"):
                require(len(line) == 7 and line[3] in allowed, "observation schema")
                yield tuple(line)


def validate(plan, records):
    wanted = {(*k, e) for k, row in plan.items() if k[2] == row[-1] for e in ENGINES}
    answers = {}
    for r in records:
        key, (finger, shape, value) = r[:4], r[4:]
        require(key in wanted and key not in answers, "unexpected or repeated receipt " + str(key))
        _, fp, _, call, size, _, expected, _ = plan[key[:3]]
        if key[3] == "sun" and size != "0":
            require((finger, shape, value) == ("-", "none", "not_run"), "default-only skip")
        else:
            require(finger == fp, "receipt input mismatch")
            require(shape == ("default" if key[3] == "sun" else call), "wrong call shape")
            require(value in ("accept", "reject", "error"), "unknown result")
            require(value in ("error", expected), "boolean disagreement " + str(key))
        answers[key] = value, shape
    require(answers.keys() == wanted, "missing receipts")
    return answers


def counts(plan, answers):
    for view in ("R", "S", "D", "W"):
        for mode in MODES + ("labels",) if view == "W" else MODES:
            for e in ENGINES:
                for group in ("all", *SETS):
                    c, values, covered = Counter(), set(), set()
                    for (pool, policy, i), row in plan.items():
                        alg, fp, src, call, size, sel, expected, rep = row
                        if policy != mode or pool != ("W" if view == "W" else "R"):
                            continue
                        if group != "all" and group != alg:
                            continue
                        if view in ("S", "D") and sel != "1":
                            continue
                        if view == "D" and size != "0":
                            continue
                        c["rows"] += 1
                        values.add(fp)
                        value, shape = answers[pool, policy, rep, e]
                        if value == "not_run":
                            c["unrun"] += 1
                        else:
                            covered.add(fp)
                            if rep != i:
                                c["viaOther"] += 1
                                continue
                            c["direct"] += 1
                            c[value] += 1
                            c[shape] += 1
                            if shape != src and shape != "default":
                                c["formChanged"] += 1
                    require(c["direct"] + c["viaOther"] + c["unrun"] == c["rows"], "partition")
                    require(c["accept"] + c["reject"] + c["error"] == c["direct"], "outcomes")
                    yield [view, mode, e, group, c["rows"], len(values), len(covered)] + [
                        c[f]
                        for f in "direct viaOther unrun accept reject error omitted empty nonempty default formChanged".split()
                    ]


def controls(plan, records, checked):
    def must_fail(label, sample):
        try:
            validate(plan, sample)
        except ValueError:
            return label, "detected"
        raise ValueError("control went unnoticed: " + label)

    yield must_fail("lost receipt", records[1:])
    yield must_fail("repeated receipt", records + [records[0]])
    yield must_fail("unplanned receipt", records + [("W", "each", "extra", *records[0][3:])])
    yield must_fail("wrong schedule", [(records[0][0], "last", *records[0][2:])] + records[1:])

    def change(key, column, value):
        sample = list(records)
        offset = next(i for i, item in enumerate(sample) if item[:4] == key)
        altered = list(sample[offset])
        altered[column] = value
        sample[offset] = tuple(altered)
        return sample

    k = ("W", "each", "wy44.1", "node")
    yield must_fail("wrong input label", change(k, 4, "0" * 64))
    yield must_fail("filled context labelled as preserved", change(k, 5, "empty"))
    yield must_fail("unexpected boolean result", change(k, 6, "reject"))
    yield must_fail(
        "unrun labelled as a rejection", change(("W", "each", "wy44.3", "sun"), 6, "reject")
    )
    yield must_fail(
        "default call labelled as explicit", change(("W", "each", "wy44.2", "sun"), 5, "empty")
    )
    require(validate(plan, records[::-1]) == checked, "order-sensitive audit")
    yield "reverse receipt order", "unchanged"

    # False and a thrown exception are distinct receipts. Either could be
    # observed on another platform. This is a cross-run diff, not an oracle.
    other = next(
        (k for k, v in checked.items() if v[0] == "error" and plan[k[:3]][6] == "reject"), None
    )
    if other:
        edited = validate(plan, change(other, 6, "reject"))
        diff = [k for k in checked if checked[k] != edited[k]]
        require(diff == [other], "exception/false comparison")
        yield "exception changed to false in a second report", "one changed receipt"


def bounds(plan, checked):
    """Exact range over all one-representative schedules, for each fixed view.

    Use the three paths with full context support. Any non-boolean receipt or
    disagreement would invalidate the premise for this particular comparison.
    """
    pools, notes = dataset()
    for pool, rows in pools.items():
        if pool == "R":
            selection = {i for i in rows if plan[pool, "each", i][5] == "1"}
            slices = {
                "selected": selection,
                "selected-empty": {i for i in selection if not rows[i][4]},
                "selected-empty-positive": {i for i in selection if not rows[i][4] and rows[i][5]},
            }
        else:
            flags = sorted({f for _, names in notes.values() for f in names})
            slices = {f: {i for i in rows if f in notes[i][1]} for f in flags}
            slices["source-explicit-empty"] = {i for i, r in rows.items() if form(r) == "empty"}
        for alg in ("all", *SETS):
            groups = defaultdict(set)
            for i, r in rows.items():
                if alg == "all" or r[0] == alg:
                    groups[effective(r)].add(i)
            for label, target in slices.items():
                members = set().union(*groups.values()) & target
                minimum = sum(g <= members for g in groups.values())
                maximum = sum(bool(g & members) for g in groups.values())
                policies = ["first", "last", "forms"] + (["labels"] if pool == "W" else [])
                direct = []
                for mode in policies:
                    chosen = {i for i in members if plan[pool, mode, i][-1] == i}
                    for i in chosen:
                        for e in ENGINES[:3]:
                            require(
                                checked[pool, mode, i, e][0] == plan[pool, mode, i][6],
                                "missing matching direct result",
                            )
                    direct.append(len(chosen))
                require(all(minimum <= d <= maximum for d in direct[:2]), "representative bound")
                yield [
                    pool,
                    alg,
                    label,
                    len(members),
                    minimum,
                    maximum,
                    *direct,
                    *([] if pool == "W" else ["n/a"]),
                ]


def main(folder):
    plan, aliases, join = reconstruct()
    verify_plan(folder / "plan.tsv", plan)
    raw = list(observations(folder))
    checked = validate(plan, raw)
    write(folder / "aliases.tsv", "set inputId rows ids forms comments flagSets", aliases)
    write(
        folder / "join.tsv",
        "selectedId observedId inputId sameId",
        [(a, b, fp, int(a == b)) for a, b, fp in join],
    )
    write(
        folder / "summary.tsv",
        "view policy engine set rows inputs coveredInputs direct viaOther unrun "
        "accept reject error omitted empty nonempty default formChanged",
        counts(plan, checked),
    )
    write(
        folder / "bounds.tsv",
        "pool set subset members minimum maximum first last forms labels",
        bounds(plan, checked),
    )
    write(folder / "controls.tsv", "check result", controls(plan, raw, checked))
    print(
        "Verified %d plan rows, %d receipts, %d multi-row W groups."
        % (len(plan), len(raw), len(aliases))
    )
    print(dict(sorted(Counter(o[0] for o in checked.values()).items())))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
