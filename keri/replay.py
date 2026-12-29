"""Classical KERI wire control for the two rotation thresholds.
Use an isolated pinned Python environment, or the image in run-container.sh.
"""

import hashlib
import itertools
import json
from pathlib import Path
import sys
from importlib import metadata
from keri import core, kering
from keri.core import eventing, serdering, parsing
from keri.db import basing

if not __debug__:
    raise RuntimeError("Assertions are required")
try:
    VERSION = metadata.version("gleif-keri")
    assert VERSION == "1.2.17"
except metadata.PackageNotFoundError:
    VERSION = metadata.version("keri")
    assert VERSION == "1.3.6"
HERE = Path(__file__).resolve().parent


def generate(path):
    # Production secrets are never inputs. No seed or private key is exported.
    signers = {a: core.Signer() for a in "OABCDEFG"}

    def keys(names):
        return [signers[x].verfer.qb64 for x in names]

    def ndigs(names):
        return [core.Diger(ser=signers[x].verfer.qb64b).qb64 for x in names]

    h = eventing.incept(
        keys=keys("O"),
        isith="1",
        ndigs=ndigs("ABC"),
        nsith="2",
        code=core.MtrDex.Blake3_256,
    )
    r = eventing.rotate(
        pre=h.pre,
        keys=keys("CAD"),
        dig=h.said,
        sn=1,
        isith="2",
        ndigs=ndigs("EFG"),
        nsith="2",
    )
    j = eventing.interact(pre=h.pre, dig=r.said, sn=2, data=[])

    def sign(event, a, idx, old=None, only=False):
        return signers[a].sign(event.raw, index=idx, ondex=old, only=only).qb64

    out = {
        "events": {n: e.raw.hex() for n, e in zip("HRJ", (h, r, j))},
        "signatures": {
            "H": {"O": sign(h, "O", 0)},
            "R": {
                "C": sign(r, "C", 0, 2),
                "A": sign(r, "A", 1, 0),
                "D": sign(r, "D", 2, only=True),
            },
            "J": {"C": sign(j, "C", 0), "A": sign(j, "A", 1)},
        },
        "public": {a: s.verfer.qb64 for a, s in signers.items()},
    }
    with open(path, "x", encoding="ascii") as f:
        json.dump(out, f, indent=2)
        f.write("\n")


def run(path):
    raw = path.read_bytes()
    v = json.loads(raw)
    events = {
        name: serdering.SerderKERI(raw=bytes.fromhex(s))
        for name, s in v["events"].items()
    }
    h, r, j = (events[k] for k in "HRJ")

    def sigs(n, actors):
        return [core.Siger(qb64=v["signatures"][n][a]) for a in actors]

    def frame(n, actors):
        return bytes(eventing.messagize(events[n], sigers=sigs(n, actors)))

    assert (h.sn, r.sn, j.sn) == (0, 1, 2)
    assert r.sad["p"] == h.said and j.sad["p"] == r.said
    assert h.sad["n"] == [
        core.Diger(ser=v["public"][a].encode("ascii")).qb64 for a in "ABC"
    ]
    assert r.sad["k"] == [v["public"][a] for a in "CAD"]
    assert r.sad["n"] == [
        core.Diger(ser=v["public"][a].encode("ascii")).qb64 for a in "EFG"
    ]
    assert h.sad["nt"] == r.sad["kt"] == r.sad["nt"] == "2"
    assert [(s.index, s.ondex) for s in sigs("R", "CAD")] == [(0, 2), (1, 0), (2, None)]
    for name, entries in v["signatures"].items():
        for actor in entries:
            sig = sigs(name, actor)[0]
            assert core.Verfer(qb64=v["public"][actor]).verify(
                sig.raw, events[name].raw
            )

    def snapshot(k):
        return dict(
            sn=k.sn,
            said=k.serder.said,
            keys=[x.qb64 for x in k.verfers],
            threshold=k.tholder.sith,
            nextKeys=[x.qb64 for x in k.ndigers],
            nextThreshold=k.ntholder.sith,
        )

    decisions = []
    final = None
    for size in [1, 2, 3]:
        for subset in itertools.combinations("CAD", size):
            names = "".join(subset)
            with basing.openDB(name="migrate", temp=True) as db:
                k = eventing.Kever(serder=h, sigers=sigs("H", "O"), db=db)
                before = snapshot(k)
                signatures = sigs("R", names)
                try:
                    k.update(serder=r, sigers=signatures)
                    result = "applied"
                except kering.MissingSignatureError as exc:
                    result = (
                        "withheld_prior"
                        if "prior nsith" in str(exc)
                        else "withheld_current"
                    )
                    assert snapshot(k) == before
                expected = (
                    "applied"
                    if {"C", "A"} <= set(names)
                    else ("withheld_prior" if size >= 2 else "withheld_current")
                )
                assert result == expected, (names, result, expected)
                decisions.append(
                    dict(
                        signers=names,
                        result=result,
                        sn=k.sn,
                        rotationWireBytes=len(frame("R", names)),
                    )
                )
                if result == "applied":
                    assert k.sn == 1 and k.serder.said == r.said
                    # Restore from a persisted key state and the same temporary database.
                    restored = eventing.Kever(state=k.state(), db=db)
                    assert snapshot(restored) == snapshot(k)
                    restored.update(serder=j, sigers=sigs("J", "CA"))
                    if final is None:
                        final = snapshot(restored)
                    assert snapshot(restored) == final and restored.sn == 2
    # Full CESR parsing into fresh stores, as one stream and event by event.
    frames = [frame("H", "O"), frame("R", "CA"), frame("J", "CA")]
    for chunks in ([b"".join(frames)], frames):
        with basing.openDB(name="readback", temp=True) as db:
            kvy = eventing.Kevery(db=db)
            parser = parsing.Parser(kvy=kvy)
            for wire in chunks:
                incoming = bytearray(wire)
                parser.parse(ims=incoming)
                assert not incoming
            assert snapshot(kvy.kevers[h.pre]) == final
    # Real partial-signature escrow under delivery in different orders.
    # Count only accepted key-state changes. Valid partial deliveries can stay pending.
    delayed = []
    for first, second in [("CD", "A"), ("AD", "C"), ("C", "A"), ("A", "C")]:
        with basing.openDB(name="later", temp=True) as db:
            kvy = eventing.Kevery(db=db)
            parser = parsing.Parser(kvy=kvy)

            def deliver(n, actors):
                incoming = bytearray(frame(n, actors))
                parser.parse(ims=incoming)
                assert not incoming

            def pending():
                return len(list(db.getPseItemIter(key=b"")))

            deliver("H", "O")
            initial = snapshot(kvy.kevers[h.pre])
            deliver("R", first)
            assert snapshot(kvy.kevers[h.pre]) == initial and pending() == 1
            kvy.processEscrowPartialSigs()
            assert snapshot(kvy.kevers[h.pre]) == initial and pending() == 1
            deliver("R", second)
            kvy.processEscrowPartialSigs()
            assert kvy.kevers[h.pre].sn == 1 and pending() == 0, (
                first,
                second,
                kvy.kevers[h.pre].sn,
                pending(),
            )
            deliver("R", "CA")
            assert kvy.kevers[h.pre].sn == 1
            deliver("J", "CA")
            assert snapshot(kvy.kevers[h.pre]) == final
            saved = list(db.clonePreIter(pre=h.pre, fn=0))
            assert len(saved) == 3
            with basing.openDB(name="cold", temp=True) as cold:
                receiver = eventing.Kevery(db=cold, cloned=True)
                parser2 = parsing.Parser(kvy=receiver)
                for message in saved:
                    parser2.parse(ims=bytearray(message))
                assert snapshot(receiver.kevers[h.pre]) == final
            delayed.append(
                dict(
                    first=first,
                    then=second,
                    escrow=[1, 1, 0],
                    savedEvents=len(saved),
                    coldReplay=True,
                )
            )
    return dict(
        delayed=delayed,
        version=VERSION,
        fixtureSha256=hashlib.sha256(raw).hexdigest(),
        decisions=decisions,
        wireBytes=dict(zip("HRJ", map(len, frames))),
        rebuilt=final,
        roundTrips=["Kever.state", "Parser stream", "Parser framed events"],
    )


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--generate":
        generate(Path(sys.argv[2]))
    elif sys.argv[1:] == ["--upstream-input"]:
        print(json.dumps(run(HERE / "upstream.json"), indent=2, sort_keys=True))
    elif len(sys.argv) == 1:
        print(json.dumps(run(HERE / "classical.json"), indent=2, sort_keys=True))
    else:
        raise SystemExit("use replay.py [--upstream-input | --generate NEW_FILE]")
