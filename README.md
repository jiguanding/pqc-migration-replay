# Signature migration and verification coverage

**Version 0.1.0 · 29 December 2026 UTC**

Guanding Ji · Oovix Inc. · Independent technical material

[Migration brief, 2 pages](notes/NCCoE-recovery-note.pdf) · [Verification coverage brief, 2 pages](notes/CFRG-vector-note.pdf)

This experiment asks two different questions.

* **Can an issuer rebuild its key history while a relying application withholds a revoked or already used authorization?** [Recovery case study](notes/recovery.md) · [Operator inventory](notes/inventory.csv)
* **If a protocol uses only part of a signature API, which verification outcomes did its selected test cases actually exercise?** [Test-vector note and suggested text](notes/coverage.md) · [Case counts](results/cells.tsv)

Start with [seven signer subsets for one classical rotation](results/classical.json), [cross-version KERI replay](results/keri-versions.json) or [six checks that distinguish outcome coverage from total passes](results/leave-one-out.tsv). The checks run locally with test keys. There is no live issuer, wallet, payment service or network submission.

## Follow-up on test selection

[Proposed §5.1.1 paragraph, evidence and independent table review](notes/selection-review.md) · [Patch](notes/section-5.1.1.patch)

Run `python3 tests/check_selection.py` to trace ten joined rows back to seven selected cases. This follow-up leaves the [v0.1.0 observations](https://github.com/jiguanding/pqc-migration-replay/tree/59291f9cd8df8df3f476e75dbf7c31d865abaab0/results) unchanged.

[Did the verifier receive an explicit context?](notes/interface-boundary.md) Compare the [24 JavaScript calls](results/interface-boundary.tsv) or rerun the six source cases on Node and noble.

## Check the source counts in one file

Run [count.py](count.py) by itself with Python 3.9+ and no extra packages. The command `python3 count.py --fetch` reads just two public files, checks both digests and prints the seven endpoint IDs and the nine cells. For local copies, pass the directory containing the original files instead of `--fetch`. Compare [counts.txt](results/counts.txt). This quick review counts expected labels. It does not execute a verifier.

## Reproduce

Use a clean directory, a POSIX shell, Node.js 24.8 or later in the 24.x series with ML-DSA, and Python 3.9+ for the independent decision check. The recorded run used [these versions](results/environment.json). Commands write to separate `output-*` directories. Run from the package root.

```sh
sh reproduce.sh quick
```

This offline run uses Node's built-in OpenSSL and Python's standard library. It verifies the 55 frozen signature observations for the migration model, replays 40 scenarios, checks 48 evidence delivery schedules and compares all 188 decisions and state hashes. The final bridge check uses the recorded classical result. To execute KERIpy itself, run the separate command below.

| Command | What it adds | External requirements |
|---|---|---|
| `sh reproduce.sh public` | Replays the vector study with OpenSSL, checks the 12 new boundary controls and runs 16 harness tests | Downloads five pinned JSON files on first use, about 8.2 MiB |
| `sh reproduce.sh full` | Adds noble and a separately implemented Go reader with CIRCL. Compares normalized inputs and results across all three paths | npm, Go 1.25, the pinned modules and the same five files |
| `sh reproduce.sh cached` | Repeats the full run with existing caches | Prepare with `full` first. Set `GOPROXY=off` to require an offline Go cache |
| `sh reproduce.sh keri` | Runs KERIpy 1.2.17 from the digest in the QVI Witness software list, checks its complete JSON output | Docker with a local image or registry access to pull it. The test container runs without networking |

The [five source URLs and SHA-256 values](data/sources.json) pin all external vector inputs. Point `VECTOR_DIR` at a local directory containing `prompt.json`, `expectedResults.json`, `wy44.json`, `wy65.json` and `wy87.json` to avoid downloading them again. A mismatched file stops the run. Use a fresh directory for `RESULT_DIR` when overriding defaults. The npm manifest is private to prevent accidental publication. The package contains no private signing material.

The [classical replay](keri/replay.py) also runs with CPython 3.12, system libsodium and the wheel pinned by [the hashed requirements](keri/requirements.txt). See [environment and replay notes](keri/README.md). To check just the included report with no cryptographic provider, run `python3 tests/audit.py results`. That audit consumes previously recorded observations.

## What to inspect

| Evidence | Scope |
|---|---|
| [Observations](results/observations.tsv) | 75 rows based on public corpora, 12 locally generated context controls and 55 migration checks. The three engine columns describe the same 142 inputs. They are separate implementations run by one team. |
| [Scope](results/scope-empty.tsv) and [capability](results/restricted-runner.tsv) | Equal executed inputs under different declarations. One report excludes 59 rows by design. The other records 59 unsupported rows in scope. |
| [Nine cells](results/cells.tsv), [finer split](results/sensitivity.tsv) | Both expected Boolean values must be observed and correct within a chosen class to mark it witnessed. Any mismatch or missing required result still needs investigation. |
| [Cases](fixtures/scenarios.json), [steps](results/trace.json), [end states](results/states.json) | Every candidate has an expected reason. The Python model rebuilds accepted prefixes independently of the JavaScript transition logic. |
| [Masks](results/masks.tsv), [weights](results/weights.tsv), [arrival order](results/schedules.tsv) | Different experiments. Do not sum these counts or treat repeated uses of a proof as new cryptographic inputs. |

For a replication, use [the response form](notes/replication.md). Report the earliest different case, any excluded profiles and whether the run used an independently written reader. A second local environment alone supplies no third-party review.

## Provenance and limits

The original [vLEI public-review supplement](https://github.com/trustoverip/vLEI-EGF-5.0-Annual-Update-Public-Review/issues/2#issuecomment-7925228986) supplies cases T01–T16. Only the classical control uses KERIpy and CESR. The dual-signature model is a local application exercise. It does not define a KERI or vLEI wire profile, a composite signature scheme or an authorization to deploy one. ACVP files are fixed public examples. No validation service or certification was involved. These materials have no approval from the organizations whose work they cite.

## Reuse and citation

The original code, technical notes, local fixtures and reports are available under the [Apache License 2.0](LICENSE). Third-party libraries, external test vectors, the container and standards retain their respective terms. External vectors are retrieved directly from their publishers. See [the pinned sources](data/sources.json).

To cite a run, include the [version](CITATION.cff), the exact source commit, the selected profiles and the command you executed. Verify the distributed files with `shasum -a 256 -c SHA256SUMS` or `sha256sum -c SHA256SUMS` before running.

**Assistance disclosure.** OpenAI Codex helped research prior work, write the test harnesses, run local experiments and prepare the text. No other implementer has been credited with reproducing these results.
