# Did the verifier receive an explicit context?

30 December 2026 UTC · Guanding Ji (Oovix Inc.) · [24 recorded calls](../results/interface-boundary.tsv) · [Run the check](../tests/check-boundary.mjs) · [Inspect the observer](../tests/observe-verify.mjs)

[Tom Madaras](https://mailarchive.ietf.org/arch/msg/cfrg/Seu6ABQvSQ8tu6Be1fy3WHj6jck/) asked how a reviewer could tell which representation reached the interface. [Seunghyun (Minik) Kim](https://mailarchive.ietf.org/arch/msg/cfrg/knrVf4j3drpIfuZa9pKRtzWVrUY/) distinguished the source case, the effective input and any locally derived case. Here is a small check of that distinction.

Start with `wy44.1`. Its source omits the context. When the driver preserves the omission, noble receives three arguments. When the driver supplies the default before calling the adapter, noble receives a fourth argument with a zero-length context. Both calls verify successfully. The two records retain the same source ID and normalized input fingerprint. The control has its own case ID, `wy44.1-filled`.

| Source | Driver mode | Node third argument | noble argument count | Result on both APIs |
| --- | --- | --- | ---: | --- |
| wy44.1 | preserve | KeyObject | 3 | accept |
| wy44.1 | fill | key and empty context | 4 | accept |
| wy44.2 | preserve | key and empty context | 4 | accept |
| wy44.2 | fill | key and empty context | 4 | accept |

Node takes four arguments throughout. Looking only at its argument count would miss every change. The [observer](../tests/observe-verify.mjs) checks the key argument itself. For noble it also checks the fourth argument whenever present. An explicit context must be an own property containing a zero-length byte array.

## Check the comparison without running a verifier

Read the [TSV](../results/interface-boundary.tsv) in pairs, matching `preserve` to `fill` on `(sourceId, api)`. The triple `(sourceId, api, mode)` identifies one call. Within each pair compare `passed`, the observed context form at the public JavaScript call. The following independent count uses only the table, in either row order.

```sh
awk -F '\t' 'NR>1 { k=$1 SUBSEP $3; if ($4=="preserve") p[k]=$7; else f[k]=$7 }
  END { for(k in p) if(k in f){n++; if(p[k]!=f[k]) d++} print n,d }' results/interface-boundary.tsv
```

Expect `12 6`. All six changes are on the omitted source cases, one per API and parameter set. All six explicit-empty controls keep their form. All 12 pairs agree on `sourceForm`, `inputId` and `result`. There are three distinct fingerprints across 24 calls. The [fingerprint function](../src/coverage.mjs) applies the default by construction. It describes the normalized test input. It cannot show where a default was applied inside a library.

## Reproduce the calls

From the root of this revision, use Node.js 24.x with ML-DSA support (tested with 24.19.0, OpenSSL 3.5.7) and npm. The lockfile pins @noble/post-quantum 0.8.1.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node tests/check-boundary.mjs --fetch > boundary-local.tsv
diff -u results/interface-boundary.tsv boundary-local.tsv
```

Expect an empty diff. Omit `--fetch` for subsequent runs. The shared reader checks all five [pinned source files](../data/sources.json) in `.inputs`. Only Wycheproof test cases 1 and 2 for ML-DSA-44, -65 and -87 are passed to the verifiers. Both members of each pair come from the wider 75-case study. Only the three explicit-empty members were in the [51-case selection](selection-review.md).

The driver redirects two imports in the [original adapter](../src/engines.mjs) to pass-through wrappers during module loading. It checks the adapter and reader digests against [8d1a3fc](https://github.com/jiguanding/pqc-migration-replay/tree/8d1a3fcb4e9bbe8d307865467a21f332aa8af7aa). The observer records arguments and forwards them unchanged. In the fill run the driver creates three local cases before invoking the adapter. Each has a distinct `caseId` and a `derivedFrom` link. The explicit-empty cases are repeated unchanged.

## Scope for the draft

A source ID establishes which vector was selected. When a report claims to exercise both interface forms, it helps to record the form observed at the interface in question. This experiment covers successful calls only. It makes no inference about internal library paths or rejection coverage. The [per-set success and rejection counts](selection-review.md) come from the earlier study.

This is a local follow-up to the [§5.1.1 proposal](https://mailarchive.ietf.org/arch/msg/cfrg/cbmclPsSvxsruaIbFr59u7cTSDs/). The [proposed paragraph](section-5.1.1.patch) is unchanged. The call details belong in the experiment report. Kim's earlier independent check covered the selection tables. Independent reproduction of these calls is still open.

An AI assistant helped implement the check and prepare this report.
