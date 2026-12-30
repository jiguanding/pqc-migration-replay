# Which ML-DSA tests actually ran?

Guanding Ji · Oovix Inc. · 30 December 2026

This experiment measures what a verifier report can substantiate after selection, default filling and deduplication. It uses published verification inputs and an existing local test set. The [data manifest](../data/sources.json) pins byte counts and hashes. This is a submitter-run experiment. It carries no validation or endorsement by a standards body.

## Reproduce from the repository root

The recorded run used macOS arm64, Node.js 24.19.0 (OpenSSL 3.5.7), npm 11.17.0, @noble/post-quantum 0.8.1, Go 1.25.14, CIRCL 1.6.5, Temurin 25.0.5.1+2 with the SUN provider, and Python 3.9.6. Use a JDK supporting source-file launch. No wallet, signing operation, private key, account or network service is needed after downloading dependencies and public fixtures.

```sh
npm ci --ignore-scripts --no-audit --no-fund
./conference/run.sh --fetch
```

Subsequent runs can omit `--fetch` with the five verified files in `.inputs/`. The script rebuilds `output-conference/` and compares each of nine TSV files with [results](results/). It reports a difference rather than silently replacing the reference data. Keep any newly observed receipt if provider behavior differs. A discrepancy in an exception path requires inspection. The reference results describe these specific versions.

## What changes when the representative changes?

[W](results/aliases.tsv) contains every row labelled `valid` in three pinned Wycheproof ML-DSA verification files. These rows have 208 distinct normalized inputs. A class with several members still has several source IDs. The counts below apply separately to Node, noble and CIRCL. All three accepted every direct W call.

| Schedule | Direct calls | Other rows linked | Omitted / empty / nonempty at caller | Direct BoundaryCondition | Direct ManySteps |
|---|---:|---:|---:|---:|---:|
| each | 227 | 0 | 218 / 3 / 6 | 74 | 131 |
| first | 208 | 19 | 202 / 0 / 6 | 67 | 122 |
| last | 208 | 19 | 199 / 3 / 6 | 71 | 118 |
| forms | 211 | 16 | 202 / 3 / 6 | 67 | 122 |
| labels | 215 | 12 | 206 / 3 / 6 | 71 | 122 |
| fill | 227 | 0 | 0 / 221 / 6 | 74 | 131 |

`each` preserves every row. `first` and `last` select by normalized input in a fixed order, then call in forward order. `forms` selects one representative per input and source context form. `labels` additionally distinguishes the sorted set of source flags and runs only on W. `fill` keeps every ID and supplies an explicit empty context wherever the source omitted it. A label counts a source row. It does not demonstrate a particular code path. Carrying all members and their flags alongside a shared result may be sufficient for a value-only claim.

### Read two rows

In [the plan](results/plan.tsv), filter W to `wy44.1` and `wy44.2`. The source forms differ. Under `first` both map to `wy44.1`. Only that representative appears in [the JS records](results/js.tsv) for this pair and policy, once per JS engine. Under `forms` there are two calls per engine. Under `fill` the records keep both IDs, and both callers supply an explicit empty context. The verdicts alone do not expose any of these differences.

## Populations and counting rules

- **R** is the existing 75-row replay in lexicographic ID order. It includes the 45 ACVP external pure cases, Wycheproof cases 1–4 per set and 18 previously derived local controls. The controls are local expectations. **W** has 227 unmodified positive Wycheproof rows ordered by set and numeric tcId. R and W overlap by 12 rows.
- **S** is the [previously recorded selection of 51](../results/selected51.tsv) from R. **D** is its seven empty-effective-context members. S and D are views of R after scheduling the full pool. They do not cause extra calls. [Prior table check](../notes/selection-review.md) · [Earlier interface experiment](../notes/interface-boundary.md).
- Input equality is byte equality over parameter set, public key, message, signature and effective context in this fixed interface. Omission contributes empty bytes. `inputId` is SHA-256 of a positional JSON array of the parameter-set name and four lowercase hex strings without whitespace. [The auditor](report.py) groups by actual tuples independently and checks all IDs. The source form is a separate field.
- [Summary](results/summary.tsv) partitions every view into `direct` (attempt with that ID), `viaOther` (a different representative attempted), and `unrun` (no attempt for that group). `coveredInputs` counts distinct attempted inputs, including an attempt with an exception. Only direct attempts have outcome and call-shape totals. `formChanged` counts substitutions on the three form-sensitive paths. Java's default-only path records `default` separately.
- [Bounds](results/bounds.tsv) gives the smallest and largest number of direct member IDs attainable when choosing **one** representative per normalized input. The minimum counts groups wholly inside the subset. The maximum counts groups intersecting it. Bounds are per subset, not jointly achievable in general. `forms` and `labels` can choose multiple representatives per input, so those columns are outside the one-representative constraint.
- [Old join comparison](results/join.tsv) reconstructs a separate bookkeeping example using the two previously published files. An input-only join produces 10 pairs referring to seven distinct selected IDs. Seven match both ID and input. No verifier is called for this join.

## Trace format and audit

[The planner](plan.mjs) outputs the plan and an uncommitted input stream. The input stream has no expected result. Each adapter recomputes the input label at the caller and records seven tab-separated fields without a header.

```text
pool   policy   id   engine   inputId   observedForm   outcome
```

The unique key within the run is `(pool, policy, id, engine)`. Each tuple appears at most once. A repeated attempt in a different protocol would also need an attempt identifier. `observedForm` is the shape at the caller in [JS](verify.mjs), [Go](verify.go) or [Java](DefaultOnly.java), with no internal instrumentation. For Go, `omitted` denotes a nil slice and `empty` a non-nil zero-length slice. The Java driver intentionally does not set a context. Only its empty-effective cases are attempted. A skip has `-`, `none` and `not_run`. The observed non-Boolean result is a Java SignatureException at a3.40, once per R policy. It remains an `error`, separate from `reject`.

The [JS](results/js.tsv), [Go](results/go.tsv) and [Java](results/jdk.tsv) files total 6,660 receipts. There are 5,469 true returns, 855 false returns, five exceptions and 331 skips across overlapping populations and repeated schedules. These are accounting totals, not independent observations or a pass rate. [Control checks](results/controls.tsv) cover dropped, repeated, unplanned and altered records, input and shape mismatches, reverse traversal and a cross-report change from an exception to false.

For a table-only audit after fetching the fixtures, copy `conference/results/` to a scratch directory and run `python3 conference/report.py SCRATCH_DIRECTORY` from the repository root. This regenerates summaries from the plan and receipts. It cannot establish that a remote party actually made any call.

AI assistance was used to implement, run and document this experiment. Code is covered by the repository's [Apache 2.0 license](../LICENSE). The upstream data sets retain their own terms.
