# Which verification outcomes survive profile selection?

**Comment on [draft-irtf-cfrg-cryptography-specification-03, §5.1.1](https://www.ietf.org/archive/id/draft-irtf-cfrg-cryptography-specification-03.html#section-5.1.1)**

Guanding Ji · Oovix Inc. · 28 December 2026 · Version 0.1.0

A maintainer runs the verification examples that apply to a protocol using ML-DSA with an empty context. All four selected examples give the expected answer. What evidence does the report give that the implementation accepted a valid signature under that protocol's context rule?

In the pinned example below the answer is **none**. All four expected a negative result. This observation concerns the choice of examples. The implementations agreed with the published outcomes.

## Editorial follow-up

The [revised paragraph and independent table check](selection-review.md) supersede the original suggestion below. The original run and its inputs are unchanged.

## Original suggested text for the authors

Add after the list of cases in §5.1.1, before the paragraph on multi-step algorithms.

> If implementers are likely to select vectors by parameter set or application profile, identify the inputs needed to make that selection. Where both outcomes are meaningful, check that the selected examples include a successful verification and an expected rejection. When reporting a run, distinguish cases outside the selected profile and cases that could not be run from observed verification results.

This is editorial guidance. No changes to the signature interface, protocol error handling, algorithm identifiers or validation procedures are requested. Where reporting conventions are outside the draft's scope, the first two sentences stand alone. The authors may prefer a worked example in supporting material.

## Scope of the question

[Section 5.1.1](https://www.ietf.org/archive/id/draft-irtf-cfrg-cryptography-specification-03.html#section-5.1.1) already asks for branch and boundary tests, expected errors, repeatable derivation and durable machine-readable vectors. [Section 8.1](https://www.ietf.org/archive/id/draft-irtf-cfrg-cryptography-specification-03.html#section-8.1) illustrates the cost of insufficient examples. What remains implicit is how an author checks the set **after** a legitimate restriction. The relevant grouping depends on the consuming protocol.

* [FIPS 204, §5.3, Algorithm 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=28) describes pure ML-DSA verification, with a context of up to 255 bytes. Both [PKIX, RFC 9881 §3](https://www.rfc-editor.org/rfc/rfc9881.html#section-3) and [CMS, RFC 9882 §3.2](https://www.rfc-editor.org/rfc/rfc9882.html#section-3.2) use an empty context. These give the selection practical motivation. No certificate or CMS parser is exercised.
* [ACVP ML-DSA §§8.3 and 9.3](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html#section-8.3) distinguish test interfaces, inputs and the Boolean verification outcome. [ACVP protocol §12.17.4.1](https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html#section-12.17.4.1) already handles session and result dispositions. Here we work offline on a fixed public file. We neither submit a filtered ACVP response nor infer how a validation session would select tests.
* [Wycheproof's schema](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/schemas/mldsa_verify_schema.json) already defines the default when `ctx` is absent. Its first examples supply positive controls. Counting interface spellings separately is useful for API testing. Counting their decoded mathematical inputs as different would misstate diversity.
* [RFC 10073 §2.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-2.2) defines specific composite processing. The separate verification example here makes no inference about that construction. KEM interoperability and hybrid signature design are distinct work items.

## Method

1. Read [prompt.json](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json) and [expectedResults.json](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/expectedResults.json). Match `vsId=42`, `tgId` and `tcId`. Keep `signatureInterface=external` and `preHash=pure`. Groups 1, 3 and 5 each contain 15 cases. The 45 pre-hash and 90 internal cases answer different questions. The files carry `isSample=false`. Their publisher [describes the directory as example JSON](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files).
2. Record the parameter set, original context field presence, decoded length in bytes, expected answer, actual output, and whether the call ran. Retain `false` as an observed answer only when the library actually returns it. Treat exceptions as errors. An unexecutable required case stays visible in the denominator.
3. For each of the three parameter sets take Wycheproof IDs 1 through 4. [44](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_44_verify_test.json), [65](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_verify_test.json) and [87](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_87_verify_test.json) use the same structure. Check that each quartet shares the public key and message. IDs 1 and 2 share the signature. ID 1 omits the context, ID 2 supplies zero bytes. IDs 3 and 4 supply seven and 255 bytes.
4. Hold the key, message and signature from each of IDs 2–4 fixed. Verify with the supplied context of each of the other two IDs in the same quartet. Label the 18 off-diagonal observations as **locally derived controls** with expected rejection. `x44.2-4` means use ML-DSA-44 ID 2 and the context from ID 4. There is no claim these are upstream vectors.
5. Compare normalized inputs and observed results on OpenSSL via Node.js, noble and CIRCL. The first two share one reader. Go parses the two upstream formats independently. To identify equivalent primitive inputs each reader hashes the UTF-8 encoding of the compact JSON array `[algorithm,pkHex,messageHex,signatureHex,contextHex]` using SHA-256. Hex is lowercase. A documented omitted context normalizes to zero bytes only for this fingerprint. The original field state stays in the report.

## Results

The 45 ACVP rows give **9 positive and 36 negative** outcomes. The empty-context cases are `(1,2)`, `(1,6)`, `(3,40)` and `(5,72)` in group/case notation. All four expect rejection. At 255 bytes the three cases `(1,3)`, `(3,41)` and `(5,64)` give one success and two rejections in aggregate. Each parameter set contributes only one of those outcomes.

Counts below are correct positive / correct negative observations. A cell is marked witnessed when it contains both. The middle interval is deliberately coarse.

| Parameter set | 0 bytes | 1–254 bytes | 255 bytes | Additional controls for the endpoints |
|---|---:|---:|---:|---|
| ML-DSA-44 | 0 / 2 | 2 / 10 | 1 / 0 | wy44.2 and x44.2-4 |
| ML-DSA-65 | 0 / 1 | 3 / 10 | 0 / 1 | wy65.2 and wy65.4 |
| ML-DSA-87 | 0 / 1 | 3 / 10 | 0 / 1 | wy87.2 and wy87.4 |

**A six-row supplement.** Five upstream positives and one derived negative turn 3 of 9 witnessed cells into 9 of 9. The resulting 51 cases comprise 14 positives and 37 negatives. There are six missing combinations of parameter, length class and outcome, and each invocation can fill at most one. Six is minimal for this particular partition. [Removing any one addition](../results/leave-one-out.tsv) leaves 8 of 9. The [51-row selection](../results/selected51.tsv) is a subset of the 75-row comparison below.

**Sensitivity to the partition.** Separating lengths 1 and 254 yields five classes, `0 | 1 | 2–253 | 254 | 255`. Both the 51-row selection and the 75-row comparison witness 9 of 15. No single-byte case appears and the sole 254-byte example expects rejection. We therefore supply a separate [public-only fixture](../fixtures/adjacent.json). For each parameter set, an ephemeral test key signs the same message under the single byte `00` and under the 254 bytes `00` through `fd`. The two signatures are each verified with both contexts. The six matches and six cross-context controls extend the 51 selected cases to **63 cases witnessing 15 of 15**. The symmetric design retains one extra negative for ML-DSA-65. It makes no minimum-size claim for this second experiment. [Detailed counts](../results/sensitivity.tsv) · [Generation recipe](../make-adjacent.mjs)

**Coverage versus capability.** The broader comparison contains 45 ACVP, 12 Wycheproof and 18 derived cases. All three engines matched the 21 positives and 54 negatives. These are 75 calls per implementation and 72 distinct primitive inputs. A declared empty-context profile selects 16 calls, comprising 6 positive calls but only 3 distinct positive inputs, and 10 negatives. It legitimately excludes 59 rows. A separate simulated adapter asked to run the whole set but allowed to supply only the empty context executes the same 16 calls. The remaining 59 are unsupported. The two reports warrant different claims. [Scoped run](../results/scope-empty.tsv) · [Restricted adapter](../results/restricted-runner.tsv)

## What another implementer could settle

Would it be practical to supply a small profile-selection example beside a vector file, leaving selection policy to each protocol? An independent reader can verify the four IDs and three maximum-length IDs before installing a crypto package. For a stronger report, verify the selected data, name the API, list the filters and include counts for skipped, unsupported and errored calls. Report the first different ID with its declared context form.

`sh reproduce.sh public` runs this experiment with one provider. `sh reproduce.sh full` compares all three. See [the fixed sources](../data/sources.json) and [the complete observation table](../results/observations.tsv). A pair of outcomes does not establish that every branch, encoding, context length or rejection reason was exercised. The study makes no security, implementation-quality or validation claim, and reports no defect in the source corpora.

**Assistance disclosure.** OpenAI Codex helped review sources, prepare the scripts, execute local tests and draft this note. The runs were local. No external reproduction or adoption is claimed.
