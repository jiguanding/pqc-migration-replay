# When two test cases have the same input

29 December 2026 · Guanding Ji (Oovix Inc.) · [Proposed edit](section-5.1.1.patch) · [Check the tables](../tests/check_selection.py)

## Proposed edit to §5.1.1

Insert one paragraph after the list ending in “boundary” and before “For multi-step algorithms” in [Guidelines for Writing Cryptography Specifications, -03](https://www.ietf.org/archive/id/draft-irtf-cfrg-cryptography-specification-03.html#section-5.1.1).

> Give test cases distinct identifiers when applying defaults would otherwise make them indistinguishable. For example, one case may omit an optional field and another may supply its default value explicitly. For a signature profile, check that the selected vectors cover both successful verification and expected rejection for each supported parameter set.

The list already asks authors to label invalid inputs. This example addresses what survives selection. In the sample below, filtering the ACVP rows to an empty context retains four expected rejections and no successful verification. The three selected Wycheproof cases supply a success for each parameter set. The proposed paragraph leaves run counts and reporting formats to the implementer.

The [patch](section-5.1.1.patch) targets [source revision c76bd2a](https://github.com/cfrg/draft-irtf-cfrg-cryptography-specification/blob/c76bd2a906ae074a885f2c1aea91722ae621e64c/draft-irtf-cfrg-cryptography-specification.md#L767-L784). From that draft checkout, run `git apply --check /path/to/section-5.1.1.patch`. Local checks covered application, reversal and rendering with kramdown-rfc 1.7.43 and xml2rfc 3.31.0. The only substantive change is the new paragraph. This is proposed text, pending editorial review.

## Two-table check

Use the frozen [selection](https://github.com/jiguanding/pqc-migration-replay/blob/59291f9cd8df8df3f476e75dbf7c31d865abaab0/results/selected51.tsv) and [simulated restricted runner](https://github.com/jiguanding/pqc-migration-replay/blob/59291f9cd8df8df3f476e75dbf7c31d865abaab0/results/restricted-runner.tsv). From the root of the updated experiment repository, run `python3 tests/check_selection.py` with Python 3.9+ and no dependencies. It checks both file digests and compares existing observations offline.

1. Keep all 51 selected rows. Of the 75 runner rows, 16 have `result != 'unsupported'`. Use all 16 for both inner joins, including nine cases outside the selection.
2. Join on `inputId` alone, then on `(id, inputId)`. The first join gives ten pairs involving only seven distinct selected case IDs. The second gives seven pairs. The following outcomes use the second join. Count unsupported cases against the full runner table.

| Set | Selected | Input-only pairs | Case and input pairs | Accepted as expected | Rejected as expected | Unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 17 | 4 | 3 | 1 | 2 | 14 |
| ML-DSA-65 | 17 | 3 | 2 | 1 | 1 | 15 |
| ML-DSA-87 | 17 | 3 | 2 | 1 | 1 | 15 |
| All | 51 | 10 | 7 | 3 | 4 | 44 |

The extra matches are `wy44.2 → wy44.1`, `wy65.2 → wy65.1` and `wy87.2 → wy87.1` (selected → runner). Each `.2` supplies an empty context. Its `.1` counterpart omits the field. The [input fingerprint](coverage.md) applies the default before comparison, so each pair has the same value by construction. The case IDs preserve the original distinction. This example assumes the omitted field has a defined default. A profile can instead prohibit omission.

## Review record

Guanding Ji proposed the [selection example](https://mailarchive.ietf.org/arch/msg/cfrg/BntjvcmaejpNXR1DglRkqvjU6D8/). Seunghyun (Minik) Kim suggested [per-parameter reporting](https://mailarchive.ietf.org/arch/msg/cfrg/1N0C4d974ScFoenEQRfERQhZ-K4/), [checked the two tables](https://mailarchive.ietf.org/arch/msg/cfrg/Ufy4fd-qpoENgR4b4dMynRUO_io/) and [independently confirmed the counts and the proposed editorial split](https://mailarchive.ietf.org/arch/msg/cfrg/eVZY19bzKm6Gf4TVnpdL5bKvMHU/). His review covered the two published files only. He did not run the harness or the ACVP vectors. The script above is the contributor’s own check.

An AI assistant helped compare the tables, write the checker and prepare the proposed wording.
