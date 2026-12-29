# Restoring a key history without restoring a spent authorization

**A migration exercise for implementers**

Guanding Ji · Oovix Inc. · 28 December 2026 · Version 0.1.0

A backup contains a valid operator credential, an approved request and an issuer's key log. During the outage the issuer rotates keys. The operator may also have lost the role, the mandate may have changed, or the request may already have been executed elsewhere. A test that stops at a successful key replay cannot distinguish these possibilities.

We propose a small restoration exercise. Hold the key history fixed across runs and vary the authority available **at release**. Require separate evidence of a successful key-state reconstruction and a justified application decision. An operator can run this exercise with local public fixtures before scheduling a multi-party migration drill.

## The result a reviewer can see first

[Compare the recorded states](../results/states.json) for R01, R04, R08 and R22. Each rebuilds the same issuer head and records no new release. Their [decision traces](../results/trace.json) show why. The request reference is `request`. Amounts, times, hosts and people are synthetic.

| Case | Evidence available at release | Required behavior |
|---|---|---|
| R07 | The grant and limit remain current. Approval, both account signatures and receipt evidence are available. | Release once. A restart and retry leave one local receipt. |
| R04 | Backup has role revision 7. The current source points to revision 8, now revoked. | Hold the old snapshot. Deny when revision 8 arrives. |
| R08 | An approved amount of 20,000 was below 25,000. A new mandate lowers the ceiling to 5,000. | Hold until the new mandate arrives, then deny. |
| R06 | A later revision reinstates the role. | Require a new approval for the new grant. A newly signed request can proceed. |
| R21–R22 | The role and limit are current. The receipt source is offline, stale or confirms prior execution. | Hold if unresolved. If already executed, record no new release. |
| R23 | The independent receipt refers to the old request. A new request and fresh approval exist. | The old receipt does not consume the new reference. |

The last two rows catch a distinction easily missed in a recovery exercise. Revalidating the operator's authority still leaves the execution status of a particular instruction unresolved.

## A classical control in an existing implementation

The [GLEIF software list](https://github.com/GLEIF-IT/qvi-software/blob/d8ca6822fc9e79cb4b88011dd104c2310eb117e4/docs/recommended_versions.json#L51-L59) identifies KERIpy 1.2.17 for the QVI Witness role. We used its [released package](https://github.com/GLEIF-IT/keripy/releases/tag/v1.2.17) as a local library and its listed container as a second runtime. We did not operate a Witness service or test any production credential. Both runs use one implementation.

The [KERI indexed-signature rules](https://trustoverip.github.io/kswg-keri-specification/#indexed-signatures) require current and prior authority at a rotation. The [specific implementation path](https://github.com/GLEIF-IT/keripy/blob/b8626e1d58770a4a480ea72a01acc5580278a9f2/src/keri/core/eventing.py#L2320-L2348) checks the current signing threshold before the prior next threshold. Our Ed25519 fixture makes the distinction visible.

| Step | Test input |
|---|---|
| H · inception | O signs. Prior next keys are A, B and C with threshold two. |
| R · rotation | Current keys are C, A and D with threshold two. C moves from index 2 to 0. A moves from 0 to 1. D has no prior index. The next commitment is to E, F and G. |
| J · interaction | C and A sign the next event. |

For the seven nonempty signer subsets, C, A or D alone left the current threshold unmet. C+D and A+D met the current count but each exposed only one matching prior commitment. C+A and C+A+D advanced the rotation. These labels identify keys, with no claim of legal independence between signers.

We then submitted C+D followed by A, A+D followed by C, C followed by A, and A followed by C. In each case the partial-signature escrow contained one entry after the first delivery, one after a retry, and zero on completion. Re-delivery did not advance the rotation twice. Three accepted events exported into a fresh temporary database yielded the same sequence, event identifier, ordered keys and next digests, and both thresholds. The classical [output](../results/classical.json) matched byte for byte across both runtimes. [Replay instructions](../keri/README.md)

**Cross-version check.** We generated a second, distinct public fixture with [upstream KERIpy 1.3.6](https://pypi.org/project/keri/1.3.6/). Each version read both fixtures. For each fixed input, all fields agreed after removing the reader version, including all seven signer outcomes, the four escrow traces, wire lengths, and the reconstructed state. The 1.2.17 container also replayed the upstream fixture. This [two-by-two comparison](../results/keri-versions.json) covers related releases in the same code family. Different fixture keys give different final event identifiers, as expected.

## A separate dual-signature model

The operational question comes from the author's [public review supplement, §§1–6](https://github.com/trustoverip/vLEI-EGF-5.0-Annual-Update-Public-Review/issues/2#issuecomment-7925228986). We use the 16 scenarios there as a design source. This exercise assigns no CESR codes and proposes no change to the governing [review draft](https://github.com/trustoverip/vLEI-EGF-5.0-Annual-Update-Public-Review/blob/6658ecd7f2e98cc1e406633fe00d7b8f5bcbbab8/2026-12-17_vLEI-EGF-v5.0-Technical-Requirements-Part-1-KERI-Infrastructure-ToIP-Review_v1.5_draft.pdf#page=6).

**1. Inventory before cutover.** The old signing authority authenticates H with Ed25519. This prepared fixture already names digests for ordered key pairs. Each test commitment is the SHA-256 digest of the compact JSON array of the two raw public keys in lowercase hex. A previously committed classical key does not imply consent to append a second key. If the actual commitments do not support the proposed path, stop and determine an authorized transition with the responsible authority. The exercise gives no method to replace missing commitments.

**2. Authenticate the boundary.** A separately trusted authority signs the issuer, previous digest, activation event digest, sequence, profile and required components. R itself uses the new rule. Evidence received late is held separately. The signed event bytes are the literal UTF-8 payloads in [the public fixture](../fixtures/replay.json), stored in hex. Ed25519 has no supplied context. Pure ML-DSA-65 uses the ASCII context `migration-replay/v1`. Both operations receive the same event bytes. Each eligible position counts once after both results are positive. This is application-level co-verification. It makes no claim of equivalence to [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html).

**3. Reconstruct stored authority.** At R compare each claimed prior index to the previous commitment, check both thresholds and require the bound delegation record. A complete signature pair from D earns current credit only. At J the new current threshold alone applies. For U, a subsequent authorized recovery rotation, require the ordered F, G and E keys to match the pending commitments, a fresh delegation record for U and an approval bound to J and U. The exercise assumes the recovery quorum is available. It cannot restore a lost root secret.

**4. Decide a live action independently.** A role registry, a mandate source and a receipt source supply signed snapshots. A separate trusted test input identifies the current head of each source. A restored device cannot establish freshness from its own archived signature. The release check uses the subject, role version, mandate version, network, asset, payee, amount, expiry, approval, account pair and request reference. Test clocks are integer ticks with inclusive expiry. A release appends a reference in memory and never transmits a payment.

## Results and interpretation

| Test | Observed outcome |
|---|---|
| 40 scenarios, 188 decisions | 117 event or directory acceptances, 11 event or clause rejections, 14 holds, 12 application denials, 5 simulated releases, 6 no-ops and 23 observations including reloads. Events recur across independent scenarios. |
| Four component-presence choices at each of three positions | Of 64 combinations, 10 meet J's current threshold and 4 meet both thresholds at R. The other six current-only combinations cannot authorize R. |
| Two independent clauses requiring two half-weight positions each | Only the full set of four positions meets both clauses across 16 masks. |
| Three missing inputs at R | Six arrival orders times eight reload patterns. All 48 schedules converge on the uninterrupted J snapshot. No held attempt advances state. |
| Signature observations | OpenSSL, noble and Go's CIRCL or standard Ed25519 path agree on all 55 migration inputs including the nonmatching component control. The JavaScript and Python models agree on decisions and state digests. |

The [state digest](../results/summary.json) covers the ordered event history, current keys by label, thresholds, next commitments, active profile, witness route and local receipts in the defined state representation. Digests of signed events bind the exposed key bytes. Live role evidence stays outside this state. Two runs with the same restored state may correctly have different release outcomes.

**Payload cost.** In the model, one Ed25519 and one ML-DSA-65 signature use 64 and 3,309 raw bytes respectively. Two complete positions require 6,746 signature bytes. J has 177 body bytes and totals 6,923 inclusive of those raw signatures. R totals 19,200 including public keys encoded as hex. The classical control has 485, 728 and 383 framed bytes at H, R and J. The formats and contents differ. These sizes cannot support a wire overhead ratio or a latency claim.

## How to repeat and extend the drill

Run `sh reproduce.sh quick` and `sh reproduce.sh keri` from the package root. Compare [scenario inputs](../fixtures/scenarios.json), [decision rows](../results/trace.json), [signer masks](../results/masks.tsv) and [delivery schedules](../results/schedules.tsv). The [operator inventory](inventory.csv) maps each dependency to a test and the evidence to collect. Start a replication with T10, T11, R04, R07 and R22. Report the earliest differing input and the state before and after it.

The model assumes trusted initial public keys, an authenticated current-head service for each business source and serialized updates. It exercises interruption by serializing the model state, with a separate fresh database replay in the classical control. It does not test a real credential chain, witness network, hardware key store, compromised authority, transaction settlement or atomic cross-system writes. A production implementation would also need durable idempotency and a final authorization check coordinated with execution.

**Assistance disclosure.** OpenAI Codex helped prepare and run the examples and draft the text. This is a local study for technical review. The cited organizations have not reviewed or adopted the study.
