# Independent reproduction record

Use the smallest relevant part of the package. A failed or partial reproduction is useful. Please omit private keys, credentials, internal hostnames and customer records.

| Item | Record |
|---|---|
| Date and optional public contact | |
| Source revision or archive SHA-256 | |
| Work performed | Read an existing report / ran provided code / wrote another reader / tested another implementation |
| Runtime, system, architecture and library revisions | |
| Inputs selected, excluded and unavailable | |
| Earliest differing case ID and expected / observed results | |
| Normalized input hash or before / after state hashes | |
| Public location of the report, if any | |

## Short reproduction for a vector maintainer

From the original public files, without reading our result table, select external pure ML-DSA verification. Write down the IDs with zero and 255 context bytes. Count expected acceptance and rejection **per parameter set**. Then compare with [the cell table](../results/cells.tsv). Report the total number of source rows as well as the number selected. If using a verifier, report any excluded, unsupported, errored or unexecuted cases separately.

## Short reproduction for an issuer or wallet implementer

Start with the classical fixtures if applicable. At R, compare C+D and C+A. Record the state after the withheld attempt. In a separate policy test hold the issuer log constant. Compare active authority (R07), revoked authority (R04) and an executed request absent from the local backup (R22). Explain where the current role, mandate and receipt heads came from. A result from a different policy should identify the changed premise.
