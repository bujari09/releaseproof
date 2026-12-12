# ReleaseProof threat model

What ReleaseProof protects, who it protects it from, and which check catches each attack. Every attack in the table has an automated test (`npm test`), named in [The test for each attack](#the-test-for-each-attack); the ones marked *demo* are also shown by `npm run demo`.

## What is protected

| Asset | Why it matters |
|---|---|
| The release file (installer, ZIP, firmware image) | The client must install exactly what the publisher built. |
| The SBOM of the release | It is the publisher's statement of what the release contains (EU CRA, Annex I). |
| The release record (one TAR per release) | It holds the file's SHA-256, the publisher, the SBOM hash and the status (active or revoked). |
| The publisher's signing key | Only the publisher can sign its records. The public key is published at `https://<domain>/.well-known/releaseproof.json`. |
| The revocation feed (STIX indicators in Compellio BCBCTI) | Security teams block every file it confirms, also on machines that installed it before the revocation. |

## What the verifier trusts, and what it does not

**Trusted:** the blockchain, read through an RPC node the verifier chooses (the chain id is checked against the TAR id); the publisher's own domain over HTTPS; SHA-256 and ECDSA P-256 (ES256).

**Not trusted:** the download site, mirrors and CDNs; the Registry API and its storage; anyone who can write to the Registry; the TAXII server (BCBCTI), its storage and anyone who can submit to it. The verifier recomputes every checksum itself and compares it with the smart contract. It never takes the Registry's word for it.

## Attacks and the check that catches them

| # | Attacker | Attack | Check that catches it | Verdict |
|---|---|---|---|---|
| 1 | Download site, mirror or CDN | Replaces the file, or changes one byte of it (*demo*) | The file's SHA-256 is not registered; a release with that file name is | `MODIFIED FILE` (`UNKNOWN` if also renamed) |
| 2 | Download site | Serves a file that was never released | No record has this SHA-256 or file name | `UNKNOWN` |
| 3 | Download site | Edits the SBOM (hides a component) | The SBOM's SHA-256 differs from the one in the signed record | `MODIFIED FILE` (`UNKNOWN` if also renamed) |
| 4 | Anyone with Registry write access | Registers a backdoored build as "Demo Software LLC" with a key of their own (*demo*) | The signing key is not published on the publisher's domain | `UNTRUSTED PUBLISHER` |
| 5 | Anyone with Registry write access | Registers a build with no signature, or signs it with the key of a domain that belongs to someone else | Unsigned record; or the key file on that domain names a different publisher | `UNTRUSTED PUBLISHER` |
| 6 | A look-alike publisher | Publishes its own key file as "Demo Software LLC" on a domain it controls, for example `dem0-software.example` | Every verdict names the signing domain; `--expect demo-software.example` pins the domain the client has a contract with | `UNTRUSTED PUBLISHER` |
| 7 | Attacker who took over the build pipeline (and its signing key) | Registers a backdoored build with the pipeline's valid signature | For a publisher with two-person release: no approval by a separate approver key the domain lists; approvals copied from another release or made with the build key do not count | `UNTRUSTED PUBLISHER` |
| 8 | Anyone with Registry write access | Adds a second, "active" record for a file the publisher revoked | All records for the file are judged; a signed revocation wins | `REVOKED` |
| 9 | Registry insider | Edits the stored record to turn a revoked release back into an active one (*demo*) | SHA-256(JCS(record)) no longer equals the checksum in the smart contract | `TAMPERED RECORD` |
| 10 | Registry operator | Serves an older version of the record while the chain holds a newer one | `totalVersions()` on the contract is higher than the version served | `TAMPERED RECORD` |
| 11 | Network attacker | Points the verifier to an RPC node of another chain | The node's chain id differs from the one in the TAR id | `TAMPERED RECORD` |
| 12 | Anyone with Registry write access | Writes a "revocation" for a release they do not own | The revocation is not signed by the publisher, so it does not count as one; the record is flagged | `UNTRUSTED PUBLISHER` |
| 13 | Anyone who can reach BCBCTI | Submits a "revoked" indicator for a genuine release, to get it blocked everywhere | The indicator is anchored, but the Registry holds no publisher-signed revocation of that file in the TAR it names | feed: `UNCONFIRMED`, not in the blocklist |
| 14 | TAXII server operator or storage | Changes a stored indicator after registration, for example to point it at another file's SHA-256 | SHA-256(JCS(object)) is not the hash in the indicator's TAR | feed: `NOT ANCHORED` |
| 15 | Registry insider | Edits the TAR of an indicator | The TAR data no longer equals the checksum in its smart contract | feed: `NOT ANCHORED` |
| 16 | TAXII server | Serves an indicator with no TAR, or a TAR on another chain | No TAR in the manifest; or the RPC's chain id differs from the TAR id | feed: `NOT ANCHORED` |
| 17 | Anyone | Gets a release shared as revoked that the publisher never revoked | `share-cti` runs the full verifier first and shares only a `REVOKED` verdict | refused |
| 18 | Anyone who can edit the SBOM files the publisher searches | Removes a vulnerable component from an SBOM so that `affected` misses the release, or adds one to get a clean release revoked | Each SBOM's SHA-256 must be the one anchored in a release record the publisher signed; any other file proves nothing | `affected`: `SKIPPED`, listed |
| 19 | Registry insider | Deletes the record of a revoked release from the Registry's storage and registers its signed, active version 1 again as a new TAR | The publisher's own key file lists the release as revoked (`revoke` writes it there), and only the domain owner can change that file | `REVOKED` |

The release file itself never leaves the client: the CLI and the verify page compute its SHA-256 locally and only the hash is looked up.

## The test for each attack

Each row names the tests that stage the attack and assert the verdict. `verify`, `cti` and `affected` tests run against an in-memory Registry, a stand-in chain and a stand-in BCBCTI, so they need no Docker; `e2e` tests run against the real Registry API, chain and BCBCTI (`npm run registry:up`). To run one: `node --test --test-name-pattern="look-alike" test/verify.test.js`.

| # | Attack | Tests (file · name) |
|---|---|---|
| 1 | File replaced or one byte changed | `verify` · *TAMPERED_FILE: the file name is registered with another SHA-256* · `e2e` · *register, verify, detect a modified file, impersonation, revoke* |
| 2 | A file that was never released | `verify` · *UNKNOWN: no release has this SHA-256 or file name* |
| 3 | Edited SBOM | `verify` · *SBOM: verified as the SBOM of its release, also through the Registry's nested-field match* (the edited SBOM is `TAMPERED_FILE`) |
| 4 | Backdoored build registered with the attacker's own key | `verify` · *UNTRUSTED_PUBLISHER: signed by a key the named domain does not publish* · `e2e` · *register, verify, detect a modified file, impersonation, revoke* |
| 5 | Unsigned record, or a key of a domain that belongs to someone else | `verify` · *UNTRUSTED_PUBLISHER: the record is not signed* · `core` · *publisher signature: valid, altered record, foreign key, wrong name, unsigned* |
| 6 | Look-alike domain with its own key file | `verify` · *a look-alike domain with its own key file is named in the verdict, and --expect rejects it* · *UNTRUSTED_PUBLISHER: --expect pins the publisher domain* |
| 7 | Hijacked build pipeline signs a backdoored build | `verify` · *two-person release: a compromised build pipeline alone cannot publish a release* · *two-person release: the build key cannot approve its own build* · *two-person release: an approval copied from another release, or by a key the domain does not list, does not count* · *two-person release: a new build signed after the approval loses the approval* · `e2e` · *two-person release: pipeline signs, approver approves, both anchored on the real chain* |
| 8 | A second "active" record for a revoked file | `verify` · *a second record from an attacker cannot hide a signed revocation* · *a revocation wins even over a second, validly signed active record of the same file* |
| 9 | Insider edits the stored record to hide a revocation | `verify` · *TAMPERED_RECORD: an insider edits the stored record to hide a revocation* (also step 6 of `npm run demo`, against the real Registry storage) |
| 10 | Registry serves an older version | `verify` · *TAMPERED_RECORD: the Registry serves an older version while the chain holds a newer one* |
| 11 | RPC node of another chain | `verify` · *TAMPERED_RECORD: the RPC answers for another chain than the one in the TAR id* |
| 12 | A "revocation" written by someone who does not own the release | `verify` · *a revocation written by someone else is not accepted as a revocation* · *only a revocation signed by the publisher counts as final* |
| 13 | Forged "revoked" indicator against a genuine release | `cti` · *a forged indicator against a genuine release is anchored but not confirmed* · *an indicator that names another TAR than the signed revocation is not confirmed* |
| 14 | Indicator changed in the TAXII store | `cti` · *an object changed in the TAXII store after registration is not anchored* |
| 15 | Indicator's TAR edited in the Registry | `cti` · *a CTI record edited in the Registry without anchoring is not anchored* |
| 16 | Indicator with no TAR, or a TAR on another chain | `cti` · *an indicator with no TAR in the manifest is not anchored* · *an RPC that answers for another chain than the CTI TAR names is not trusted* |
| 17 | A release shared as revoked that the publisher never revoked | `cti` · *only a revoked release can be shared: a verified, unknown or unsigned one is refused* · *the SBOM of a revoked release is not shared in place of the release file* |
| 18 | Edited SBOM to hide or invent a component | `affected` · *an edited SBOM proves nothing: it can neither hide a component nor invent one* · *an SBOM registered under the publisher's name with an attacker's key is skipped* · `e2e` · *affected: the releases whose anchored SBOM ships a vulnerable component are found and revoked in one run* |
| 19 | Revoked release deleted and registered again as active | `verify` · *REVOKED: a release its publisher lists as revoked stays revoked, even when its record is deleted and registered again as active* · *the revocation list: each release is listed once, and a new key keeps the list* |

Files: `verify` = [test/verify.test.js](../test/verify.test.js), `cti` = [test/cti.test.js](../test/cti.test.js), `affected` = [test/affected.test.js](../test/affected.test.js), `core` and `e2e` = [test/core.test.js](../test/core.test.js).

## Exit codes

`verify` returns `0` only for `VERIFIED`. `cti-feed` writes only `CONFIRMED` indicators to the blocklist. `affected` returns `0` only when every SBOM it read is anchored and no affected release is still active. Every other verdict returns a non-zero code (`2` revoked, `3` modified or unknown, `4` tampered record, `5` untrusted publisher, `1` error), so an installer or CI step that checks the code fails closed: if the Registry, the chain or the publisher's key file cannot be reached, nothing is installed.

## Scope of the proof of concept

* It runs on the local chain that comes with the Registry. The same checks were also run against Etherlink Shadownet, a public testnet, with no code change ([shadownet](shadownet/README.md)).
* Trust in a publisher rests on its domain. A pilot adds key rotation with validity dates for each key.
* A verified file is the file the publisher registered. Whether the build itself was clean is the job of the publisher's build pipeline; ReleaseProof makes sure that what reaches the client is that build.
* A pilot also restricts who may write to the Registry. The checks above do not depend on it.
