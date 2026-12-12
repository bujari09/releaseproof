# ReleaseProof

[![ci](https://github.com/bujari09/releaseproof/actions/workflows/ci.yml/badge.svg)](https://github.com/bujari09/releaseproof/actions/workflows/ci.yml)

**Tamper-evident software releases on the Compellio Registry API.**
BlockJump Open Innovation Challenges 2026 · Challenge 3 · Cybersecurity

**PoC report:** [docs/ReleaseProof_PoC_Report.pdf](docs/ReleaseProof_PoC_Report.pdf) · **Plan to adoption:** [docs/adoption-plan.md](docs/adoption-plan.md) · **Demo video (1:50):** https://youtu.be/vtDh_6UTAkM · **Evaluating it:** [EVALUATING.md](EVALUATING.md) maps every claim in the PoC report to a command and its expected result (about five minutes after setup).

**On a public testnet:** the demo releases, a revocation, a two-person approval and a BCBCTI indicator are registered on Etherlink Shadownet. Anyone can check them against the public chain with `node demo/check-shadownet.js`, without Docker. TAR contracts, verdicts and measured fees: [docs/shadownet](docs/shadownet/README.md).

A client who downloads a software release cannot easily tell whether the file is the one the publisher built. A checksum on the download page does not help when an attacker can change both the file and the page. ReleaseProof registers every release as a **TAR** (Tokenised Asset Record) on the Compellio Registry API, so its SHA-256 is anchored in a smart contract that nobody can quietly change.

| Scenario | What ReleaseProof shows |
|---|---|
| Original download | ✔ **VERIFIED** |
| The release's SBOM, as the client received it | ✔ **VERIFIED** as the original SBOM of that release, or ✘ **MODIFIED FILE** |
| File changed by even one byte | ✘ **MODIFIED FILE** |
| Publisher revoked the release | ⛔ **REVOKED**, with the reason |
| Someone with Registry access registers a backdoored build under the publisher's name | ✘ **UNTRUSTED PUBLISHER**, because it is not signed with a key the publisher's domain publishes |
| An attacker who took over the build pipeline publishes a backdoored build with the pipeline's own key | ✘ **UNTRUSTED PUBLISHER** for publishers with two-person release, because no release manager approved it |
| Someone edits the Registry database (for example to hide a revocation) | ✘ **TAMPERED RECORD**, because the record no longer matches the on-chain checksum or the publisher's signature |
| Someone deletes a revoked release's record and registers its signed, active version again | ⛔ **REVOKED**, because the publisher's own key file lists the release as revoked |
| A vulnerable component is published (for example Log4Shell) | ⛔ **AFFECTED**: every release whose anchored SBOM ships it, revoked in one run with `affected --revoke` |
| A security team reads revocations from a threat-intelligence feed | ⛔ **CONFIRMED** indicators, shared through Compellio BCBCTI and checked against the chain and the publisher's signature, go into a blocklist |

Screenshots of the verify page (`npm run web`), running against the local Registry API and chain:

<table>
  <tr>
    <td width="50%"><img src="docs/verified.png" alt="Verified original"><br><b>Original release.</b> Every check passes: the record matches the on-chain checksum and carries the publisher's signature.</td>
    <td width="50%"><img src="docs/untrusted.png" alt="Untrusted publisher"><br><b>Impersonation.</b> A build registered as "Demo Software LLC" with an attacker's key. The key is not published by the company's domain.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/revoked.png" alt="Revoked by the publisher"><br><b>Revoked release.</b> The publisher signed a new TAR version with the reason (a CVE). Version 1 stays readable.</td>
    <td width="50%"><img src="docs/tampered.png" alt="Tampered record"><br><b>Edited database.</b> Someone turned "revoked" back into "active" in the Registry storage. The checksum and the signature no longer match.</td>
  </tr>
</table>

## Why now: the EU Cyber Resilience Act

The Cyber Resilience Act (Regulation (EU) 2024/2847) applies to software sold on the EU market. Its reporting obligations apply from 11 September 2026 and its main obligations from 11 December 2027. Among other things, manufacturers must:

* draw up a **Software Bill of Materials** (SBOM) in a commonly used, machine-readable format (Annex I, Part II),
* handle vulnerabilities and **distribute security updates securely** (Annex I, Part II).

Kosovo IT companies that build software for EU clients will be asked for both. ReleaseProof gives them evidence a client can check on its own: every release, its SBOM and any revocation (with the CVE) are signed by the publisher and anchored on-chain through the Compellio Registry API.

## How it uses the Registry API

```
 Publisher ──register──►  Registry API  ──anchoring──►  smart contract per release
  (CLI)                   (TAR JSON,                      (checksum of every version)
                           off-chain)
 Client ───verify─────►  find by SHA-256 ─► compare with chain ─► verdict
  (CLI or web page)
```

* **Profile.** On first use ReleaseProof registers the root asset schema and a `SoftwareRelease` **TAR Profile**. Every release record points to that profile in its `@context`.
* **Register.** `POST /api/v1/TAR` with the release record: product, version, file name, SHA-256, size, publisher, publisher domain, commit, the SBOM's SHA-256, format and component count, `status: active`, and the publisher's signature.
* **Find.** `POST /api/v1/TAR/find` with `{"data.sha256": …}`, or `{"data.sbom.sha256": …}` for an SBOM. The client needs only the file, not the TAR id.
* **Revoke.** `PUT /api/v1/TAR/{id}` creates **version 2** with `status: revoked`, signed again by the publisher. Version 1 stays readable (`GET /api/v1/TAR/version/{id}:1`).
* **Verify against the chain.** The client does not trust the Registry's answer alone. It computes `SHA-256(JCS(record))`, reads `getChecksum(version)` and `totalVersions()` from the TAR's smart contract over JSON-RPC, and checks that:
  1. the chain id matches the TAR id,
  2. the record hashes to the checksum the Registry reports,
  3. that hash equals the checksum stored on-chain,
  4. the Registry shows the newest version, so a revocation cannot be hidden by serving an older one.

### Every call, mapped to the code

ReleaseProof calls the Registry API with plain `fetch` (no SDK) in [src/core.js](src/core.js#L250-L278). It reads the chain directly over JSON-RPC, not through the Registry.

**Registry API (DCAP.Web v0.0.9)**

| Call | Used by | Code | What it does here |
|---|---|---|---|
| `POST /api/v1/TAR` | `register` | [ensureProfile](src/core.js#L336), [registerRelease](src/core.js#L389) | Registers the root schema and the `SoftwareRelease` profile once, then one TAR per release. The Registry deploys its contract and anchors version 1. |
| `POST /api/v1/TAR/find` | `verify`, `revoke`, `approve`, `affected`, the verify page | [findReleaseIdsByHash](src/core.js#L384), [verifyRelease](src/core.js#L532) | Finds the record from the file alone: `data.sha256`, `data.sbom.sha256` for an SBOM, `data.fileName` when the file is unknown, `data.@id` for the profile. |
| `GET /api/v1/TAR/{id}` | `verify`, `revoke`, `approve`, `history` | [revokeRelease](src/core.js#L402), [approveRelease](src/core.js#L419), [releaseHistory](src/core.js#L445) | Reads the latest version, which the verifier then compares with `totalVersions()` on-chain. |
| `PUT /api/v1/TAR/{id}` | `revoke`, `approve`, `affected --revoke` | [revokeRelease](src/core.js#L402), [approveRelease](src/core.js#L419), [revokeAffected](src/sbom.js#L135) | Adds a signed new version: `status: revoked` with a reason, or the release manager's approval. |
| `GET /api/v1/TAR/version/{id}:{n}` | `history`, `verify`, `cti-feed` | [releaseHistory](src/core.js#L445), [earlierRevocation](src/core.js#L473), [checkAnchor](src/cti.js#L152) | Reads every earlier version, so an older revocation cannot be hidden behind a newer active one. |

**Chain (JSON-RPC, read-only)** in [readChain](src/core.js#L305):

| Call | What it checks |
|---|---|
| `eth_chainId` | The chain is the one named in the TAR id (`urn:tar:eip155.<chain>:<contract>`). |
| `eth_call totalVersions()` (`0x0644f83a`) | The Registry shows the newest version. |
| `eth_call getChecksum(version − 1)` (`0x4c9c2757`) | `SHA-256(JCS(record))` equals the checksum anchored for that version. |

**Compellio BCBCTI (TAXII 2.1)** in [src/cti.js](src/cti.js):

| Call | Used by | What it does |
|---|---|---|
| `POST /collections/{c}/objects/` | `share-cti`, `revoke --share-cti`, `affected --share-cti` | Sends the signed revocation as a STIX indicator ([shareRevocation](src/cti.js#L110)). BCBCTI registers it as its own TAR. |
| `GET /status/{id}/`, `GET /collections/{c}/manifest/` | the same | Waits until the manifest carries the indicator's TAR id (`x_bcbcti_registry_tar_id`). |
| `GET /collections/{c}/objects/`, `GET /collections/{c}/manifest/` | `cti-feed` | Reads every indicator, then checks its TAR on-chain and the publisher's signed revocation behind it ([readFeed](src/cti.js#L186)). |

The same calls run against Etherlink Shadownet with no code change ([docs/shadownet](docs/shadownet/README.md)).

## Publisher identity

Anchoring proves that a record was not changed. It does not prove who wrote it: anyone who can call the Registry API could register a backdoored file as "Demo Software LLC". ReleaseProof therefore binds every record to the publisher's own domain, the same way `security.txt` or DKIM do:

1. The publisher creates a signing key once: `releaseproof keygen --publisher "Demo Software LLC" --domain demo-software.example`. This writes a private key file (kept secret, for example as a CI secret) and `releaseproof.json` with the public key.
2. The publisher puts `releaseproof.json` on its website at `https://demo-software.example/.well-known/releaseproof.json`.
3. Every record version carries `publisherDomain` and an ES256 signature (ECDSA P-256 over the JCS form of the record). The signature is part of the TAR data, so the blockchain anchors it too.
4. The verifier fetches the key file from the domain named in the record and checks that the signing key is listed there, the signature matches, and the domain belongs to the publisher name in the record. If not: **UNTRUSTED PUBLISHER**.

A client that knows its vendor can also pin the domain: `releaseproof verify app.zip --expect demo-software.example`. Then a release signed by any other domain is rejected, even a validly signed one. When several records share a file's SHA-256, the verifier judges each one and a signed revocation always wins, so a second record cannot hide it.

**Revocations on the publisher's domain.** `revoke` (and `affected --revoke`) also lists the release in the publisher's `releaseproof.json`: `"revoked": [{ "sha256": …, "reason": …, "revokedAt": … }]`. Once the publisher publishes the file again, the release stays revoked even if someone with access to the Registry's storage deletes its record and registers the signed, active version again: the verifier reads the list from the publisher's own domain.

### Two-person release

A signature proves who signed, not that the build is clean: if an attacker takes over the build pipeline, the pipeline signs the backdoored build too. A publisher can therefore require two signatures on every release, made with two different keys by two different people or systems:

1. The release manager creates an approver key: `releaseproof keygen --publisher "Demo Software LLC" --domain demo-software.example --role approver`. This adds the key to `releaseproof.json` with `"role": "approver"` and sets `"policy": {"approval": "required"}`. Only the domain owner can publish that file, so only the publisher can turn the rule on or off.
2. The pipeline registers and signs the build as before (CLI or GitHub Action).
3. The release manager tests the file and approves exactly that file: `releaseproof approve app-1.0.0.zip --key keys/demo-software.example.approver.key.json`. ReleaseProof checks the record against the chain and the build signature, then adds the approval as a new TAR version, anchored on-chain.
4. Until then, `verify` answers **UNTRUSTED PUBLISHER** ("a build pipeline alone cannot publish a release") and the install gate refuses the file.

The approval signs the same content as the build signature. It does not count when it is copied from another release, made with the build key, made with a key the domain does not list as an approver, or when the record changed after it was approved. A revocation needs no approval: withdrawing a release never waits for a second person.

In the local demo, `localhost:4001` (Demo Software LLC) and `localhost:4002` (Example IT LLC) stand in for the publishers' websites, and `localhost:4003` (Ledger Systems LLC) for a publisher with two-person release. `npm run web` serves them, and their keys are created in `demo/keys/` on first run.

Records are always sent canonicalized (RFC 8785 key order), so `SHA-256(JCS(payload))` equals the Registry checksum.

## Sharing revocations as threat intelligence: Compellio BCBCTI

A revocation only protects clients who verify before they install. Security teams (SOC, CERT, MSSP) also need to block a revoked build on machines that already have it. ReleaseProof therefore shares every signed revocation as cyber threat intelligence through **Compellio BCBCTI**, a TAXII 2.1 server that registers each STIX object it receives as a TAR on the same Registry API.

```
 Publisher ──revoke --share-cti──► BCBCTI (TAXII 2.1) ──► Registry API ──► TAR (stixBundle) on-chain
                                       │
 Security team ◄──cti-feed────────────┘  each indicator checked against its TAR, the chain and the
   (blocklist of SHA-256 values)          publisher's signed revocation before it is accepted
```

* **Share.** `releaseproof revoke <file> --key … --reason … --share-cti` (or `releaseproof share-cti <file>` for a release that is already revoked) runs the full verifier first and refuses unless the verdict is REVOKED. It then submits a STIX 2.1 `indicator` with the pattern `[file:hashes.'SHA-256' = '…']`, the reason, and an external reference to the release's TAR. It waits until BCBCTI reports the registration and prints the indicator's own TAR id. The same revocation is never shared twice.
* **Read.** `releaseproof cti-feed --blocklist blocklist.txt` reads every indicator in the collection and checks each one:
  1. the collection manifest names its TAR (`x_bcbcti_registry_tar_id`, `x_bcbcti_registry_version_id`),
  2. the TAR's STIX bundle holds the SHA-256 of this exact object (`SHA-256(JCS(object))`, as BCBCTI computes it),
  3. the TAR data equals the checksum stored on-chain, on the chain named in the TAR id,
  4. for a ReleaseProof indicator, the Registry holds a publisher-signed revocation of that file in the TAR the indicator names.
* **Verdicts.** **CONFIRMED** (all four pass): the SHA-256 goes into the blocklist, one value per line, ready for an EDR, a firewall or a SIEM. **UNCONFIRMED**: anchored, but no signed revocation backs it. **NOT ANCHORED**: the object or its TAR does not match the chain. Other intelligence in the collection is listed as **ANCHORED** and left out of the blocklist.

BCBCTI has no authentication, so anyone who can reach it can submit an indicator. Anchoring proves the object was not changed after it was registered. The publisher's signature proves the claim is true. A forged "revoked" indicator against a genuine release is therefore UNCONFIRMED and never blocks it.

## When a vulnerability is published: which releases ship it?

The first question in every incident like Log4Shell is "which of our releases contain this component, and which clients have them?". ReleaseProof answers it from the SBOMs it anchored, and revokes the affected releases in one run:

```bash
node src/cli.js affected "log4j-core@<2.17.1" sboms/          # report only (exit 2 while an affected release is still active,
                                                              # 3 if an SBOM is not the anchored one, 0 when all are clean)
node src/cli.js affected "log4j-core@>=2.0-beta9,<2.15.0" sboms/ --revoke --key keys/my-company.example.key.json \
  --reason "CVE-2021-44228 (Log4Shell), upgrade to 2.5.1" --share-cti
```

* **Only anchored SBOMs count.** Each SBOM file (CycloneDX or SPDX JSON) is verified like any other file: its SHA-256 must be the one anchored in a release record that the publisher signed. An edited SBOM can neither hide a component nor invent one: it is listed as skipped.
* **Matching.** By name, `group:name` (Maven) or the name in the purl, nested components included, with an exact version or a range (`<`, `<=`, `>`, `>=`, several joined by commas; `2.0-beta9` sorts before `2.0`).
* **Revoking.** `--revoke` signs a revocation for every affected release of the key's own domain that is still active (releases of other publishers are listed and left to them), each anchored as a new TAR version. A revocation needs no approval, also for publishers with two-person release. `--share-cti` then shares each one through BCBCTI, so security teams can block the affected builds on machines that already run them.

## Run it

Requirements: **Docker Desktop** and **Node.js 20+**. There are no npm dependencies.

```bash
# 1. Start the Compellio Registry API, a local chain, a block explorer and BCBCTI
npm run registry:up
#    Registry API + Swagger: http://localhost:6060/swagger
#    Local chain (Anvil):    http://localhost:8545
#    Explorer (Otterscan):   http://localhost:5100
#    BCBCTI (TAXII 2.1):     http://localhost:8080/api

# 2. Create the publisher key once, publish keys/releaseproof.json at
#    https://my-company.example/.well-known/releaseproof.json, then register a release
node src/cli.js keygen --publisher "My Company" --domain my-company.example
node src/cli.js register path/to/app-1.0.0.zip --key keys/my-company.example.key.json --product MyApp --version 1.0.0   --sbom path/to/app-1.0.0.cdx.json      # optional: CycloneDX or SPDX JSON

#    Optional, two-person release: an approver key (publish the updated releaseproof.json again),
#    then every release counts only after the release manager approves the file they tested
node src/cli.js keygen  --publisher "My Company" --domain my-company.example --role approver
node src/cli.js approve path/to/app-1.0.0.zip --key keys/my-company.example.approver.key.json

# 3. Verify a file or its SBOM (exit code 0 = verified)
node src/cli.js verify path/to/app-1.0.0.zip
node src/cli.js verify path/to/app-1.0.0.cdx.json

# 4. Revoke it and share the revocation through BCBCTI, and see its history
node src/cli.js revoke  path/to/app-1.0.0.zip --key keys/my-company.example.key.json --reason "CVE-2026-0001, upgrade to 1.0.1" --share-cti
node src/cli.js history path/to/app-1.0.0.zip

# 5. As a security team: read the feed, keep the confirmed revocations as a blocklist
node src/cli.js cti-feed --blocklist blocklist.txt

# 6. A vulnerability is published: which releases ship the component? (--revoke revokes them in one run)
node src/cli.js affected "log4j-core@<2.17.1" path/to/sboms/

# 7. Verify page: drag a file in, or open /?sha256=<hash>&name=<file>
npm run web        # http://localhost:3000 (also serves the demo publishers' key files)
```

### Full demo (the five scenarios)

```bash
npm run demo                       # press Enter between steps
node demo/run-demo.js --no-pause   # all at once
node demo/run-demo.js --reset      # start from an empty local chain first
```

To try the verify page with ready-made files, `npm run seed` (or `node demo/seed.js --reset` for an empty chain first) registers six demo releases and writes them with their SBOMs to `demo/files/`: an original, a revoked one, its fixed successor, an attacker's build, and two releases of a publisher with two-person release (one approved, one pushed by the pipeline alone). It also shares the revocation through BCBCTI, so `node src/cli.js cti-feed` shows a confirmed indicator. Drag them onto http://localhost:3000.

Step 4 plays an attacker who registers a backdoored build as "Demo Software LLC" with a key of their own. Step 6 plays the insider: it edits the Registry's JSON storage inside the container to turn a revoked release back into an active one. The record is restored at the end.

### Tests

```bash
npm test          # unit tests, plus an end-to-end test when the Registry is running
npm run attacks   # the 19 attacks of the threat model, each with PASS or FAIL from the tests that stage it
```

`test/verify.test.js` runs every verdict and attack from the [threat model](docs/threat-model.md), including two-person release, against an in-memory Registry and a stand-in chain, with no Docker. `test/cti.test.js` does the same for sharing and reading revocations, with a stand-in BCBCTI (forged, edited and unanchored indicators, pagination). `test/affected.test.js` covers finding and revoking the releases that ship a component (version ranges, nested and SPDX components, edited or unsigned SBOMs). `test/core.test.js` runs the end-to-end flow against the real Registry API, chain and BCBCTI. GitHub Actions runs them on every push, registers a two-person release that the install gate refuses until it is approved, revokes a release, shares it through BCBCTI, builds the blocklist and checks that the install gate refuses the revoked file.

### In the release pipeline: GitHub Action

Publishers sign and register every release from CI. The signing key from `keygen` goes into a repository secret.

```yaml
- uses: bujari09/releaseproof@v1
  with:
    file: dist/payroll-2.6.0.zip
    sbom: dist/payroll-2.6.0.cdx.json        # optional, CycloneDX or SPDX JSON
    product: PayrollApp
    version: 2.6.0
    key: ${{ secrets.RELEASEPROOF_KEY }}
    api: https://registry.example/api/v1/TAR  # the publisher's Registry API
    rpc: https://node.example                 # RPC of the chain it anchors on
```

The action outputs `tar-id` and `sha256` and adds the registration to the job summary. This repository's own CI uses it on every push ([ci.yml](.github/workflows/ci.yml), job `action-and-install-gate`).

### On the client: verify before install

The install gate runs the install command only when the verdict is VERIFIED. Otherwise nothing is installed and it exits with the verify code.

```bash
install-gate/verify-install.sh --expect payroll-vendor.example payroll-2.6.0.zip -- unzip -o payroll-2.6.0.zip -d /opt/payroll
```

```powershell
.\install-gate\Verify-Install.ps1 -File .\payroll-2.6.0.zip -Expect payroll-vendor.example -Install { Expand-Archive $args[0] C:\Apps\Payroll -Force }
```

`--expect` pins the publisher domain from the vendor contract, so a release signed by anyone else is refused.

### Verify exit codes

`0` verified · `2` revoked · `3` modified or unknown file · `4` tampered record · `5` untrusted publisher · `1` error. A CI pipeline or an installer can use them to block an unverified file.

### Configuration

| Variable | Default |
|---|---|
| `RP_API` | `http://127.0.0.1:6060/api/v1/TAR` |
| `RP_RPC` | `http://127.0.0.1:8545` |
| `RP_EXPLORER` | `http://localhost:5100` |
| `RP_KEY` | publisher signing key file, instead of `--key` |
| `RP_TAXII` | `http://127.0.0.1:8080/api` (BCBCTI) |

For Etherlink Shadownet (public testnet), [registry/docker-compose.shadownet.yml](registry/docker-compose.shadownet.yml) starts the same Registry API and BCBCTI on ports 6061 and 8081. It reads the wallet key from an env file outside the repository:

```bash
# shadownet-wallet.env, outside the repository: SHADOWNET_PRIVATE_KEY=0x...  (a new wallet with faucet funds only)
docker compose -f registry/docker-compose.shadownet.yml --env-file ../shadownet-wallet.env up -d
export RP_API=http://127.0.0.1:6061/api/v1/TAR RP_RPC=https://node.shadownet.etherlink.com \
       RP_TAXII=http://127.0.0.1:8081/api RP_EXPLORER=https://shadownet.explorer.etherlink.com
npm run seed      # or any CLI command
```

The key in `registry/docker-compose.yml` is a public Anvil test key: use it only on the local chain. The run of 11 December 2026 is in [docs/shadownet](docs/shadownet/README.md).

### Cost per release

Measured on the local chain from the transaction receipts (`eth_getTransactionReceipt`, `gasUsed`) while running `register`, `approve` and `revoke`:

| Operation | What the Registry does on-chain | Gas | Transaction data |
|---|---|---|---|
| `register` | deploys the release's TAR contract | 1,451,340 | 8,882 bytes |
| `approve`, `revoke` | adds a version (checksum) to that contract | 100,020 | 36 bytes |

`node demo/measure-gas.js` reads the same receipts from the local chain after `npm run seed` or `npm run demo`.

With [Etherlink's published fees](https://docs.etherlink.com/network/fees) (execution at the 1 gwei minimum base fee, plus an inclusion fee of 0.000004 XTZ × (150 + data bytes)), that is about **0.038 XTZ per release** and **0.0008 XTZ per approval or revocation**: under one US cent at about $0.21 per XTZ (December 2026). A product line with a weekly release and its approval costs about 2 XTZ a year on-chain.

On Etherlink Shadownet the fees paid were 0.0376 XTZ per release and 0.00084 XTZ per approval or revocation ([docs/shadownet](docs/shadownet/README.md#cost-measured-on-shadownet)).

## Project layout

```
src/core.js          Registry client, JCS, on-chain checks, publisher signatures, register / verify / revoke (Node and browser)
src/cti.js           Revocations as STIX 2.1 indicators through BCBCTI (TAXII 2.1), feed checks
src/sbom.js          Which releases ship a component: SBOM matching against anchored hashes, revoking them in one run
src/cli.js           Command-line tool
web/                 Verify page (index.html, app.js)
server.js            Static server for the verify page
demo/run-demo.js     Scripted demo of the five scenarios
demo/seed.js         Demo releases for the verify page
demo/publishers.js   Local stand-ins for the publishers' websites (key files)
demo/measure-gas.js  Gas and transaction size of every Registry transaction on the local chain
demo/check-shadownet.js  Checks the records registered on Etherlink Shadownet against the public chain
EVALUATING.md        Every claim of the PoC report (docs/ReleaseProof_PoC_Report.pdf), with the command that shows it
action.yml           GitHub Action: sign and register a release from CI
install-gate/        Verify before install (bash and PowerShell)
test/                Unit, verifier and end-to-end tests
docs/                Threat model, screenshots, the Shadownet run (docs/shadownet)
registry/            docker-compose.yml from compellio/DCAP.Web and compellio/bcbcti (Registry API v0.0.9, BCBCTI v1.0.0-rc.3, Anvil, Otterscan),
                     docker-compose.shadownet.yml for Etherlink Shadownet
```

## Limits of this proof of concept

The [threat model](docs/threat-model.md) lists each attack and the check that catches it. `npm run attacks` runs the tests and prints the result for each attack.

* The demo runs on a local chain, and has also run on Etherlink Shadownet with no code change ([docs/shadownet](docs/shadownet/README.md)). Mainnet would need a funded wallet and a hosted Registry. On a public chain, DCAP.Web v0.0.9 sometimes reads the deployment receipt before the block is confirmed and answers HTTP 500. Running the command again registers the release.
* Publisher identity rests on the publisher's domain (HTTPS). A key leak needs key rotation: the publisher lists a new key and removes the old one from `releaseproof.json`. Records signed with a removed key then show as untrusted, so a pilot would add a key history with validity dates.
* Anyone with Registry access can still add records. They cannot make them trusted, but a pilot would also restrict who may write to the Registry.
* The Registry API does not support parallel registrations, so the CLI registers one release at a time.

## License

MIT
