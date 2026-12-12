# Evaluating ReleaseProof

This guide maps every claim in the PoC report to a command you can run and the result you should see. After setup, the whole check takes about five minutes. All commands run from the repository root, at tag `v1.0` (the submitted version).

Requirements: **Docker Desktop** and **Node.js 20+**. There are no npm dependencies, so there is no `npm install`.

## 1. Setup (about 3 minutes the first time)

```bash
git clone https://github.com/bujari09/releaseproof && cd releaseproof
git checkout v1.0

npm run registry:up   # Compellio Registry API (DCAP.Web v0.0.9), Anvil chain, Otterscan explorer, BCBCTI
npm run web           # in a second terminal: the verify page on :3000 and the demo publishers' key files on :4001-4003
npm run seed          # about 1 minute: six demo releases in demo/files/, one revocation shared through BCBCTI
```

`npm run seed` writes these files, each registered as its own TAR:

| File | Publisher | Expected verdict |
|---|---|---|
| `payroll-2.5.0.zip` (+ `.cdx.json` SBOM) | Demo Software LLC, signed | VERIFIED |
| `payroll-2.5.1.zip` | registered by an attacker as "Demo Software LLC" | UNTRUSTED PUBLISHER |
| `exampleapp-1.2.0.zip` | Example IT LLC, revoked for CVE-2026-0001 | REVOKED |
| `exampleapp-1.2.1.zip` | Example IT LLC, the fixed release | VERIFIED |
| `ledger-3.0.0.zip` | Ledger Systems LLC, pipeline signature + release manager's approval | VERIFIED |
| `ledger-3.0.1.zip` | Ledger Systems LLC, pipeline signature only (two-person release) | UNTRUSTED PUBLISHER |

The `localhost:400x` publishers stand in for the companies' websites, which serve `/.well-known/releaseproof.json` with the public keys.

## 2. The five-minute check

`verify` prints every check it ran, then one verdict. Exit codes: `0` verified · `2` revoked · `3` modified or unknown file · `4` tampered record · `5` untrusted publisher.

### Verdicts (report, section 1: "What ReleaseProof does")

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 1 | **VERIFIED**: the registered original, its record matches the blockchain | `node src/cli.js verify demo/files/payroll-2.5.0.zip` | 8 checks ✔, including *Record hash equals the checksum stored on-chain for version 1*, then `✔ VERIFIED Original release: PayrollApp 2.5.0, signed by Demo Software LLC (localhost:4001).` Exit `0`. |
| 2 | **SBOM** verified the same way as the release | `node src/cli.js verify demo/files/payroll-2.5.0.cdx.json` | `Is SBOM of PayrollApp 2.5.0`, then `✔ VERIFIED Original SBOM of PayrollApp 2.5.0 (CycloneDX 1.5, 5 components)`. Exit `0`. |
| 3 | **MODIFIED FILE**: same name, different SHA-256 | Change one byte of a copy (commands below), then `node src/cli.js verify <copy>/payroll-2.5.0.zip` | `✘ MODIFIED FILE A release named "payroll-2.5.0.zip" is registered, but this file's SHA-256 is different.` Exit `3`. |
| 4 | **UNKNOWN**: no release has this SHA-256 | `node src/cli.js verify LICENSE` | `✘ UNKNOWN FILE`. Exit `3`. |
| 5 | **UNTRUSTED PUBLISHER**: a company name typed by someone else | `node src/cli.js verify demo/files/payroll-2.5.1.zip` | The on-chain checks pass (the record is intact), but `✘ Signing key … is not published at http://localhost:4001/.well-known/releaseproof.json`, then `✘ UNTRUSTED PUBLISHER`. Exit `5`. |
| 6 | **REVOKED**, with the reason | `node src/cli.js verify demo/files/exampleapp-1.2.0.zip` | `… (version 2)`, `⚠ Status: revoked`, then `⛔ REVOKED … revoked it: Critical vulnerability CVE-2026-0001, upgrade to 1.2.1`. Exit `2`. |
| 7 | **TAMPERED RECORD**: an insider edits the Registry's storage to hide a revocation | `node demo/run-demo.js --no-pause` (step 6) | `Edited /data/<file>.json: status revoked → active`, then `✘ TAMPERED RECORD The Registry record does not match what the blockchain anchored.` Step 7 restores the file. |

Changing one byte for check 3:

```bash
# bash / Git Bash
mkdir -p /tmp/dl && cp demo/files/payroll-2.5.0.zip /tmp/dl/ && printf X >> /tmp/dl/payroll-2.5.0.zip
node src/cli.js verify /tmp/dl/payroll-2.5.0.zip
```

```powershell
# PowerShell
New-Item -ItemType Directory -Force $env:TEMP\dl | Out-Null; Copy-Item demo\files\payroll-2.5.0.zip $env:TEMP\dl\
[IO.File]::AppendAllText("$env:TEMP\dl\payroll-2.5.0.zip", "X")
node src/cli.js verify $env:TEMP\dl\payroll-2.5.0.zip
```

`node demo/run-demo.js --no-pause` also plays checks 1, 2, 3, 5 and 6 on a new release in about 15 seconds; `npm run demo` does the same with Enter between steps.

### Registry API use (report: "How it uses the Compellio Registry API")

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 8 | **TAR Profile**: every record points to the `SoftwareRelease` profile | `curl -s http://127.0.0.1:6060/api/v1/TAR/<TAR id>` with the TAR id that check 6 prints | `"data":{"@context":"urn:tar:eip155.31337:0x…"` (the profile's TAR id), followed by the release record. |
| 9 | **Find** by `data.sha256`: the client needs only the file | every `verify` above | The TAR id is printed under the file's SHA-256, found with `POST /api/v1/TAR/find`. |
| 10 | **Revoke** creates version 2; version 1 stays readable | `node src/cli.js history demo/files/exampleapp-1.2.0.zip` | `v1 active 0x…` and `v2 revoked 0x… Critical vulnerability CVE-2026-0001, upgrade to 1.2.1`: each version with its checksum. |
| 11 | Version 1 at `/TAR/version/{id}:1` | `curl -s http://127.0.0.1:6060/api/v1/TAR/version/<TAR id>:1` | `"status":"active"`, the record as it was before the revocation. |
| 12 | **Independent on-chain check**: `getChecksum(version)` and `totalVersions()` from the TAR's contract | the two `eth_call`s below, with the contract address from the TAR id (the part after `urn:tar:eip155.31337:`) | `totalVersions` returns `0x…02`. `getChecksum` at index 1 (contract versions count from 0) returns the same hash that `history` shows for v2. |
| 13 | **Explorer** | open http://localhost:5100 and search the contract address | The TAR contract and the two transactions that wrote its versions. |

```bash
C=0x...   # contract address of exampleapp-1.2.0.zip's TAR
curl -s -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"'$C'","data":"0x0644f83a"},"latest"]}'
curl -s -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"'$C'","data":"0x4c9c27570000000000000000000000000000000000000000000000000000000000000001"},"latest"]}'
```

### Publisher identity and two-person release

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 14 | A release manager's second signature is required for a two-person publisher | `node src/cli.js verify demo/files/ledger-3.0.1.zip` | `✘ localhost:4003 requires a second signature by an approver (two-person release), and this record has no valid one`, then `✘ UNTRUSTED PUBLISHER … A build pipeline alone cannot publish a release.` Exit `5`. |
| 15 | The approved release passes | `node src/cli.js verify demo/files/ledger-3.0.0.zip` | `✔ Approved by a second person: approver key …`, then `✔ VERIFIED … and approved by a second person.` Exit `0`. |
| 16 | The release manager approves exactly the tested file, as a new anchored version | `node src/cli.js approve demo/files/ledger-3.0.1.zip --key demo/keys/localhost_4003.approver.key.json`, then check 14 again | `✔ Release approved (second signature)`, `Build signed by key …`, `Approved by key …`, `(version 2)`. Check 14 now ends in `✔ VERIFIED`. Exit `0`. |
| 17 | A client can pin the vendor's domain | `node src/cli.js verify demo/files/payroll-2.5.0.zip --expect localhost:4002` | `✘ Expected publisher localhost:4002, but the record is signed by localhost:4001`, then `✘ UNTRUSTED PUBLISHER`. Exit `5`. |

### Threat intelligence through Compellio BCBCTI

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 18 | A signed revocation is shared as a STIX 2.1 indicator, registered as its own TAR | `curl -s http://127.0.0.1:8080/api/collections/default/manifest/` | One entry with `x_bcbcti_registry_tar_id` and `x_bcbcti_registry_version_id`. |
| 19 | Security teams accept an indicator only when its TAR matches the chain and a signed revocation backs it; confirmed hashes become a blocklist | `node src/cli.js cti-feed --blocklist blocklist.txt` | `⛔ CONFIRMED Revoked release: ExampleApp 1.2.0`, three ✔ checks (STIX bundle, chain id, on-chain checksum), `1 indicator, 1 confirmed revocation`. `blocklist.txt` holds the SHA-256 of `exampleapp-1.2.0.zip`. |

`node src/cli.js revoke <file> --key … --reason … --share-cti` shares a new revocation the same way; CI does it on every push (check 22).

### Status (report, section 1: "Status")

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 20 | **Verify page**: drag and drop, the file is never uploaded | open http://localhost:3000 and drop files from `demo/files/` | The same verdicts as the CLI, with every check listed. The browser computes the SHA-256 locally; open the network tab to see that only the hash is sent. A shareable link: `http://localhost:3000/?sha256=<hash>&name=<file>`. |
| 21 | **Install gate** (bash and PowerShell): installs only a VERIFIED file | `bash install-gate/verify-install.sh --expect localhost:4002 demo/files/exampleapp-1.2.0.zip -- echo INSTALLED` | `… was NOT installed (verify exit code 2).` With `exampleapp-1.2.1.zip`: `… is verified, installing.` and `INSTALLED`. PowerShell: `.\install-gate\Verify-Install.ps1 -File .\demo\files\payroll-2.5.1.zip -Expect localhost:4001 -Install { Write-Host INSTALLED }` → `NOT installed (verify exit code 5)`. |
| 22 | **GitHub Action** that signs and registers each release with its SBOM; CI on every push | [Actions](https://github.com/bujari09/releaseproof/actions/workflows/ci.yml), job `action-and-install-gate` | `uses: ./` registers a release; the install gate refuses it (exit 5) until `approve` runs, then installs it; `revoke --share-cti`, `cti-feed --blocklist`, and the gate refuses the revoked file (exit 2). |
| 23 | **67 unit and end-to-end tests** | `npm test` (about a minute with the Registry running) | `ℹ tests 67`, `ℹ pass 67`, `ℹ fail 0`. Without Docker, the end-to-end tests skip and the rest still run. |
| 24 | **Threat model** | [docs/threat-model.md](docs/threat-model.md) | 19 attacks, each with the check that catches it, and a table that names the tests for each one. `npm run attacks` runs the tests and prints one line per attack, ending with `19/19 attacks caught`; `node --test --test-name-pattern="look-alike" test/verify.test.js` runs a single one. |

### Cost per release (report, section 2: "Cost per release, measured")

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 25 | Registering a release deploys its TAR contract (1,451,340 gas, 8.9 kB); an approval or revocation adds a version (100,020 gas, 36 bytes) | `node demo/measure-gas.js` (after `seed` or `demo`) | `register: TAR contract deployed … 1,451,340 gas 8,882 bytes` and `approve / revoke: version added … 100,020 gas 36 bytes`. |

### A vulnerability is published: which releases ship it? (run these last: check 28 revokes `exampleapp-1.2.1.zip`)

| # | Report claim | Command | Expected result |
|---|---|---|---|
| 26 | The releases whose **anchored SBOM** holds a component in a version range are found | `node src/cli.js affected "fastify@<5.3" demo/files` | `4 SBOMs read, 4 of them anchored and signed by their publisher`; `⛔ AFFECTED ExampleApp 1.2.1 … fastify 5.2.1 in exampleapp-1.2.1.cdx.json, anchored in urn:tar:…`; `· REVOKED ExampleApp 1.2.0 … already revoked`. Exit `2` (an affected release is still active). With `"pg@<9"`: PayrollApp 2.5.0 and LedgerApp 3.0.0, two publishers. With `"log4j-core@<2.17.1"`: `0 releases`, exit `0`. |
| 27 | An edited SBOM proves nothing | Delete `fastify` from a copy of `exampleapp-1.2.1.cdx.json` in another folder, then run check 26 on that folder | `✘ SKIPPED exampleapp-1.2.1.cdx.json: not the anchored SBOM of a signed release (TAMPERED_FILE), so it proves nothing`. Exit `3`: the run cannot vouch for a release whose SBOM is not the anchored one, so a pipeline does not read it as clean. |
| 28 | All affected releases of the publisher are revoked **in one run**, each as a signed, anchored version | `node src/cli.js affected "fastify@<5.3" demo/files --revoke --key demo/keys/localhost_4002.key.json --reason "CVE-2026-1234 in fastify, upgrade to 1.2.2"` | `⛔ REVOKED NOW ExampleApp 1.2.1: urn:tar:… (version 2), signed with key …`, `Listed demo/keys/localhost_4002.releaseproof.json → publish at http://localhost:4002/.well-known/releaseproof.json`, `0 still active, 2 revoked`, exit `0`. `verify demo/files/exampleapp-1.2.1.zip` now answers `⛔ REVOKED … CVE-2026-1234 in fastify`. With a key of another domain, the release is listed as `LEFT … published by localhost:4002` and not revoked. |

### On a public testnet (Etherlink Shadownet, 11 December 2026)

The demo also ran on Etherlink Shadownet, the public testnet: the same code, with the Registry API and BCBCTI started from `registry/docker-compose.shadownet.yml`.

| # | Claim | Command | Expected result |
|---|---|---|---|
| 29 | The demo releases, a revocation, a two-person approval and a BCBCTI indicator are anchored on Etherlink Shadownet | `node demo/check-shadownet.js` (needs no Docker and no Registry, only internet) | One line per record, each with its explorer link, then `11 of 11 records match the checksum anchored on-chain.` Exit `0`. Change `"status": "revoked"` to `"active"` in `docs/shadownet/records.json`: that record shows `✘` and the exit code is `1`. |
| 30 | Every verdict also holds against the public chain | [docs/shadownet/verify-output.txt](docs/shadownet/verify-output.txt) | VERIFIED, UNTRUSTED PUBLISHER (impersonation and missing approval), REVOKED, MODIFIED FILE, TAMPERED RECORD, and a CONFIRMED indicator in `cti-feed`. Each check reads `Blockchain is chain 127823`. |
| 31 | Cost per release | [docs/shadownet](docs/shadownet/README.md#cost-measured-on-shadownet) | Fees paid on Shadownet: 0.0376 XTZ per release and 0.00084 XTZ per approval or revocation, as estimated in the report (0.038 and 0.0008). |

## 3. If something does not start

* **Start again from an empty chain:** `node demo/seed.js --reset` (stops the containers, deletes their volumes, starts them and seeds).
* **Port 3000 is taken:** `PORT=3001 npm run web` (PowerShell: `$env:PORT=3001; npm run web`). The publishers' key files stay on :4001-4003.
* **UNTRUSTED PUBLISHER for every file:** `npm run web` is not running, so the publishers' key files cannot be fetched.
* **Configuration:** `RP_API`, `RP_RPC` and `RP_TAXII` point the CLI at another Registry, chain or BCBCTI (see the [README](README.md#configuration)).
