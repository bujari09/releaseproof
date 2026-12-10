# ReleaseProof

[![ci](https://github.com/bujari09/releaseproof/actions/workflows/ci.yml/badge.svg)](https://github.com/bujari09/releaseproof/actions/workflows/ci.yml)

**Tamper-evident software releases on the Compellio Registry API.**
BlockJump Open Innovation Challenges 2026 · Challenge 3 · Cybersecurity

**Demo video (1:50):** https://youtu.be/vtDh_6UTAkM

A client who downloads a software release cannot easily tell whether the file is the one the publisher built. A checksum on the download page does not help when an attacker can change both the file and the page. ReleaseProof registers every release as a **TAR** (Tokenised Asset Record) on the Compellio Registry API, so its SHA-256 is anchored in a smart contract that nobody can quietly change.

| Scenario | What ReleaseProof shows |
|---|---|
| Original download | ✔ **VERIFIED** |
| The release's SBOM, as the client received it | ✔ **VERIFIED** as the original SBOM of that release, or ✘ **MODIFIED FILE** |
| File changed by even one byte | ✘ **MODIFIED FILE** |
| Publisher revoked the release | ⛔ **REVOKED**, with the reason |
| Someone with Registry access registers a backdoored build under the publisher's name | ✘ **UNTRUSTED PUBLISHER**, because it is not signed with a key the publisher's domain publishes |
| Someone edits the Registry database (for example to hide a revocation) | ✘ **TAMPERED RECORD**, because the record no longer matches the on-chain checksum or the publisher's signature |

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

## Publisher identity

Anchoring proves that a record was not changed. It does not prove who wrote it: anyone who can call the Registry API could register a backdoored file as "Demo Software LLC". ReleaseProof therefore binds every record to the publisher's own domain, the same way `security.txt` or DKIM do:

1. The publisher creates a signing key once: `releaseproof keygen --publisher "Demo Software LLC" --domain demo-software.example`. This writes a private key file (kept secret, for example as a CI secret) and `releaseproof.json` with the public key.
2. The publisher puts `releaseproof.json` on its website at `https://demo-software.example/.well-known/releaseproof.json`.
3. Every record version carries `publisherDomain` and an ES256 signature (ECDSA P-256 over the JCS form of the record). The signature is part of the TAR data, so the blockchain anchors it too.
4. The verifier fetches the key file from the domain named in the record and checks that the signing key is listed there, the signature matches, and the domain belongs to the publisher name in the record. If not: **UNTRUSTED PUBLISHER**.

A client that knows its vendor can also pin the domain: `releaseproof verify app.zip --expect demo-software.example`. Then a release signed by any other domain is rejected, even a validly signed one. When several records share a file's SHA-256, the verifier judges each one and a signed revocation always wins, so a second record cannot hide it.

In the local demo, `localhost:4001` (Demo Software LLC) and `localhost:4002` (Example IT LLC) stand in for the publishers' websites. `npm run web` serves them, and their keys are created in `demo/keys/` on first run.

Records are always sent canonicalized (RFC 8785 key order), so `SHA-256(JCS(payload))` equals the Registry checksum.

## Run it

Requirements: **Docker Desktop** and **Node.js 20+**. There are no npm dependencies.

```bash
# 1. Start the Compellio Registry API, a local chain and a block explorer
npm run registry:up
#    Registry API + Swagger: http://localhost:6060/swagger
#    Local chain (Anvil):    http://localhost:8545
#    Explorer (Otterscan):   http://localhost:5100

# 2. Create the publisher key once, publish keys/releaseproof.json at
#    https://my-company.example/.well-known/releaseproof.json, then register a release
node src/cli.js keygen --publisher "My Company" --domain my-company.example
node src/cli.js register path/to/app-1.0.0.zip --key keys/my-company.example.key.json --product MyApp --version 1.0.0   --sbom path/to/app-1.0.0.cdx.json      # optional: CycloneDX or SPDX JSON

# 3. Verify a file or its SBOM (exit code 0 = verified)
node src/cli.js verify path/to/app-1.0.0.zip
node src/cli.js verify path/to/app-1.0.0.cdx.json

# 4. Revoke it, and see its history
node src/cli.js revoke  path/to/app-1.0.0.zip --key keys/my-company.example.key.json --reason "CVE-2026-0001, upgrade to 1.0.1"
node src/cli.js history path/to/app-1.0.0.zip

# 5. Verify page: drag a file in, or open /?sha256=<hash>&name=<file>
npm run web        # http://localhost:3000 (also serves the demo publishers' key files)
```

### Full demo (the five scenarios)

```bash
npm run demo                       # press Enter between steps
node demo/run-demo.js --no-pause   # all at once
node demo/run-demo.js --reset      # start from an empty local chain first
```

To try the verify page with ready-made files, `npm run seed` (or `node demo/seed.js --reset` for an empty chain first) registers four demo releases and writes them with their SBOMs to `demo/files/`: an original, a revoked one, its fixed successor and an attacker's build. Drag them onto http://localhost:3000.

Step 4 plays an attacker who registers a backdoored build as "Demo Software LLC" with a key of their own. Step 6 plays the insider: it edits the Registry's JSON storage inside the container to turn a revoked release back into an active one. The record is restored at the end.

### Tests

```bash
npm test     # unit tests, plus an end-to-end test when the Registry is running
```

`test/verify.test.js` runs every verdict and attack from the [threat model](docs/threat-model.md) against an in-memory Registry and a stand-in chain, with no Docker. `test/core.test.js` runs the end-to-end flow against the real Registry API and chain. GitHub Actions runs both on every push.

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
| `RP_API` | `http://localhost:6060/api/v1/TAR` |
| `RP_RPC` | `http://localhost:8545` |
| `RP_EXPLORER` | `http://localhost:5100` |
| `RP_KEY` | publisher signing key file, instead of `--key` |

To use a public testnet such as Etherlink Shadownet, change `DCAP__PrivateKey`, `DCAP__BlockchainUrl` and `DCAP__BlockchainId` in `registry/docker-compose.yml`, and set `RP_RPC` to the same RPC URL. Use a new wallet with only faucet funds, and keep its key out of Git (use an environment variable or an ignored `.env` file). The key in the compose file is a public Anvil test key: use it only on the local chain.

## Project layout

```
src/core.js          Registry client, JCS, on-chain checks, publisher signatures, register / verify / revoke (Node and browser)
src/cli.js           Command-line tool
web/                 Verify page (index.html, app.js)
server.js            Static server for the verify page
demo/run-demo.js     Scripted demo of the five scenarios
demo/seed.js         Demo releases for the verify page
demo/publishers.js   Local stand-ins for the publishers' websites (key files)
action.yml           GitHub Action: sign and register a release from CI
install-gate/        Verify before install (bash and PowerShell)
test/                Unit, verifier and end-to-end tests
docs/                Threat model, screenshots
registry/            docker-compose.yml from compellio/DCAP.Web (Registry API v0.0.9+, Anvil, Otterscan)
```

## Limits of this proof of concept

The [threat model](docs/threat-model.md) lists each attack and the check that catches it.

* It runs on a local chain. Moving to a testnet or mainnet is a configuration change (see above).
* Publisher identity rests on the publisher's domain (HTTPS). A key leak needs key rotation: the publisher lists a new key and removes the old one from `releaseproof.json`. Records signed with a removed key then show as untrusted, so a pilot would add a key history with validity dates.
* Anyone with Registry access can still add records. They cannot make them trusted, but a pilot would also restrict who may write to the Registry.
* The Registry API does not support parallel registrations, so the CLI registers one release at a time.

## License

MIT
