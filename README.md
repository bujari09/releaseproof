# ReleaseProof

**Tamper-evident software releases on the Compellio Registry API.**
BlockJump Open Innovation Challenges 2026 · Challenge 3 · Cybersecurity

A client who downloads a software release cannot easily tell whether the file is the one the publisher built. A checksum on the download page does not help when an attacker can change both the file and the page. ReleaseProof registers every release as a **TAR** (Tokenised Asset Record) on the Compellio Registry API, so its SHA-256 is anchored in a smart contract that nobody can quietly change.

| Scenario | What ReleaseProof shows |
|---|---|
| Original download | ✔ **VERIFIED** |
| File changed by even one byte | ✘ **MODIFIED FILE** |
| Publisher revoked the release | ⛔ **REVOKED**, with the reason |
| Someone edits the Registry database (for example to hide a revocation) | ✘ **TAMPERED RECORD**, because the record no longer matches the on-chain checksum |

## How it uses the Registry API

```
 Publisher ──register──►  Registry API  ──anchoring──►  smart contract per release
  (CLI)                   (TAR JSON,                      (checksum of every version)
                           off-chain)
 Client ───verify─────►  find by SHA-256 ─► compare with chain ─► verdict
  (CLI or web page)
```

* **Profile.** On first use ReleaseProof registers the root asset schema and a `SoftwareRelease` **TAR Profile**. Every release record points to that profile in its `@context`.
* **Register.** `POST /api/v1/TAR` with the release record: product, version, file name, SHA-256, size, publisher, commit, `status: active`.
* **Find.** `POST /api/v1/TAR/find` with `{"data.sha256": …}`. The client needs only the file, not the TAR id.
* **Revoke.** `PUT /api/v1/TAR/{id}` creates **version 2** with `status: revoked`. Version 1 stays readable (`GET /api/v1/TAR/version/{id}:1`).
* **Verify against the chain.** The client does not trust the Registry's answer alone. It computes `SHA-256(JCS(record))`, reads `getChecksum(version)` and `totalVersions()` from the TAR's smart contract over JSON-RPC, and checks that:
  1. the chain id matches the TAR id,
  2. the record hashes to the checksum the Registry reports,
  3. that hash equals the checksum stored on-chain,
  4. the Registry shows the newest version, so a revocation cannot be hidden by serving an older one.

Records are always sent canonicalized (RFC 8785 key order), so `SHA-256(JCS(payload))` equals the Registry checksum.

## Run it

Requirements: **Docker Desktop** and **Node.js 20+**. There are no npm dependencies.

```bash
# 1. Start the Compellio Registry API, a local chain and a block explorer
npm run registry:up
#    Registry API + Swagger: http://localhost:6060/swagger
#    Local chain (Anvil):    http://localhost:8545
#    Explorer (Otterscan):   http://localhost:5100

# 2. Register a release
node src/cli.js register path/to/app-1.0.0.zip --product MyApp --version 1.0.0 --publisher "My Company"

# 3. Verify a file (exit code 0 = verified)
node src/cli.js verify path/to/app-1.0.0.zip

# 4. Revoke it, and see its history
node src/cli.js revoke  path/to/app-1.0.0.zip --reason "CVE-2026-0001, upgrade to 1.0.1"
node src/cli.js history path/to/app-1.0.0.zip

# 5. Verify page: drag a file in, or open /?sha256=<hash>&name=<file>
npm run web        # http://localhost:3000
```

### Full demo (the four scenarios)

```bash
npm run demo                       # press Enter between steps
node demo/run-demo.js --no-pause   # all at once
node demo/run-demo.js --reset      # start from an empty local chain first
```

Step 5 of the demo plays the insider: it edits the Registry's JSON storage inside the container to turn a revoked release back into an active one. The record is restored at the end.

### Tests

```bash
npm test     # unit tests, plus an end-to-end test when the Registry is running
```

### Verify exit codes

`0` verified · `2` revoked · `3` modified or unknown file · `4` tampered record · `1` error. A CI pipeline or an installer can use them to block an unverified file.

### Configuration

| Variable | Default |
|---|---|
| `RP_API` | `http://localhost:6060/api/v1/TAR` |
| `RP_RPC` | `http://localhost:8545` |
| `RP_EXPLORER` | `http://localhost:5100` |

To use a public testnet such as Etherlink Shadownet, change `DCAP__PrivateKey`, `DCAP__BlockchainUrl` and `DCAP__BlockchainId` in `registry/docker-compose.yml`, and set `RP_RPC` to the same RPC URL. Use a new wallet with only faucet funds, and keep its key out of Git (use an environment variable or an ignored `.env` file). The key in the compose file is a public Anvil test key: use it only on the local chain.

## Project layout

```
src/core.js          Registry client, JCS, on-chain checks, register / verify / revoke (Node and browser)
src/cli.js           Command-line tool
web/                 Verify page (index.html, app.js)
server.js            Static server for the verify page
demo/run-demo.js     Scripted demo of the four scenarios
test/                Unit and end-to-end tests
registry/            docker-compose.yml from compellio/DCAP.Web (Registry API v0.0.9+, Anvil, Otterscan)
```

## Limits of this proof of concept

* It runs on a local chain. Moving to a testnet or mainnet is a configuration change (see above).
* Whoever controls the Registry wallet can register releases. A pilot would add publisher identity, for example a TAR Profile per organisation with its public key.
* The Registry API does not support parallel registrations, so the CLI registers one release at a time.

## License

MIT
