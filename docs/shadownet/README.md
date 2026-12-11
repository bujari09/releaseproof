# ReleaseProof on Etherlink Shadownet

On 11 December 2026 the demo releases were registered on **Etherlink Shadownet**, the public testnet in Compellio's Getting Started guide (chain id 127823). The code is unchanged: the same Registry API image (DCAP.Web v0.0.9) and BCBCTI, started with [registry/docker-compose.shadownet.yml](../../registry/docker-compose.shadownet.yml), and the same CLI with `RP_API`, `RP_RPC` and `RP_TAXII` pointing at them.

## Check it from the public chain

```bash
node demo/check-shadownet.js
```

You need Node.js 20+ and internet access. You don't need Docker or the Registry. For every record in [records.json](records.json), the script recomputes the record's SHA-256 and reads `getChecksum` and `totalVersions` from its TAR contract on Shadownet. For each release it also checks the publisher's signature, using the public key files in [publishers/](publishers/). Expected output: `11 of 11 records match the checksum anchored on-chain.`

If you change any field in `records.json` (for example `"status": "revoked"` → `"active"`), that record fails: the hash no longer matches the chain, and the publisher's signature no longer matches the record.

## What was registered

| Record | TAR contract (explorer) | Transactions |
|---|---|---|
| Root asset schema | [0xceb66042…dc17f](https://shadownet.explorer.etherlink.com/address/0xceb66042951af069e0a44087b14fcce9094dc17f) | 1 deploy |
| `SoftwareRelease` profile | [0x9f208a27…176b9](https://shadownet.explorer.etherlink.com/address/0x9f208a2722256168be335b968996fa27676176b9) | 1 deploy |
| `payroll-2.5.0.zip`, Demo Software LLC, signed | [0xa0cad89a…62bb4](https://shadownet.explorer.etherlink.com/address/0xa0cad89af6030eeb1016a18bd65a55c52ce62bb4) | 1 deploy |
| `payroll-2.5.1.zip`, registered by an impersonator | [0x584e6285…2857c](https://shadownet.explorer.etherlink.com/address/0x584e62852c9bf4ff2d3bec21320c52250092857c) | 1 deploy |
| `exampleapp-1.2.0.zip`, Example IT LLC, then revoked | [0x854c30dc…10020](https://shadownet.explorer.etherlink.com/address/0x854c30dce432934acd5f654cad9935d931410020) | 1 deploy + 1 version (revocation) |
| `exampleapp-1.2.1.zip`, the fixed release | [0xbcbeba8c…54cf6](https://shadownet.explorer.etherlink.com/address/0xbcbeba8c1173ce40b2b96105dd18ed308fd54cf6) | 1 deploy |
| `ledger-3.0.0.zip`, Ledger Systems LLC, pipeline + release manager | [0xc06e66c2…88b51](https://shadownet.explorer.etherlink.com/address/0xc06e66c2a0a840312491eb3ca402c114b3e88b51) | 1 deploy + 1 version (approval) |
| `ledger-3.0.1.zip`, pipeline signature only | [0xfd18700e…961ed](https://shadownet.explorer.etherlink.com/address/0xfd18700e7bbb95572734400b45524724399961ed) | 1 deploy |
| Revocation of `exampleapp-1.2.0.zip` as a STIX indicator, registered by BCBCTI | [0x4d84f08c…3b9ba](https://shadownet.explorer.etherlink.com/address/0x4d84f08c5a80ea605a5649bbcdb339a253f3b9ba) | 1 deploy |

Every transaction comes from the Registry's testnet wallet [0x579858AE…cFcC6](https://shadownet.explorer.etherlink.com/address/0x579858AE70a3fe351904B86e9870213324DCFcC6).

## Verdicts against Shadownet

[verify-output.txt](verify-output.txt) is the CLI output of every scenario, with the Registry on Shadownet:

| File | Verdict | Exit |
|---|---|---|
| `payroll-2.5.0.zip` | ✔ VERIFIED | 0 |
| `payroll-2.5.1.zip` | ✘ UNTRUSTED PUBLISHER (signed with a key the domain does not publish) | 5 |
| `exampleapp-1.2.0.zip` | ⛔ REVOKED, with the reason (CVE-2026-0001) | 2 |
| `exampleapp-1.2.1.zip` | ✔ VERIFIED | 0 |
| `ledger-3.0.0.zip` | ✔ VERIFIED, approved by a second person | 0 |
| `ledger-3.0.1.zip` | ✘ UNTRUSTED PUBLISHER (no release manager approval) | 5 |
| `payroll-2.5.0.zip` with one byte appended | ✘ MODIFIED FILE | 3 |
| `exampleapp-1.2.0.zip` after an insider set `revoked` → `active` in the Registry storage | ✘ TAMPERED RECORD | 4 |
| `cti-feed` | ⛔ CONFIRMED indicator for `exampleapp-1.2.0.zip`, anchored on chain 127823 | |

After the insider test, the Registry file was restored, and `exampleapp-1.2.0.zip` again reads REVOKED.

## Cost, measured on Shadownet

Fees paid, as shown in the explorer:

| Operation | Fee |
|---|---|
| Register a release (deploys its TAR contract) | **0.0376 XTZ** |
| Revoke or approve (adds a version) | **0.00084 XTZ** |

These match the estimate in the PoC report and the README (0.038 and 0.0008 XTZ), which was computed from local-chain gas and Etherlink's published fees. The whole run used 0.415 XTZ of faucet funds.

## Notes

* **Publisher keys.** The demo publishers (`localhost:4001` to `4003`) are local stand-ins for the companies' websites, as in the local demo. When you run `verify` yourself, `npm run web` serves their key files. `check-shadownet.js` reads the same public keys from [publishers/](publishers/). A real publisher serves this file at `https://<its domain>/.well-known/releaseproof.json`.
* **Record data.** The chain holds the checksums. The record JSON lives in the Registry that ran on the author's machine, and `records.json` is an export of it. The check doesn't trust that export: if any of it is wrong, it does not match the chain.
* **A Registry timing issue on a public chain.** DCAP.Web v0.0.9 reads the deployment receipt a few seconds after it sends the transaction. Shadownet takes about 6 s per block, so twice the receipt was not ready yet. The contract was deployed, but the API answered HTTP 500 and stored nothing ([0x510508a7…](https://shadownet.explorer.etherlink.com/address/0x510508a7EF0d2E71b7a178b0AC0bd617D7500C44) and [0x069ba83e…](https://shadownet.explorer.etherlink.com/address/0x069ba83eb7f0d0cb2b65958ebf46a23367bb1251) are those orphan contracts). Running `seed` again registered the record, because it skips releases that are already registered. A pilot would wait for the receipt before answering, or retry a failed registration.
