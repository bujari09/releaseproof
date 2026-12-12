# ReleaseProof: plan to adoption

This is the long version of section 2 of the [PoC report](ReleaseProof_PoC_Report.pdf). The targets below are goals we will test in the pilot. They are not a forecast.

## 1. Who uses it, who pays

| Role | Who | What they get |
|---|---|---|
| **Buyer** | CTO or head of engineering of a software publisher: IT outsourcing companies, vendors of on-premise software, plugins and agents, firmware and IoT makers | Evidence for audits and NIS2 or CRA questionnaires; one command in the release pipeline; revoke once and every client sees it |
| **User** | The client's IT and security teams | Verify a file before installing it, for free: CLI, verify page, install gate, CTI feed |
| **Influencer** | The client's security reviewers and auditors | An independent check that needs only the file and a public chain RPC |

The publisher pays, because the record is its trust signal and its compliance evidence. Verification stays free, so clients can adopt it without any friction.

**A qualified publisher** meets at least two of these:

1. It ships software that clients install themselves, such as plugins, on-premise apps, agents or firmware. Software it hosts itself needs ReleaseProof much less.
2. It sells to EU or Swiss clients, or to institutions whose contracts ask for security and documentation.
3. It already builds releases in a CI pipeline (GitHub Actions or similar).
4. It answers security questionnaires, or is preparing for the Cyber Resilience Act.

## 2. Why now

- **Cyber Resilience Act** (Regulation (EU) 2024/2847). Manufacturers of products with digital elements have had to report actively exploited vulnerabilities and severe incidents since **11 September 2026**. The main obligations apply from **11 December 2027**. Annex I asks for an SBOM and for security updates that are distributed securely. ReleaseProof anchors a signed SBOM with each release and gives every client a revocation it can see.
- **NIS2** (Directive (EU) 2022/2555, Article 21). EU organisations must manage the security of their software supply chain. Suppliers outside the EU, Kosovo companies included, receive these requirements through their clients' contracts and questionnaires.
- **Attacks through release channels** are now common: SolarWinds (2020), 3CX (2023) and xz-utils (2024).

## 3. Market, bottom-up

| Step | Number | Source |
|---|---|---|
| Active ICT companies in Kosovo | ≈ 120 (220 registered) | KIESA |
| Share that serve foreign clients | 91% → ≈ 110 | KIESA |
| ICT service exports, 2024 | €347.4M, up 21% from 2023 | Institute GAP |
| Share that ship software clients install | ≈ 1 in 3 → **≈ 35 qualified publishers** | our assumption, tested in the pilot |
| Converted in the first year | 10–15% → 4–5 publishers, ≈ 2 product lines each | our assumption |

We use the most conservative count we found, KIESA's 120 active companies. A 2023 MINT/GIZ study cites more than 1,200 ICT companies from the Kosovo Agency of Statistics, under a wider definition. Kosovo is the place to start and to prove the model. The larger market is every software supplier that faces the CRA, first in the Western Balkans and then in the EU.

## 4. Long-term plan

| By | Target | How we know we reached it |
|---|---|---|
| **Q1 2027** | First pilot partner, 4–6 weeks. Product: key rotation with validity dates, write access to the Registry limited to publishers, Etherlink mainnet | Every release registered by the GitHub Action; the client verifies before each deployment; one revocation drill reaches the client's security team through BCBCTI |
| **Q2 2027** | 3 pilots with Kosovo publishers that ship to EU clients; the ReleaseProof Action listed on GitHub Marketplace | First paying product line |
| **Dec 2027** (CRA main obligations) | 10 paying product lines and 1 Own Registry customer | ≈ €4.8k ARR (10 × €240 + €2,400) |
| **2028** | Albania and North Macedonia, reached through regional ICT associations and events; self-serve EU publishers through GitHub Marketplace | 40 product lines and 3 Own Registry customers ≈ €17k ARR (40 × €240 + 3 × €2,400); share of revenue from outside Kosovo |
| **2029** | EU publishers facing the CRA, through compliance consultants and auditors who recommend tools | Partner referrals; share of new customers that come through a partner |

The numbers are deliberately small. A product line costs less than a code-signing certificate, so revenue grows with the number of publishers, not with the price. The Own Registry plan is the larger contract, for institutions and publishers that must keep the Registry in their own infrastructure.

## 5. How we reach them

| Order | Channel | Who exactly | First step | How we know it works |
|---|---|---|---|---|
| 1 | **First pilot as a reference case** | New Born Media (section 8) | Follow-up call, then a 4–6 week pilot on their WordPress plugins | A pilot report the next publishers can read: releases registered, verifications, one revocation drill |
| 2 | **Kosovo ICT association and innovation hubs** | STIKK (Kosovo ICT Association) members; Innovation Centre Kosovo events | A live demo at a member event: change one byte of a release and show the client catching it | Qualified publishers met per event; pilots that come from it |
| 3 | **Developer workshops** | Universities and tech meetups in Prishtina | A hands-on workshop on securing release pipelines (the author works as a technology trainer) | Teams that add the GitHub Action to a real repository |
| 4 | **GitHub Marketplace** | Publishers outside the region who already build with GitHub Actions | List the ReleaseProof Action (Q2 2027) | Installs of the Action; product lines that move to the paid plan |
| 5 | **Compliance partners** | Consultants and auditors who prepare EU clients for NIS2 and the CRA | Give them the free verifier and a one-page CRA checklist | Customers that come through a partner (2029 target) |

## 6. Pricing

| Plan | Price | Includes |
|---|---|---|
| Verify | Free, always | CLI, verify page, install gate, CTI feed |
| Publisher | €240 per product line per year | Unlimited releases, SBOM anchoring, GitHub Action, two-person release, revocations shared through BCBCTI, hosted Registry |
| 10+ product lines | €160 per product line per year | Same features |
| Own Registry | €2,400 per year plus chain fees | DCAP.Web and BCBCTI in the publisher's own infrastructure, with licence and support |

On-chain cost is not what drives the price. One release costs ≈ 0.038 XTZ on Etherlink, and each approval or revocation ≈ 0.0008 XTZ, both under one US cent. The measured gas figures are in the README.

## 7. Alternatives

| Option today | Where it falls short |
|---|---|
| Checksum on the download page | Same channel as the file: whoever replaces one can replace the other |
| Code signing, GPG | Proves who signed, but a compromised pipeline signs bad builds too; certificates cost money every year; no public history of revocations |
| Sigstore, in-toto | Strong, but complex and aimed at open source |

ReleaseProof ties the signature to the publisher's own domain, with no certificate to buy. It can require a second person's approval, and it keeps an append-only public history of every release and revocation, which the client checks against the chain.

## 8. Validation so far

| Date | Who | Outcome |
|---|---|---|
| 10 Dec 2026 | **New Born Media**, a Kosovo software company that builds and distributes software for clients. Interview with Valdrin Rushiti, Founder & CEO | For projects they host themselves, clients check nothing and the need is low. The need is real for software they distribute (their WordPress plugins) and for institutional and EU clients, whose contracts already ask for security and documentation. Clients hear about a vulnerability by email, only when it is serious, with no formal process. They are interested in a pilot on their WordPress plugins and offered a follow-up call |

This sets the first buyer: teams that ship software others install, and sell to institutions or into the EU.

## Sources

- Institute GAP, export of ICT services 2015–2024: https://www.institutigap.org/news/3433
- KIESA, sector of information technology: https://kiesa.rks-gov.net/page.aspx?id=2,104
- KIESA, IT sector publication (91% serve the global market): https://kiesa.rks-gov.net/desk/inc/media/BEDE5030-9831-4C90-942B-F17DC45D09CB.pdf
- STIKK, Kosovo IT Barometer 2023–2024: https://stikk.org/wp-content/uploads/2025/12/Kosovo_IT_Barometer_2023-2024.pdf
- European Commission, CRA reporting obligations from 11 September 2026: https://commission.europa.eu/news-and-media/news/safer-and-more-secure-digital-products-2026-09-11_en
- European Commission, CRA reporting: https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- Etherlink fees: https://docs.etherlink.com/network/fees
