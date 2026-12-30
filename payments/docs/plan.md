# Development plan

Each phase ends when its exit test passes. No dates are promised.

| Phase | Work | Done when |
|---|---|---|
| **0. Concept** (now) | Designs, parser, validator, workflow, audit log, synthetic samples | Tests pass and the demo runs offline |
| **1. ISO-Compact 0.1** | Complete the pacs.008 and pacs.009 fields, broaden checks, settle the name and schema questions, publish a preview package | Every sample passes the official XSDs, and each check has a passing and a failing test |
| **2. MT to MX** | Review the mapping tables with a payments practitioner, build a converter | Every synthetic MT converts, or the report states what was lost |
| **3. WireAgent alpha** | Real model, document retrieval, reviewer screen, write-once log storage | On a labelled synthetic set: no release recommended for a case that should be stopped, and error rates published |
| **4. Outside review** | Feedback from community banks and fintechs, security review, operations guide | Two outside reviewers have run it on their own synthetic cases, and serious findings are closed |

Before Fedwire's November 22, 2027 release, re-check the address rules and message versions against the Fed's final implementation guide.

## Ground rules

- Built on personal time. No employer code, data or documents.
- Public specifications and synthetic data only.
- WireAgent is not offered for live payments.
