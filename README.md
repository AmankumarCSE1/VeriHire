# VeriHire — Autonomous Offer Integrity & Anti-Fraud Recruitment Portal

Built for **PromptWars x Codex Monarch | Hack2Skill 2026** — a zero-dependency, local-first ES2022 web application designed to eliminate fake employment offer letters, unconsented salary leaks, and dual-acceptance placement collisions.

## Architecture & Domain Modules

1. **Module 1: Candidate Career Vault & Compensation Passports** (`src/ui/views/vaultView.js`, `src/engine/passport.js`)
   - Candidate offer dossier with full metadata (`Company`, `Designation`, `Fixed Pay`, `Variable`, `Retirals`, `Total CTC`, `Joining Window`, `Work Location`).
   - Audited offer lifecycle state machine (`Issued`, `Under Review`, `Accepted`, `Declined`, `Withdrawn`, `Joined`, `Offer Revoked`).
   - Zero-Knowledge Compensation Passport with `Anonymous Mode`, `Band Sharing Mode`, and `Explicit Recruiter Grant` (48-hour temporary passes with instant revocation).
   - Zero-dependency `.pdf`, `.txt`, `.json`, and pasted-contract ingestion parser.

2. **Module 2: Employer Trust Portal & Verifiable Offer Registry** (`src/ui/views/employerView.js`)
   - Verified corporate identity via MCA/CIN/RoC registry and bound corporate domains.
   - Tamper-evident Offer Digital Certificate minting (`VH-XXXXX` hash + SHA-256 digest).
   - Consent-gated Cross-Offer Risk Query requiring an active 48-hour Candidate Passport Pass.
   - Hiring pipeline updates (`Joined`, `Offer Revoked`).

3. **Module 3: AI Document Forensics & Dual-Offer Collision Radar** (`src/ui/views/forensicsView.js`, `src/engine/forensics.js`)
   - 5-Point Forensic Analyzer: Arithmetic Integrity, Domain Impersonation & Typosquatting Check, Statutory Clause Verification, MCA/CIN Validation, Statistical Salary Outlier Alert.
   - Dual-Offer Collision Radar detecting overlapping joining dates and simultaneous commitments.
   - Integrity badges (`Forensically Verified ✅`, `Audit Pending 🔍`, `Suspected Forgery ❌`, `Lapsed / Expired ⏱️`) and SHA-256 hash-chained Activity Ledger.

4. **Module 4: Placement Ecosystem & Compensation Intelligence** (`src/ui/views/intelligenceView.js`, `src/engine/analytics.js`)
   - HTML5 Canvas 2D P25 / Median / P75 role salary distributions.
   - Privacy-preserving University Placement Command Center with k-anonymity suppression (`k < 3`) and zero PII exposure.

5. **Module 5: Fraud Registry & Community Whistleblower Chamber** (`src/ui/views/fraudView.js`, `src/engine/fraudRegistry.js`)
   - Evidence-backed reporting with SHA-256 sealing and whistleblower pseudonymization.
   - Multi-tier Due Process tracking (`Reported`, `Under Formal Inquiry`, `Blacklist Confirmed`, `Vindicated on Appeal`) and Public Disqualification Ledger.

## Security & Quality Engineering

- **Zero NPM Runtime Dependencies:** Pure ES2022 native modules, HTML5, CSS3.
- **Ephemeral RAM-Only Gemini Vault (`SESSION_VAULT`):** Holds optional Gemini API keys exclusively in a volatile JS closure; never persisted or serialized.
- **DOM Sanitizer:** Neutralizes mXSS and DOM Clobbering while explicitly preserving `SELECT`, `OPTION`, `CANVAS`, `INPUT`, and `BUTTON`.
- **Memory & Performance:** Bounded `LRUCache` + `EventListenerRegistry` preventing detached-DOM listener leaks.
- **Hardened Headers (`vercel.json`):** Strict CSP (`default-src 'self'`, zero `'unsafe-inline'`), HSTS, `X-Frame-Options: DENY`, `nosniff`.
- **WCAG 2.1 AA:** Roving `tabindex` keyboard tabs, `#sr-announcer` live announcements, Dark/Light Emerald Cyber-Trust theme.

## Running Locally

```bash
npm run lint    # Static security & footprint check
npm test        # 12 automated suites
npm start       # Zero-dep local HTTP server on http://127.0.0.1:4173
```
