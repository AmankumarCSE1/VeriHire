import assert from 'node:assert/strict';
import zlib from 'node:zlib';

import {
  sha256Hex,
  mintOfferCertificate,
  SESSION_VAULT,
  LRUCache,
  EventListenerRegistry,
  sanitizeHTML
} from './src/core/security.js';
import {
  createSeedState,
  appendLedgerEntry,
  verifyLedgerChain,
  INTEGRITY_BADGES
} from './src/core/store.js';
import {
  parseOfferDocument,
  runFivePointForensicAudit,
  detectDualOfferCollisions
} from './src/engine/forensics.js';
import {
  PASSPORT_MODES,
  PASS_TTL_MS,
  getCompensationBand,
  projectZeroKnowledgePassport,
  createRecruiterGrant,
  transitionOfferLifecycle,
  verifyOfferByHash,
  evaluateCrossOfferRiskQuery
} from './src/engine/passport.js';
import {
  computePercentile,
  computeRoleBenchmarks,
  getUniversityCommandMetrics,
  K_ANONYMITY_THRESHOLD
} from './src/engine/analytics.js';
import {
  createFraudReport,
  advanceFraudDueProcess,
  getPublicDisqualificationLedger
} from './src/engine/fraudRegistry.js';

const suites = [];
function suite(name, fn) {
  suites.push({ name, fn });
}

// 1. Cryptographic Integrity & Ledger Chain
suite('Suite 1: Cryptographic Integrity & Tamper-Evident Ledger', async () => {
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'SHA-256 must match FIPS 180-4 test vector'
  );

  const state = createSeedState(1770000000000);
  const sampleOffer = state.offers[0];
  assert.match(sampleOffer.offerHash, /^VH-[A-Z0-9]{5}$/, 'Offer hash must follow VH-XXXXX format');

  const validVerify = verifyOfferByHash(state.offers, state.companies, sampleOffer.offerHash);
  assert.equal(validVerify.found, true);
  assert.equal(validVerify.tampered, false);

  // Tamper CTC post-minting
  const tamperedCopy = state.offers.map((o) => (o.id === sampleOffer.id ? { ...o, totalCtc: 99.0 } : o));
  const tamperedVerify = verifyOfferByHash(tamperedCopy, state.companies, sampleOffer.offerHash);
  assert.equal(tamperedVerify.tampered, true, 'Post-mint field alteration must trigger tamper alert');

  // Verify hash-chained ledger and tamper sensitivity
  const intact = verifyLedgerChain(state.ledger);
  assert.equal(intact.valid, true);
  assert.ok(intact.checkedCount >= 5);

  const ledgerClone = state.ledger.map((e) => ({ ...e }));
  ledgerClone[1].summary = 'Altered history';
  const broken = verifyLedgerChain(ledgerClone);
  assert.equal(broken.valid, false);
  assert.equal(broken.brokenAtSeq, 2);
});

// 2. Forensic Audit — Arithmetic Integrity
suite('Suite 2: Forensic Audit — Arithmetic Integrity', async () => {
  const state = createSeedState();
  const cleanRes = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'offers@zetacore.in',
      designation: 'SDE-1',
      fixedPay: 14.0,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16.0,
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: 'Standard probation and mutual notice.'
    },
    state
  );
  assert.equal(cleanRes.checks[0].status, 'PASS');
  assert.equal(cleanRes.badge, INTEGRITY_BADGES.VERIFIED);

  const mismatchRes = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'offers@zetacore.in',
      designation: 'SDE-1',
      fixedPay: 12.0,
      variablePay: 2.0,
      retirals: 0.5,
      totalCtc: 21.0,
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: 'Standard terms'
    },
    state
  );
  assert.equal(mismatchRes.checks[0].status, 'FAIL');
  assert.match(mismatchRes.checks[0].detail, /Sum mismatch/);
  assert.equal(mismatchRes.badge, INTEGRITY_BADGES.FORGERY);

  const zeroRes = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'offers@zetacore.in',
      designation: 'SDE-1',
      fixedPay: 0,
      variablePay: 0,
      retirals: 0,
      totalCtc: 0
    },
    state
  );
  assert.equal(zeroRes.checks[0].status, 'FAIL');
});

// 3. Forensic Audit — Domain Impersonation & Fraud Cross-Check
suite('Suite 3: Forensic Audit — Domain Impersonation & Typosquatting', async () => {
  const state = createSeedState();

  const gmailAudit = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'zetacore.recruit@gmail.com',
      designation: 'SDE-1',
      fixedPay: 14,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16
    },
    state
  );
  assert.equal(gmailAudit.checks[1].status, 'FAIL');
  assert.match(gmailAudit.checks[1].detail, /@gmail\.com/);

  const typosquatAudit = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'hr@zetac0re.in',
      designation: 'SDE-1',
      fixedPay: 14,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16
    },
    state
  );
  assert.equal(typosquatAudit.checks[1].status, 'FAIL');
  assert.match(typosquatAudit.checks[1].detail, /typosquatted|does not match/i);

  const blacklistedAudit = runFivePointForensicAudit(
    {
      company: 'NovaPay Talent Onboarding',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'novapay-onboarding@consultant.com',
      designation: 'SDE-1',
      fixedPay: 14,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16
    },
    state
  );
  assert.equal(blacklistedAudit.checks[1].status, 'FAIL');
  assert.match(blacklistedAudit.checks[1].detail, /Blacklisted Fraud Actor/);
});

// 4. Forensic Audit — Statutory Clauses, Entity Validation & Statistical Outlier
suite('Suite 4: Forensic Audit — Statutory Clauses, CIN & Salary Outlier', async () => {
  const state = createSeedState();
  const res = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'INVALID-CIN-123',
      issuerEmail: 'offers@zetacore.in',
      designation: 'Product Analyst',
      fixedPay: 45.0,
      variablePay: 8.0,
      retirals: 2.0,
      totalCtc: 55.0,
      probationMonths: 12,
      noticeDays: 150,
      bondMonths: 24,
      clauseText: 'Candidate must pay ₹25,000 security deposit and surrender original degree certificates.'
    },
    state
  );

  assert.equal(res.checks[2].status, 'FAIL', 'Coercive bond + fee + degree retention must FAIL statutory check');
  assert.equal(res.checks[3].status, 'FAIL', 'Malformed CIN must FAIL entity check');
  assert.equal(res.checks[4].status, 'FAIL', '55 LPA for Product Analyst must FAIL outlier check');
  assert.equal(res.badge, INTEGRITY_BADGES.FORGERY);

  // Verify Lapsed badge on clean expired offer
  const lapsedRes = runFivePointForensicAudit(
    {
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'offers@zetacore.in',
      designation: 'SDE-1',
      fixedPay: 14,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16,
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      lifecycleStatus: 'Issued',
      expiresAt: '2025-01-01'
    },
    { ...state, nowMs: Date.parse('2026-06-01') }
  );
  assert.equal(lapsedRes.badge, INTEGRITY_BADGES.LAPSED);
});

// 5. Dual-Offer Collision Radar
suite('Suite 5: Dual-Offer Collision Radar', async () => {
  const state = createSeedState();
  const collisions = detectDualOfferCollisions(state.offers, state.candidates);
  assert.equal(collisions.length, 1);
  assert.equal(collisions[0].candidateId, 'CAND-101');
  assert.equal(collisions[0].severity, 'CRITICAL');
  assert.equal(collisions[0].conflictingOffers.length, 2);
  assert.ok(collisions[0].minDateGapDays <= 30);

  // Resolve collision by withdrawing one offer
  transitionOfferLifecycle(state.offers[1], 'Withdrawn', {
    actor: 'CAND-101',
    note: 'Resolved overlap'
  });
  const afterResolve = detectDualOfferCollisions(state.offers, state.candidates);
  assert.equal(afterResolve.length, 0, 'Withdrawing conflicting offer must clear CRITICAL collision');
});

// 6. Zero-Knowledge Compensation Passport Masking
suite('Suite 6: Zero-Knowledge Compensation Passport Masking', async () => {
  const nowMs = 1770000000000;
  const state = createSeedState(nowMs);
  const cand101 = state.candidates.find((c) => c.id === 'CAND-101');

  // Band Mode
  cand101.passportMode = PASSPORT_MODES.BAND;
  const bandProj = projectZeroKnowledgePassport(cand101, state.offers, { nowMs });
  assert.equal(bandProj.verifiedOfferExists, true);
  assert.equal(bandProj.companyDisclosed, false);
  assert.equal(bandProj.compensationDisclosed, false);
  assert.equal(bandProj.exactCtc, null);
  assert.equal(bandProj.band, getCompensationBand(18.0));

  // Anonymous Mode
  cand101.passportMode = PASSPORT_MODES.ANONYMOUS;
  const anonProj = projectZeroKnowledgePassport(cand101, state.offers, { nowMs });
  assert.equal(anonProj.verifiedOfferExists, true);
  assert.equal(anonProj.band, null);
  assert.equal(anonProj.exactCtc, null);
  assert.equal(anonProj.disclosedOffers.length, 0);

  // Explicit 48-hour Grant Mode & TTL Expiry
  cand101.passportMode = PASSPORT_MODES.EXPLICIT;
  const grantedProj = projectZeroKnowledgePassport(cand101, state.offers, {
    viewerEmployerCin: 'L72200MH2015PLC264901',
    nowMs
  });
  assert.equal(grantedProj.grantValid, true);
  assert.equal(grantedProj.companyDisclosed, true);
  assert.equal(grantedProj.exactCtc, 18.0);

  // After 49 hours, grant expires automatically
  const expiredProj = projectZeroKnowledgePassport(cand101, state.offers, {
    viewerEmployerCin: 'L72200MH2015PLC264901',
    nowMs: nowMs + PASS_TTL_MS + 3600000
  });
  assert.equal(expiredProj.grantValid, false);
  assert.equal(expiredProj.companyDisclosed, false);
});

// 7. Offer Lifecycle Controller & Audit Stamps
suite('Suite 7: Offer Lifecycle State Machine & Audit Stamps', async () => {
  const state = createSeedState();
  const offer = {
    id: 'OFR-TEST',
    lifecycleStatus: 'Issued',
    auditStamps: []
  };

  transitionOfferLifecycle(offer, 'Under Review', { actor: 'CAND-101', note: 'Reviewing' });
  transitionOfferLifecycle(offer, 'Accepted', { actor: 'CAND-101', note: 'Accepted' });
  transitionOfferLifecycle(offer, 'Joined', { actor: 'hr@zetacore.in', note: 'Joined' });
  assert.equal(offer.lifecycleStatus, 'Joined');
  assert.equal(offer.auditStamps.length, 3);

  const declinedOffer = { id: 'OFR-DEC', lifecycleStatus: 'Declined', auditStamps: [] };
  assert.throws(
    () => transitionOfferLifecycle(declinedOffer, 'Joined', { actor: 'hr@zetacore.in' }),
    /Illegal lifecycle transition/
  );

  const revokedOffer = { id: 'OFR-REV', lifecycleStatus: 'Offer Revoked', auditStamps: [] };
  assert.throws(
    () => transitionOfferLifecycle(revokedOffer, 'Accepted', { actor: 'CAND-101' }),
    /Illegal lifecycle transition/
  );
  assert.ok(state.offers.length >= 6);
});

// 8. Document Ingestion & Multi-Format Parser (.txt, .json, .pdf FlateDecode)
suite('Suite 8: Document Ingestion & Multi-Format Parser', async () => {
  const jsonDoc = JSON.stringify({
    company: 'FinPulse Technologies Ltd',
    companyCin: 'L72200MH2015PLC264901',
    issuerEmail: 'offers@finpulse.co.in',
    designation: 'Backend Engineer',
    fixedPay: 16.0,
    variablePay: 2.0,
    retirals: 0.5,
    totalCtc: 18.5
  });
  const parsedJson = await parseOfferDocument({ filename: 'offer.json', textContent: jsonDoc });
  assert.equal(parsedJson.format, 'json');
  assert.equal(parsedJson.totalCtc, 18.5);

  const rawContract = `Company: ZetaCore Systems Pvt Ltd
CIN: U72900KA2019PTC128412
Issuer: offers@zetacore.in
Designation: SDE-1
Fixed Pay: 1400000
Variable Pay: 150000
Retirals: 50000
Total CTC: 1600000
Joining Date: 2026-07-01
Terms: 6 months probation, 60 days notice`;
  const parsedTxt = await parseOfferDocument({ filename: 'contract.txt', textContent: rawContract });
  assert.equal(parsedTxt.fixedPay, 14);
  assert.equal(parsedTxt.totalCtc, 16);
  assert.equal(parsedTxt.probationMonths, 6);
  assert.equal(parsedTxt.noticeDays, 60);

  // Synthetic compressed FlateDecode PDF test using native Node zlib + Web DecompressionStream
  const pdfContent = 'BT (Company: ZetaCore Systems Pvt Ltd) Tj (Fixed Pay: 14.00 LPA) Tj (Total CTC: 16.00 LPA) Tj ET';
  const compressed = zlib.deflateSync(Buffer.from(pdfContent, 'latin1'));
  const pdfBuffer = Buffer.concat([
    Buffer.from('%PDF-1.4\n1 0 obj << /Filter /FlateDecode >>\nstream\n', 'latin1'),
    compressed,
    Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1')
  ]);
  const parsedPdf = await parseOfferDocument({ filename: 'offer.pdf', rawBytes: new Uint8Array(pdfBuffer) });
  assert.equal(parsedPdf.format, 'pdf');
  assert.equal(parsedPdf.company, 'ZetaCore Systems Pvt Ltd');
  assert.equal(parsedPdf.totalCtc, 16);
});

// 9. Consent-Gated Cross-Offer Risk Query
suite('Suite 9: Consent-Gated Cross-Offer Risk Query', async () => {
  const nowMs = 1770000000000;
  const state = createSeedState(nowMs);
  const cand101 = state.candidates.find((c) => c.id === 'CAND-101');
  const cand102 = state.candidates.find((c) => c.id === 'CAND-102');

  // Unconsented candidate (CAND-102 has no grants) must be denied
  const deniedNoGrant = evaluateCrossOfferRiskQuery({
    candidate: cand102,
    offers: state.offers,
    queryingEmployerCin: 'L72200MH2015PLC264901',
    companies: state.companies,
    nowMs
  });
  assert.equal(deniedNoGrant.authorized, false);
  assert.equal(deniedNoGrant.status, 'CONSENT_REQUIRED');

  // Wrong employer must be denied even if CAND-101 granted FinPulse
  const deniedWrongEmployer = evaluateCrossOfferRiskQuery({
    candidate: cand101,
    offers: state.offers,
    queryingEmployerCin: 'U74999DL2018PTC331209', // NexusQuant
    companies: state.companies,
    nowMs
  });
  assert.equal(deniedWrongEmployer.authorized, false);

  // Authorized FinPulse with active 48h grant sees competing accepted offers count
  const allowed = evaluateCrossOfferRiskQuery({
    candidate: cand101,
    offers: state.offers,
    queryingEmployerCin: 'L72200MH2015PLC264901',
    companies: state.companies,
    nowMs
  });
  assert.equal(allowed.authorized, true);
  assert.equal(allowed.activeAcceptedElsewhereCount, 2);
  assert.match(allowed.collisionRisk, /HIGH/);

  // Grant expires after 48h
  const expiredQuery = evaluateCrossOfferRiskQuery({
    candidate: cand101,
    offers: state.offers,
    queryingEmployerCin: 'L72200MH2015PLC264901',
    companies: state.companies,
    nowMs: nowMs + PASS_TTL_MS + 1000
  });
  assert.equal(expiredQuery.authorized, false);
});

// 10. Placement Ecosystem & k-Anonymity Privacy Guarantee
suite('Suite 10: Placement Intelligence & Data Protection Guarantee', async () => {
  const state = createSeedState();
  assert.equal(computePercentile([10, 12, 14, 16], 50), 13);

  const extra = [{ role: 'Rare Niche Role', ctc: 41.0 }];
  const benchmarks = computeRoleBenchmarks([...state.benchmarkRecords, ...extra], state.offers);
  const niche = benchmarks.find((b) => b.role === 'Rare Niche Role');
  assert.equal(niche.suppressed, true);
  assert.equal(niche.median, null, `Roles below k=${K_ANONYMITY_THRESHOLD} must suppress exact pay`);

  const cmd = getUniversityCommandMetrics(state);
  assert.ok(cmd.placementPct > 0);
  assert.ok(cmd.avgVerifiedCtc > 0);
  const serialized = JSON.stringify({ benchmarks, cmd });
  assert.equal(serialized.includes('Aarav Mehta'), false, 'Public dashboard output must contain zero PII');
  assert.equal(serialized.includes('CAND-101'), false);
});

// 11. Fraud Registry & Whistleblower Due Process
suite('Suite 11: Fraud Registry & Whistleblower Due Process', async () => {
  const rep = createFraudReport(
    {
      category: 'Upfront Fee Scam',
      subjectName: 'FakeCorp Hiring',
      subjectContact: 'pay@fakecorp-hr.xyz',
      evidenceSummary: 'Asked for ₹5,000 onboarding fee.',
      anonymousReporter: true,
      reportedBy: 'CAND-101'
    },
    4
  );
  assert.equal(rep.status, 'Reported');
  assert.ok(rep.reportedBy.startsWith('Whistleblower-Anon-'));
  assert.equal(rep.reportedBy.includes('CAND-101'), false);

  advanceFraudDueProcess(rep, 'Under Formal Inquiry', { actor: 'Ombuds', note: 'Opened review' });
  advanceFraudDueProcess(rep, 'Blacklist Confirmed', { actor: 'Panel', note: 'Fee invoice verified' });
  assert.equal(rep.status, 'Blacklist Confirmed');

  advanceFraudDueProcess(rep, 'Vindicated on Appeal', { actor: 'Appeals', note: 'Domain hijacking proven' });
  assert.equal(rep.status, 'Vindicated on Appeal');

  const ledger = getPublicDisqualificationLedger([rep], { statusFilter: 'Vindicated on Appeal' });
  assert.equal(ledger.entries.length, 1);
  assert.equal(ledger.counts.vindicated, 1);
});

// 12. Security Primitives: RAM Vault, Sanitizer (mXSS + Clobbering + Forms), LRU, ListenerRegistry
suite('Suite 12: Security Vault, Sanitizer (mXSS/Clobbering/Forms), LRU & Listeners', async () => {
  // RAM Vault isolation & JSON safety
  SESSION_VAULT.clearKey();
  assert.equal(SESSION_VAULT.hasKey(), false);
  SESSION_VAULT.setKey('AIzaSyTestEphemeralKey9876');
  assert.equal(SESSION_VAULT.hasKey(), true);
  assert.equal(JSON.stringify(SESSION_VAULT).includes('AIzaSyTest'), false, 'Vault must never serialize raw key');
  let captured = '';
  await SESSION_VAULT.withKey((k) => {
    captured = k;
  });
  assert.equal(captured, 'AIzaSyTestEphemeralKey9876');
  SESSION_VAULT.clearKey();
  assert.equal(SESSION_VAULT.hasKey(), false);

  // Sanitizer: mXSS + XSS stripping
  const mxssPayload =
    '<noscript><img src=x onerror=alert(1)></noscript><script>eval("xss")</script><a href="&#106;avascript:alert(1)" onclick="steal()">Click</a>';
  const cleanMxss = sanitizeHTML(mxssPayload);
  assert.equal(/onerror|onclick|<script|javascript:|<noscript/i.test(cleanMxss), false);

  // Sanitizer: DOM Clobbering neutralization
  const clobberPayload = '<form id="location" name="cookie"><input name="submit" value="ok"><img name="domain" src="/logo.png"></form>';
  const cleanClobber = sanitizeHTML(clobberPayload);
  assert.ok(cleanClobber.includes('id="vh-safe-location"'));
  assert.ok(cleanClobber.includes('name="vh-safe-cookie"'));
  assert.ok(cleanClobber.includes('name="vh-safe-submit"'));

  // Sanitizer: Preserve explicit form & visualization tags
  const formHtml =
    '<form id="safe-form"><select name="role"><option value="sde">SDE</option></select><canvas width="300" height="120"></canvas><input type="text" value="ok"><button type="submit">Go</button></form>';
  const cleanForm = sanitizeHTML(formHtml);
  for (const tag of ['<select', '<option', '<canvas', '<input', '<button']) {
    assert.ok(cleanForm.includes(tag), `Sanitizer must preserve ${tag}`);
  }

  // LRUCache eviction & hit rate
  const lru = new LRUCache(2);
  lru.set('a', 1).set('b', 2);
  assert.equal(lru.get('a'), 1); // 'a' becomes MRU, 'b' is LRU
  lru.set('c', 3); // evicts 'b'
  assert.equal(lru.has('b'), false);
  assert.equal(lru.get('c'), 3);
  assert.equal(lru.getStats().evictions, 1);

  // EventListenerRegistry zero-leak cleanup
  const reg = new EventListenerRegistry();
  const fakeTarget = {
    count: 0,
    addEventListener() {
      this.count += 1;
    },
    removeEventListener() {
      this.count -= 1;
    }
  };
  reg.on(fakeTarget, 'click', () => {}, false, 'view');
  reg.on(fakeTarget, 'input', () => {}, false, 'view');
  assert.equal(reg.getActiveCount('view'), 2);
  assert.equal(fakeTarget.count, 2);
  reg.cleanupScope('view');
  assert.equal(reg.getActiveCount('view'), 0);
  assert.equal(fakeTarget.count, 0, 'cleanupScope must remove all attached listeners');
});

async function run() {
  let passed = 0;
  let failed = 0;
  process.stdout.write(`Running VeriHire Test Runner (${suites.length} suites)...\n\n`);

  for (const s of suites) {
    try {
      await s.fn();
      passed += 1;
      process.stdout.write(`  [PASS] ${s.name}\n`);
    } catch (err) {
      failed += 1;
      process.stderr.write(`  [FAIL] ${s.name}\n    ${err.stack || err.message}\n`);
    }
  }

  process.stdout.write(`\nSummary: ${passed}/${suites.length} suites passed, ${failed} failed.\n`);
  if (failed > 0) {
    process.exit(1);
  }
}

run();
