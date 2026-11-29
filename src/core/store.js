import { sha256Hex, mintOfferCertificate, LRUCache } from './security.js';

const STORAGE_KEY = 'verihire_state_v1';

export const OFFER_LIFECYCLE_STATES = Object.freeze([
  'Issued',
  'Under Review',
  'Accepted',
  'Declined',
  'Withdrawn',
  'Joined',
  'Offer Revoked'
]);

export const INTEGRITY_BADGES = Object.freeze({
  VERIFIED: 'Forensically Verified ✅',
  PENDING: 'Audit Pending 🔍',
  FORGERY: 'Suspected Forgery ❌',
  LAPSED: 'Lapsed / Expired ⏱️'
});

/**
 * Append a hash-chained tamper-evident entry to a ledger array.
 * @param {Array<object>} ledger
 * @param {{ category: string, actor: string, subjectId: string, summary: string, timestamp?: string }} event
 */
export function appendLedgerEntry(ledger, event) {
  const prevHash = ledger.length > 0 ? ledger[ledger.length - 1].entryHash : '0'.repeat(64);
  const seq = ledger.length + 1;
  const timestamp = event.timestamp || new Date().toISOString();
  const payload = JSON.stringify({
    seq,
    timestamp,
    category: event.category,
    actor: event.actor,
    subjectId: event.subjectId,
    summary: event.summary,
    prevHash
  });
  const entryHash = sha256Hex(payload);
  const record = {
    seq,
    timestamp,
    category: event.category,
    actor: event.actor,
    subjectId: event.subjectId,
    summary: event.summary,
    prevHash,
    entryHash
  };
  ledger.push(record);
  return record;
}

/**
 * Verify every hash link in the tamper-evident activity ledger.
 * @param {Array<object>} ledger
 * @returns {{ valid: boolean, checkedCount: number, brokenAtSeq: number | null, reason: string }}
 */
export function verifyLedgerChain(ledger) {
  if (!Array.isArray(ledger) || ledger.length === 0) {
    return { valid: true, checkedCount: 0, brokenAtSeq: null, reason: 'Empty ledger.' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let idx = 0; idx < ledger.length; idx++) {
    const item = ledger[idx];
    if (item.seq !== idx + 1) {
      return { valid: false, checkedCount: idx, brokenAtSeq: item.seq, reason: `Sequence gap at #${idx + 1}` };
    }
    if (item.prevHash !== expectedPrev) {
      return { valid: false, checkedCount: idx, brokenAtSeq: item.seq, reason: `Broken prevHash link at block #${item.seq}` };
    }
    const recomputed = sha256Hex(
      JSON.stringify({
        seq: item.seq,
        timestamp: item.timestamp,
        category: item.category,
        actor: item.actor,
        subjectId: item.subjectId,
        summary: item.summary,
        prevHash: item.prevHash
      })
    );
    if (recomputed !== item.entryHash) {
      return { valid: false, checkedCount: idx, brokenAtSeq: item.seq, reason: `Tampered payload digest at block #${item.seq}` };
    }
    expectedPrev = item.entryHash;
  }
  return {
    valid: true,
    checkedCount: ledger.length,
    brokenAtSeq: null,
    reason: `All ${ledger.length} hash-chained audit blocks verified intact.`
  };
}

function buildSeedCompanyRegistry() {
  return [
    {
      cin: 'U72900KA2019PTC128412',
      name: 'ZetaCore Systems Pvt Ltd',
      roc: 'RoC Bengaluru',
      domain: 'zetacore.in',
      status: 'Active',
      verified: true,
      incorporationYear: 2019,
      industry: 'Cloud Infrastructure & FinTech'
    },
    {
      cin: 'L72200MH2015PLC264901',
      name: 'FinPulse Technologies Ltd',
      roc: 'RoC Mumbai',
      domain: 'finpulse.co.in',
      status: 'Active',
      verified: true,
      incorporationYear: 2015,
      industry: 'Digital Payments & Risk AI'
    },
    {
      cin: 'U72900TS2020PTC140882',
      name: 'AetherCloud India Pvt Ltd',
      roc: 'RoC Hyderabad',
      domain: 'aethercloud.io',
      status: 'Active',
      verified: true,
      incorporationYear: 2020,
      industry: 'Enterprise SaaS'
    },
    {
      cin: 'U74999DL2018PTC331209',
      name: 'NexusQuant Analytics Pvt Ltd',
      roc: 'RoC Delhi',
      domain: 'nexusquant.in',
      status: 'Active',
      verified: true,
      incorporationYear: 2018,
      industry: 'Quantitative Analytics'
    },
    {
      cin: 'L24230GJ2012PLC071190',
      name: 'Vanguard BioTech Ltd',
      roc: 'RoC Ahmedabad',
      domain: 'vanguardbio.in',
      status: 'Active',
      verified: true,
      incorporationYear: 2012,
      industry: 'Computational Genomics'
    }
  ];
}

function makeMintedSeedOffer(spec) {
  const { offerHash, certificateDigest } = mintOfferCertificate(spec);
  return {
    ...spec,
    offerHash,
    certificateDigest
  };
}

/**
 * Create a clean initial seed dataset for VeriHire.
 * @param {number} [referenceNowMs]
 * @returns {object}
 */
export function createSeedState(referenceNowMs = Date.now()) {
  const isoNow = new Date(referenceNowMs).toISOString();
  const future48h = new Date(referenceNowMs + 47 * 3600 * 1000).toISOString();
  const pastIssuedA = new Date(referenceNowMs - 14 * 24 * 3600 * 1000).toISOString();
  const pastIssuedB = new Date(referenceNowMs - 8 * 24 * 3600 * 1000).toISOString();
  const pastIssuedC = new Date(referenceNowMs - 3 * 24 * 3600 * 1000).toISOString();

  const companies = buildSeedCompanyRegistry();

  const candidates = [
    {
      id: 'CAND-101',
      name: 'Aarav Mehta',
      institution: 'IIT Ropar — B.Tech CSE (2026)',
      passportMode: 'BAND', // ANONYMOUS | BAND | EXPLICIT
      grants: [
        {
          grantId: 'GRANT-4801',
          employerCin: 'L72200MH2015PLC264901',
          employerName: 'FinPulse Technologies Ltd',
          recruiterEmail: 'talent-audit@finpulse.co.in',
          issuedAt: isoNow,
          expiresAt: future48h,
          revoked: false
        }
      ]
    },
    {
      id: 'CAND-102',
      name: 'Diya Nair',
      institution: 'NIT Surathkal — B.Tech IT (2026)',
      passportMode: 'ANONYMOUS',
      grants: []
    },
    {
      id: 'CAND-103',
      name: 'Rohan Kulkarni',
      institution: 'NMIMS Mumbai — MBA Tech Analytics (2026)',
      passportMode: 'EXPLICIT',
      grants: [
        {
          grantId: 'GRANT-4802',
          employerCin: 'U72900KA2019PTC128412',
          employerName: 'ZetaCore Systems Pvt Ltd',
          recruiterEmail: 'hr-compliance@zetacore.in',
          issuedAt: isoNow,
          expiresAt: future48h,
          revoked: false
        }
      ]
    },
    {
      id: 'CAND-104',
      name: 'Sneha Iyer',
      institution: 'IIIT Hyderabad — M.Tech AI (2026)',
      passportMode: 'BAND',
      grants: []
    }
  ];

  const offers = [
    makeMintedSeedOffer({
      id: 'OFR-9001',
      candidateId: 'CAND-101',
      company: 'ZetaCore Systems Pvt Ltd',
      companyCin: 'U72900KA2019PTC128412',
      issuerEmail: 'offers@zetacore.in',
      designation: 'SDE-1',
      fixedPay: 14.0,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16.0,
      joiningDate: '2026-07-06',
      joiningWindowEnd: '2026-07-20',
      location: 'Bengaluru, KA (Hybrid)',
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: 'Standard 6-month probation, 60-day mutual notice period, zero employment bond.',
      lifecycleStatus: 'Accepted',
      integrityStatus: INTEGRITY_BADGES.VERIFIED,
      issuedAt: pastIssuedA,
      acceptedAt: new Date(referenceNowMs - 11 * 24 * 3600 * 1000).toISOString(),
      expiresAt: '2026-06-30',
      nonce: 'seed-9001',
      auditStamps: [
        {
          from: null,
          to: 'Issued',
          actor: 'offers@zetacore.in',
          timestamp: pastIssuedA,
          note: 'Cryptographically minted on Employer Portal.'
        },
        {
          from: 'Issued',
          to: 'Accepted',
          actor: 'CAND-101',
          timestamp: new Date(referenceNowMs - 11 * 24 * 3600 * 1000).toISOString(),
          note: 'Candidate accepted digitally.'
        }
      ]
    }),
    makeMintedSeedOffer({
      id: 'OFR-9002',
      candidateId: 'CAND-101',
      company: 'AetherCloud India Pvt Ltd',
      companyCin: 'U72900TS2020PTC140882',
      issuerEmail: 'peopleops@aethercloud.io',
      designation: 'Backend Engineer',
      fixedPay: 15.5,
      variablePay: 2.0,
      retirals: 0.5,
      totalCtc: 18.0,
      joiningDate: '2026-07-13',
      joiningWindowEnd: '2026-07-27',
      location: 'Hyderabad, TS (On-site)',
      probationMonths: 3,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: '3-month probation, 60-day notice period, relocation assistance included.',
      lifecycleStatus: 'Accepted',
      integrityStatus: INTEGRITY_BADGES.VERIFIED,
      issuedAt: pastIssuedB,
      acceptedAt: new Date(referenceNowMs - 5 * 24 * 3600 * 1000).toISOString(),
      expiresAt: '2026-07-05',
      nonce: 'seed-9002',
      auditStamps: [
        {
          from: null,
          to: 'Issued',
          actor: 'peopleops@aethercloud.io',
          timestamp: pastIssuedB,
          note: 'Cryptographically minted via Verified Employer Registry.'
        },
        {
          from: 'Issued',
          to: 'Accepted',
          actor: 'CAND-101',
          timestamp: new Date(referenceNowMs - 5 * 24 * 3600 * 1000).toISOString(),
          note: 'Accepted by candidate (triggers Dual-Offer Collision alert).'
        }
      ]
    }),
    makeMintedSeedOffer({
      id: 'OFR-9003',
      candidateId: 'CAND-102',
      company: 'FinPulse Technologies Ltd',
      companyCin: 'L72200MH2015PLC264901',
      issuerEmail: 'campus@finpulse.co.in',
      designation: 'SDE-1',
      fixedPay: 13.0,
      variablePay: 1.4,
      retirals: 0.6,
      totalCtc: 15.0,
      joiningDate: '2026-08-03',
      joiningWindowEnd: '2026-08-17',
      location: 'Mumbai, MH (Hybrid)',
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: '6-month probation, 60-day notice period, health cover included.',
      lifecycleStatus: 'Joined',
      integrityStatus: INTEGRITY_BADGES.VERIFIED,
      issuedAt: pastIssuedA,
      acceptedAt: new Date(referenceNowMs - 12 * 24 * 3600 * 1000).toISOString(),
      expiresAt: '2026-07-25',
      nonce: 'seed-9003',
      auditStamps: [
        {
          from: null,
          to: 'Issued',
          actor: 'campus@finpulse.co.in',
          timestamp: pastIssuedA,
          note: 'Campus offer issued.'
        },
        {
          from: 'Issued',
          to: 'Accepted',
          actor: 'CAND-102',
          timestamp: new Date(referenceNowMs - 12 * 24 * 3600 * 1000).toISOString(),
          note: 'Accepted offer.'
        },
        {
          from: 'Accepted',
          to: 'Joined',
          actor: 'campus@finpulse.co.in',
          timestamp: pastIssuedC,
          note: 'Employer confirmed Day-1 onboarding.'
        }
      ]
    }),
    makeMintedSeedOffer({
      id: 'OFR-9004',
      candidateId: 'CAND-102',
      company: 'NexusQuant Analytics Pvt Ltd',
      companyCin: 'U74999DL2018PTC331209',
      issuerEmail: 'hr@nexusquant.in',
      designation: 'Data Scientist',
      fixedPay: 14.5,
      variablePay: 1.5,
      retirals: 0.5,
      totalCtc: 16.5,
      joiningDate: '2026-08-10',
      joiningWindowEnd: '2026-08-20',
      location: 'Gurugram, HR',
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: 'Standard analytics employment terms.',
      lifecycleStatus: 'Declined',
      integrityStatus: INTEGRITY_BADGES.VERIFIED,
      issuedAt: pastIssuedB,
      acceptedAt: null,
      expiresAt: '2026-07-20',
      nonce: 'seed-9004',
      auditStamps: [
        {
          from: null,
          to: 'Issued',
          actor: 'hr@nexusquant.in',
          timestamp: pastIssuedB,
          note: 'Issued via Verified Employer Portal.'
        },
        {
          from: 'Issued',
          to: 'Declined',
          actor: 'CAND-102',
          timestamp: pastIssuedC,
          note: 'Candidate politely declined due to FinPulse joining.'
        }
      ]
    }),
    {
      id: 'OFR-9005',
      candidateId: 'CAND-103',
      company: 'ZetaCore Talent Desk',
      companyCin: 'U99999MH2024PTC000000',
      issuerEmail: 'zetacore.hrdesk@gmail.com',
      designation: 'Product Analyst',
      fixedPay: 12.0,
      variablePay: 2.0,
      retirals: 0.5,
      totalCtc: 24.5, // Arithmetic discrepancy: 14.5 vs 24.5 + outlier for Product Analyst
      joiningDate: '2026-07-15',
      joiningWindowEnd: '2026-07-25',
      location: 'Remote / Mumbai',
      probationMonths: 12,
      noticeDays: 120,
      bondMonths: 24,
      clauseText: '24-month mandatory employment bond; candidate must deposit ₹50,000 security fee and original degree certificates upon joining.',
      lifecycleStatus: 'Under Review',
      integrityStatus: INTEGRITY_BADGES.FORGERY,
      offerHash: 'VH-UNVER',
      certificateDigest: 'UNVERIFIED-EXTERNAL-UPLOAD',
      issuedAt: pastIssuedC,
      acceptedAt: null,
      expiresAt: '2026-07-10',
      nonce: 'seed-9005',
      auditStamps: [
        {
          from: null,
          to: 'Under Review',
          actor: 'CAND-103',
          timestamp: pastIssuedC,
          note: 'Uploaded external PDF offer letter for forensic audit.'
        }
      ]
    },
    makeMintedSeedOffer({
      id: 'OFR-9006',
      candidateId: 'CAND-104',
      company: 'Vanguard BioTech Ltd',
      companyCin: 'L24230GJ2012PLC071190',
      issuerEmail: 'talent@vanguardbio.in',
      designation: 'ML Engineer',
      fixedPay: 19.0,
      variablePay: 2.5,
      retirals: 1.0,
      totalCtc: 22.5,
      joiningDate: '2026-09-01',
      joiningWindowEnd: '2026-09-14',
      location: 'Bengaluru, KA',
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: '6-month probation, 60-day mutual notice, IP assignment for lab pipelines.',
      lifecycleStatus: 'Accepted',
      integrityStatus: INTEGRITY_BADGES.VERIFIED,
      issuedAt: pastIssuedB,
      acceptedAt: new Date(referenceNowMs - 4 * 24 * 3600 * 1000).toISOString(),
      expiresAt: '2026-08-20',
      nonce: 'seed-9006',
      auditStamps: [
        {
          from: null,
          to: 'Issued',
          actor: 'talent@vanguardbio.in',
          timestamp: pastIssuedB,
          note: 'Issued via Verified Portal.'
        },
        {
          from: 'Issued',
          to: 'Accepted',
          actor: 'CAND-104',
          timestamp: new Date(referenceNowMs - 4 * 24 * 3600 * 1000).toISOString(),
          note: 'Accepted by candidate.'
        }
      ]
    }),
    makeMintedSeedOffer({
      id: 'OFR-9007',
      candidateId: 'CAND-104',
      company: 'NexusQuant Analytics Pvt Ltd',
      companyCin: 'U74999DL2018PTC331209',
      issuerEmail: 'careers@nexusquant.in',
      designation: 'ML Engineer',
      fixedPay: 17.5,
      variablePay: 2.0,
      retirals: 0.5,
      totalCtc: 20.0,
      joiningDate: '2026-04-01',
      joiningWindowEnd: '2026-04-15',
      location: 'Bengaluru, KA',
      probationMonths: 6,
      noticeDays: 60,
      bondMonths: 0,
      clauseText: 'Standard employment terms.',
      lifecycleStatus: 'Issued',
      integrityStatus: INTEGRITY_BADGES.LAPSED,
      issuedAt: '2026-02-15T10:00:00.000Z',
      acceptedAt: null,
      expiresAt: '2026-03-15',
      nonce: 'seed-9007',
      auditStamps: [
        {
          from: null,
          to: 'Issued',
          actor: 'careers@nexusquant.in',
          timestamp: '2026-02-15T10:00:00.000Z',
          note: 'Historical offer lapsed past acceptance deadline.'
        }
      ]
    })
  ];

  // Pre-anonymized ecosystem salary benchmark baseline (LPA) per standard role (k >= 4 per role)
  const benchmarkRecords = [
    { role: 'SDE-1', ctc: 11.5 }, { role: 'SDE-1', ctc: 13.8 }, { role: 'SDE-1', ctc: 15.2 }, { role: 'SDE-1', ctc: 17.4 }, { role: 'SDE-1', ctc: 19.0 },
    { role: 'Backend Engineer', ctc: 13.0 }, { role: 'Backend Engineer', ctc: 15.8 }, { role: 'Backend Engineer', ctc: 18.2 }, { role: 'Backend Engineer', ctc: 21.5 },
    { role: 'Frontend Engineer', ctc: 10.2 }, { role: 'Frontend Engineer', ctc: 12.6 }, { role: 'Frontend Engineer', ctc: 14.5 }, { role: 'Frontend Engineer', ctc: 17.0 },
    { role: 'Product Analyst', ctc: 7.5 }, { role: 'Product Analyst', ctc: 9.2 }, { role: 'Product Analyst', ctc: 10.8 }, { role: 'Product Analyst', ctc: 12.5 },
    { role: 'Data Scientist', ctc: 13.5 }, { role: 'Data Scientist', ctc: 16.0 }, { role: 'Data Scientist', ctc: 18.8 }, { role: 'Data Scientist', ctc: 22.4 },
    { role: 'ML Engineer', ctc: 16.5 }, { role: 'ML Engineer', ctc: 19.8 }, { role: 'ML Engineer', ctc: 23.2 }, { role: 'ML Engineer', ctc: 27.5 },
    { role: 'Cloud DevOps Engineer', ctc: 12.0 }, { role: 'Cloud DevOps Engineer', ctc: 14.8 }, { role: 'Cloud DevOps Engineer', ctc: 17.6 }, { role: 'Cloud DevOps Engineer', ctc: 20.5 },
    { role: 'Cybersecurity Analyst', ctc: 10.5 }, { role: 'Cybersecurity Analyst', ctc: 13.2 }, { role: 'Cybersecurity Analyst', ctc: 15.5 }, { role: 'Cybersecurity Analyst', ctc: 18.8 }
  ];

  const fraudReports = [
    {
      id: 'FRD-301',
      category: 'Fake Recruitment Agency',
      subjectName: 'Apex Global Staffing Desk',
      subjectDomain: 'gmail.com',
      subjectContact: 'apexstaffing-hr@gmail.com',
      evidenceSummary: 'Demanded ₹12,500 "refundable laptop verification fee" using fake ZetaCore letterhead.',
      evidenceHash: sha256Hex('FRD-301-apex-staffing-receipt'),
      status: 'Blacklist Confirmed',
      anonymousReporter: true,
      reportedBy: 'Whistleblower-Anon-77A',
      createdAt: pastIssuedA,
      dueProcessLog: [
        { status: 'Reported', actor: 'Whistleblower-Anon-77A', timestamp: pastIssuedA, note: 'UPI fee screenshot & spoofed PDF submitted.' },
        { status: 'Under Formal Inquiry', actor: 'VeriHire Trust Ombuds', timestamp: pastIssuedB, note: 'ZetaCore Systems confirmed zero agency mandate.' },
        { status: 'Blacklist Confirmed', actor: 'Dispute Resolution Panel', timestamp: pastIssuedC, note: 'Confirmed impersonation & advance-fee scam.' }
      ]
    },
    {
      id: 'FRD-302',
      category: 'Impersonated HR Contact',
      subjectName: 'NovaPay Talent Onboarding',
      subjectDomain: 'consultant.com',
      subjectContact: 'novapay-onboarding@consultant.com',
      evidenceSummary: 'Issued 48-hour pressure offer letters asking for Aadhaar/PAN + security deposit.',
      evidenceHash: sha256Hex('FRD-302-novapay-spoof'),
      status: 'Blacklist Confirmed',
      anonymousReporter: true,
      reportedBy: 'Whistleblower-Anon-19C',
      createdAt: pastIssuedB,
      dueProcessLog: [
        { status: 'Reported', actor: 'Whistleblower-Anon-19C', timestamp: pastIssuedB, note: 'Email header DKIM failure documented.' },
        { status: 'Blacklist Confirmed', actor: 'Dispute Resolution Panel', timestamp: pastIssuedC, note: 'Confirmed fraudulent domain impersonation.' }
      ]
    },
    {
      id: 'FRD-303',
      category: 'Bait-and-Switch Offer',
      subjectName: 'ZetaCore Talent Desk (Spoof)',
      subjectDomain: 'gmail.com',
      subjectContact: 'zetacore.hrdesk@gmail.com',
      evidenceSummary: 'Claimed 24.5 LPA CTC in header while breakup summed to 14.5 LPA with 24-month coercive bond.',
      evidenceHash: sha256Hex('FRD-303-ofr-9005'),
      status: 'Under Formal Inquiry',
      anonymousReporter: false,
      reportedBy: 'Campus Placement Cell',
      createdAt: pastIssuedC,
      dueProcessLog: [
        { status: 'Reported', actor: 'Campus Placement Cell', timestamp: pastIssuedC, note: 'Flagged by VeriHire 5-point Forensic Analyzer.' },
        { status: 'Under Formal Inquiry', actor: 'VeriHire Trust Ombuds', timestamp: isoNow, note: 'Awaiting corporate confirmation and IP trace.' }
      ]
    },
    {
      id: 'FRD-304',
      category: 'Forged Candidate Credential',
      subjectName: 'ClarifyLabs Recruiter Misattribution',
      subjectDomain: 'clarifylabs.in',
      subjectContact: 'hr@clarifylabs.in',
      evidenceSummary: 'Disputed internship offer discrepancy resolved after employer verified signed addendum.',
      evidenceHash: sha256Hex('FRD-304-clarify-addendum'),
      status: 'Vindicated on Appeal',
      anonymousReporter: false,
      reportedBy: 'Verification Desk',
      createdAt: pastIssuedA,
      dueProcessLog: [
        { status: 'Reported', actor: 'Verification Desk', timestamp: pastIssuedA, note: 'Initial date mismatch flagged.' },
        { status: 'Under Formal Inquiry', actor: 'VeriHire Trust Ombuds', timestamp: pastIssuedB, note: 'Employer submitted signed joining extension.' },
        { status: 'Vindicated on Appeal', actor: 'Dispute Resolution Panel', timestamp: pastIssuedC, note: 'Offer confirmed authentic; record cleared.' }
      ]
    }
  ];

  const ledger = [];
  appendLedgerEntry(ledger, {
    category: 'SYSTEM_GENESIS',
    actor: 'VeriHire Kernel',
    subjectId: 'LEDGER-001',
    summary: 'Initialized SHA-256 tamper-evident audit ledger & MCA corporate trust roots.',
    timestamp: pastIssuedA
  });
  appendLedgerEntry(ledger, {
    category: 'OFFER_MINTED',
    actor: 'offers@zetacore.in',
    subjectId: offers[0].offerHash,
    summary: `Minted offer ${offers[0].offerHash} for ${offers[0].candidateId} (${offers[0].designation}).`,
    timestamp: pastIssuedA
  });
  appendLedgerEntry(ledger, {
    category: 'COLLISION_DETECTED',
    actor: 'CollisionRadar',
    subjectId: 'CAND-101',
    summary: 'Flagged overlapping July 2026 acceptance collision between OFR-9001 and OFR-9002.',
    timestamp: pastIssuedB
  });
  appendLedgerEntry(ledger, {
    category: 'FORENSIC_ALERT',
    actor: 'ForensicAnalyzer',
    subjectId: 'OFR-9005',
    summary: 'Blocked suspected forgery OFR-9005 (arithmetic inflation + @gmail domain + 24m bond).',
    timestamp: pastIssuedC
  });
  appendLedgerEntry(ledger, {
    category: 'FRAUD_BLACKLIST',
    actor: 'Dispute Resolution Panel',
    subjectId: 'FRD-301',
    summary: 'Confirmed Blacklist for Apex Global Staffing Desk after advance-fee evidence verification.',
    timestamp: isoNow
  });

  return {
    version: 1,
    activeCandidateId: 'CAND-101',
    activeEmployerCin: 'L72200MH2015PLC264901',
    companies,
    candidates,
    offers,
    benchmarkRecords,
    fraudReports,
    ledger
  };
}

/**
 * Create reactive local-first application store.
 * Stores non-secret application state locally (optional localStorage in browser) and
 * notifies subscribers cleanly. Never stores API keys or SESSION_VAULT secrets.
 */
export function createStore(initialState = null) {
  const listeners = new Set();
  const queryCache = new LRUCache(64);
  let state = initialState || loadPersistedState() || createSeedState();

  function persist() {
    try {
      if (typeof globalThis.localStorage !== 'undefined') {
        globalThis.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
      }
    } catch {
      // Ignore quota / privacy mode storage restrictions cleanly
    }
  }

  function emit() {
    queryCache.clear();
    persist();
    for (const cb of listeners) {
      cb(state);
    }
  }

  return {
    getState() {
      return state;
    },
    getCache() {
      return queryCache;
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    mutate(mutator, auditEvent = null) {
      mutator(state);
      if (auditEvent) {
        appendLedgerEntry(state.ledger, auditEvent);
      }
      emit();
    },
    resetToSeed(nowMs = Date.now()) {
      state = createSeedState(nowMs);
      emit();
      return state;
    },
    exportStateJson() {
      return JSON.stringify(state, null, 2);
    }
  };
}

function loadPersistedState() {
  try {
    if (typeof globalThis.localStorage === 'undefined') {
      return null;
    }
    const raw = globalThis.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw);
    if (parsed && parsed.version === 1 && Array.isArray(parsed.offers) && Array.isArray(parsed.ledger)) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}
