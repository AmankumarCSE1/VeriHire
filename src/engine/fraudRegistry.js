import { sha256Hex } from '../core/security.js';

export const FRAUD_CATEGORIES = Object.freeze([
  'Fake Recruitment Agency',
  'Impersonated HR Contact',
  'Bait-and-Switch Offer',
  'Forged Candidate Credential',
  'Upfront Fee Scam'
]);

export const FRAUD_STATUSES = Object.freeze([
  'Reported',
  'Under Formal Inquiry',
  'Blacklist Confirmed',
  'Vindicated on Appeal'
]);

const DUE_PROCESS_TRANSITIONS = Object.freeze({
  Reported: ['Under Formal Inquiry', 'Blacklist Confirmed', 'Vindicated on Appeal'],
  'Under Formal Inquiry': ['Blacklist Confirmed', 'Vindicated on Appeal'],
  'Blacklist Confirmed': ['Vindicated on Appeal'],
  'Vindicated on Appeal': ['Under Formal Inquiry']
});

/**
 * Create a new evidence-backed whistleblower / fraud report.
 * @param {object} input
 * @param {number} [existingCount]
 * @returns {object}
 */
export function createFraudReport(input, existingCount = 0) {
  const subjectName = String(input.subjectName || '').trim();
  const subjectContact = String(input.subjectContact || '').trim().toLowerCase();
  const evidenceSummary = String(input.evidenceSummary || '').trim();
  if (!subjectName || !evidenceSummary) {
    throw new Error('Subject entity and evidence summary are required to file a fraud report.');
  }

  const atIdx = subjectContact.lastIndexOf('@');
  const subjectDomain =
    String(input.subjectDomain || (atIdx >= 0 ? subjectContact.slice(atIdx + 1) : '')).trim().toLowerCase() ||
    'unknown';

  const timestamp = input.timestamp || new Date().toISOString();
  const anonymousReporter = Boolean(input.anonymousReporter);
  const reporterLabel = anonymousReporter
    ? `Whistleblower-Anon-${sha256Hex(String(input.reportedBy || timestamp)).slice(0, 4).toUpperCase()}`
    : String(input.reportedBy || 'Campus Trust Officer').trim();

  const idNum = 301 + existingCount;
  const evidenceHash = sha256Hex(`${subjectName}|${subjectContact}|${evidenceSummary}|${timestamp}`);

  return {
    id: `FRD-${idNum}`,
    category: FRAUD_CATEGORIES.includes(input.category) ? input.category : FRAUD_CATEGORIES[0],
    subjectName,
    subjectDomain,
    subjectContact: subjectContact || `unlisted@${subjectDomain}`,
    evidenceSummary,
    evidenceHash,
    status: 'Reported',
    anonymousReporter,
    reportedBy: reporterLabel,
    createdAt: timestamp,
    dueProcessLog: [
      {
        status: 'Reported',
        actor: reporterLabel,
        timestamp,
        note: 'Initial evidence payload sealed with SHA-256 hash.'
      }
    ]
  };
}

/**
 * Advance a fraud investigation through multi-tier due process.
 * @param {object} report
 * @param {string} nextStatus
 * @param {{ actor: string, note: string, timestamp?: string }} meta
 */
export function advanceFraudDueProcess(report, nextStatus, meta) {
  if (!FRAUD_STATUSES.includes(nextStatus)) {
    throw new Error(`Invalid fraud due-process status: "${nextStatus}"`);
  }
  const current = report.status;
  const allowed = DUE_PROCESS_TRANSITIONS[current] || [];
  if (!allowed.includes(nextStatus)) {
    throw new Error(`Invalid due-process transition: "${current}" -> "${nextStatus}"`);
  }
  const note = String(meta?.note || '').trim();
  if (!note) {
    throw new Error('Due-process rationale note is required for audit compliance.');
  }
  const timestamp = meta?.timestamp || new Date().toISOString();
  report.status = nextStatus;
  report.dueProcessLog.push({
    status: nextStatus,
    actor: meta?.actor || 'VeriHire Trust Ombuds',
    timestamp,
    note
  });
  return report;
}

/**
 * Filter Public Disqualification Ledger and return due-process summary statistics.
 * @param {Array<object>} fraudReports
 * @param {{ statusFilter?: string, search?: string }} [opts]
 */
export function getPublicDisqualificationLedger(fraudReports = [], opts = {}) {
  const statusFilter = opts.statusFilter || 'ALL';
  const search = String(opts.search || '').trim().toLowerCase();

  const counts = {
    total: fraudReports.length,
    reported: 0,
    underInquiry: 0,
    blacklisted: 0,
    vindicated: 0
  };

  for (const r of fraudReports) {
    if (r.status === 'Reported') counts.reported += 1;
    else if (r.status === 'Under Formal Inquiry') counts.underInquiry += 1;
    else if (r.status === 'Blacklist Confirmed') counts.blacklisted += 1;
    else if (r.status === 'Vindicated on Appeal') counts.vindicated += 1;
  }

  const entries = fraudReports.filter((r) => {
    if (statusFilter !== 'ALL' && r.status !== statusFilter) {
      return false;
    }
    if (search) {
      const hay = `${r.id} ${r.subjectName} ${r.subjectContact} ${r.subjectDomain} ${r.category} ${r.evidenceSummary}`.toLowerCase();
      return hay.includes(search);
    }
    return true;
  });

  return { counts, entries };
}
