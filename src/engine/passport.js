import { mintOfferCertificate, sha256Hex } from '../core/security.js';
import { INTEGRITY_BADGES, OFFER_LIFECYCLE_STATES } from '../core/store.js';

export const PASS_TTL_HOURS = 48;
export const PASS_TTL_MS = PASS_TTL_HOURS * 3600 * 1000;

export const PASSPORT_MODES = Object.freeze({
  ANONYMOUS: 'ANONYMOUS',
  BAND: 'BAND',
  EXPLICIT: 'EXPLICIT'
});

const LIFECYCLE_TRANSITIONS = Object.freeze({
  Issued: ['Under Review', 'Accepted', 'Declined', 'Withdrawn', 'Offer Revoked'],
  'Under Review': ['Accepted', 'Declined', 'Withdrawn', 'Offer Revoked'],
  Accepted: ['Joined', 'Withdrawn', 'Offer Revoked'],
  Declined: [],
  Withdrawn: [],
  Joined: [],
  'Offer Revoked': []
});

/**
 * Map numeric Total CTC (LPA) to standardized privacy-preserving compensation tier.
 * @param {number} totalCtcLpa
 * @returns {string}
 */
export function getCompensationBand(totalCtcLpa) {
  const ctc = Number(totalCtcLpa || 0);
  if (ctc >= 24) return 'Tier S: 24+ LPA';
  if (ctc >= 18) return 'Tier A+: 18-24 LPA';
  if (ctc >= 14) return 'Tier A: 14-18 LPA';
  if (ctc >= 8) return 'Tier B: 8-14 LPA';
  return 'Tier C: 4-8 LPA';
}

/**
 * Validate whether an employer grant is active, unrevoked, and within its 48-hour TTL.
 * @param {object} grant
 * @param {string} queryingEmployerCin
 * @param {number} [nowMs]
 * @returns {boolean}
 */
export function isGrantActiveForEmployer(grant, queryingEmployerCin, nowMs = Date.now()) {
  if (!grant || grant.revoked) {
    return false;
  }
  if (
    queryingEmployerCin &&
    String(grant.employerCin || '').toUpperCase() !== String(queryingEmployerCin).toUpperCase()
  ) {
    return false;
  }
  const expiresMs = Date.parse(grant.expiresAt);
  return Number.isFinite(expiresMs) && expiresMs > nowMs;
}

/**
 * Project Zero-Knowledge Compensation Passport view strictly obeying candidate access mode.
 * @param {object} candidate
 * @param {Array<object>} allOffers
 * @param {{ viewerEmployerCin?: string, nowMs?: number }} [opts]
 */
export function projectZeroKnowledgePassport(candidate, allOffers = [], opts = {}) {
  if (!candidate) {
    return {
      mode: PASSPORT_MODES.ANONYMOUS,
      verifiedOfferExists: false,
      verifiedOfferCount: 0,
      companyDisclosed: false,
      compensationDisclosed: false,
      band: null,
      exactCtc: null,
      grantValid: false,
      disclosedOffers: []
    };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const candOffers = allOffers.filter((o) => o.candidateId === candidate.id);
  const verifiedOffers = candOffers.filter((o) => o.integrityStatus === INTEGRITY_BADGES.VERIFIED);
  const activeVerified = verifiedOffers.filter(
    (o) => o.lifecycleStatus !== 'Declined' && o.lifecycleStatus !== 'Withdrawn' && o.lifecycleStatus !== 'Offer Revoked'
  );
  const mode = candidate.passportMode || PASSPORT_MODES.ANONYMOUS;

  if (mode === PASSPORT_MODES.ANONYMOUS) {
    return {
      candidateToken: `ZK-${sha256Hex(candidate.id).slice(0, 8).toUpperCase()}`,
      mode: PASSPORT_MODES.ANONYMOUS,
      verifiedOfferExists: activeVerified.length > 0,
      verifiedOfferCount: activeVerified.length,
      companyDisclosed: false,
      compensationDisclosed: false,
      band: null,
      exactCtc: null,
      grantValid: false,
      disclosedOffers: [],
      summary:
        activeVerified.length > 0
          ? `Verified Offer Held: YES (${activeVerified.length} active cryptographic certificate(s); company & salary masked).`
          : 'No active verified offers held.'
    };
  }

  if (mode === PASSPORT_MODES.BAND) {
    const topCtc = activeVerified.reduce((max, o) => Math.max(max, Number(o.totalCtc || 0)), 0);
    const band = activeVerified.length > 0 ? getCompensationBand(topCtc) : 'No Active Band';
    const bands = [...new Set(activeVerified.map((o) => getCompensationBand(o.totalCtc)))];
    return {
      candidateToken: `ZK-${sha256Hex(candidate.id).slice(0, 8).toUpperCase()}`,
      mode: PASSPORT_MODES.BAND,
      verifiedOfferExists: activeVerified.length > 0,
      verifiedOfferCount: activeVerified.length,
      companyDisclosed: false,
      compensationDisclosed: false,
      band,
      bands,
      exactCtc: null,
      grantValid: false,
      disclosedOffers: activeVerified.map((o) => ({
        offerHash: o.offerHash,
        designation: o.designation,
        band: getCompensationBand(o.totalCtc),
        lifecycleStatus: o.lifecycleStatus,
        integrityStatus: o.integrityStatus
      })),
      summary:
        activeVerified.length > 0
          ? `Band Proof: ${band} across ${activeVerified.length} verified offer(s) (exact CTC & employer concealed).`
          : 'No active verified offers held.'
    };
  }

  // Explicit Recruiter Grant mode (48-hour temporary viewing pass)
  const matchingGrant = (candidate.grants || []).find((g) =>
    opts.viewerEmployerCin
      ? isGrantActiveForEmployer(g, opts.viewerEmployerCin, nowMs)
      : isGrantActiveForEmployer(g, g.employerCin, nowMs)
  );

  if (!matchingGrant) {
    return {
      candidateToken: `ZK-${sha256Hex(candidate.id).slice(0, 8).toUpperCase()}`,
      mode: PASSPORT_MODES.EXPLICIT,
      verifiedOfferExists: activeVerified.length > 0,
      verifiedOfferCount: activeVerified.length,
      companyDisclosed: false,
      compensationDisclosed: false,
      band: null,
      exactCtc: null,
      grantValid: false,
      disclosedOffers: [],
      summary: 'Access Denied: No active 48-hour Explicit Recruiter Grant found for viewer.'
    };
  }

  const topCtc = activeVerified.reduce((max, o) => Math.max(max, Number(o.totalCtc || 0)), 0);
  return {
    candidateToken: candidate.id,
    candidateName: candidate.name,
    mode: PASSPORT_MODES.EXPLICIT,
    verifiedOfferExists: activeVerified.length > 0,
    verifiedOfferCount: activeVerified.length,
    companyDisclosed: true,
    compensationDisclosed: true,
    band: activeVerified.length > 0 ? getCompensationBand(topCtc) : null,
    exactCtc: topCtc,
    grantValid: true,
    grantId: matchingGrant.grantId,
    grantExpiresAt: matchingGrant.expiresAt,
    disclosedOffers: activeVerified.map((o) => ({
      id: o.id,
      offerHash: o.offerHash,
      company: o.company,
      designation: o.designation,
      totalCtc: o.totalCtc,
      joiningDate: o.joiningDate,
      lifecycleStatus: o.lifecycleStatus,
      integrityStatus: o.integrityStatus
    })),
    summary: `48h Pass Active (${matchingGrant.employerName}) until ${matchingGrant.expiresAt.slice(0, 16).replace('T', ' ')} UTC.`
  };
}

/**
 * Issue a new 48-hour Explicit Recruiter Grant on a candidate's passport.
 * @param {object} candidate
 * @param {{ employerCin: string, employerName: string, recruiterEmail: string }} target
 * @param {number} [nowMs]
 */
export function createRecruiterGrant(candidate, target, nowMs = Date.now()) {
  const issuedAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + PASS_TTL_MS).toISOString();
  const digest = sha256Hex(`${candidate.id}:${target.employerCin}:${issuedAt}`);
  const grant = {
    grantId: `GRANT-${digest.slice(0, 6).toUpperCase()}`,
    employerCin: String(target.employerCin || '').trim().toUpperCase(),
    employerName: String(target.employerName || '').trim(),
    recruiterEmail: String(target.recruiterEmail || '').trim().toLowerCase(),
    issuedAt,
    expiresAt,
    revoked: false
  };
  return grant;
}

/**
 * Transition an offer across its lifecycle state machine with audit stamp.
 * @param {object} offer
 * @param {string} nextStatus
 * @param {{ actor: string, note?: string, timestamp?: string }} meta
 */
export function transitionOfferLifecycle(offer, nextStatus, meta) {
  if (!OFFER_LIFECYCLE_STATES.includes(nextStatus)) {
    throw new Error(`Unsupported lifecycle status: "${nextStatus}"`);
  }
  const current = offer.lifecycleStatus;
  if (current === nextStatus) {
    throw new Error(`Offer ${offer.id} is already in "${nextStatus}" state.`);
  }
  const allowed = LIFECYCLE_TRANSITIONS[current] || [];
  if (!allowed.includes(nextStatus)) {
    throw new Error(`Illegal lifecycle transition: "${current}" -> "${nextStatus}".`);
  }
  const timestamp = meta?.timestamp || new Date().toISOString();
  const stamp = {
    from: current,
    to: nextStatus,
    actor: meta?.actor || 'System',
    timestamp,
    note: meta?.note || `Lifecycle updated to ${nextStatus}.`
  };
  offer.lifecycleStatus = nextStatus;
  if (nextStatus === 'Accepted' && !offer.acceptedAt) {
    offer.acceptedAt = timestamp;
  }
  if (!Array.isArray(offer.auditStamps)) {
    offer.auditStamps = [];
  }
  offer.auditStamps.push(stamp);
  return stamp;
}

/**
 * Verify an offer's VH-XXXXX hash & SHA-256 certificate digest integrity.
 * @param {Array<object>} offers
 * @param {Array<object>} companies
 * @param {string} queryHash
 */
export function verifyOfferByHash(offers, companies, queryHash) {
  const cleanHash = String(queryHash || '').trim().toUpperCase();
  const offer = offers.find((o) => String(o.offerHash || '').toUpperCase() === cleanHash);
  if (!offer) {
    return {
      found: false,
      tampered: false,
      message: `No offer certificate found matching "${cleanHash}".`
    };
  }
  const expected = mintOfferCertificate(offer);
  const tampered = expected.offerHash !== offer.offerHash || expected.certificateDigest !== offer.certificateDigest;
  const employer = companies.find((c) => c.cin === offer.companyCin);
  return {
    found: true,
    tampered,
    offer,
    verifiedEmployer: Boolean(employer?.verified),
    employerRoc: employer?.roc || 'Unregistered',
    message: tampered
      ? `TAMPER ALERT: Offer ${offer.offerHash} fields diverge from cryptographic digest!`
      : `Valid Certificate ${offer.offerHash} minted by ${offer.company} (${employer?.roc || offer.companyCin}).`
  };
}

/**
 * Consent-Gated Cross-Offer Risk Query for verified recruiters.
 * Strictly requires an active, non-expired 48-hour Explicit Recruiter Grant.
 * @param {{ candidate: object, offers: Array<object>, queryingEmployerCin: string, companies: Array<object>, nowMs?: number }} params
 */
export function evaluateCrossOfferRiskQuery({ candidate, offers, queryingEmployerCin, companies, nowMs = Date.now() }) {
  const employer = (companies || []).find(
    (c) => c.cin === String(queryingEmployerCin || '').toUpperCase() && c.verified
  );
  if (!employer) {
    return {
      authorized: false,
      status: 'EMPLOYER_UNVERIFIED',
      message: 'Query blocked: Requesting employer failed CIN/MCA identity verification.',
      activeAcceptedElsewhereCount: null,
      collisionRisk: null
    };
  }
  if (!candidate) {
    return {
      authorized: false,
      status: 'CANDIDATE_NOT_FOUND',
      message: 'Candidate record not found.',
      activeAcceptedElsewhereCount: null,
      collisionRisk: null
    };
  }

  const activeGrant = (candidate.grants || []).find((g) =>
    isGrantActiveForEmployer(g, employer.cin, nowMs)
  );

  if (!activeGrant) {
    return {
      authorized: false,
      status: 'CONSENT_REQUIRED',
      message: `Access Denied: ${candidate.id} has not granted a valid 48h Passport Pass to ${employer.name} (or pass expired/revoked).`,
      activeAcceptedElsewhereCount: null,
      collisionRisk: null
    };
  }

  const competingAccepted = offers.filter(
    (o) =>
      o.candidateId === candidate.id &&
      o.companyCin !== employer.cin &&
      (o.lifecycleStatus === 'Accepted' || o.lifecycleStatus === 'Joined')
  );

  const collisionRisk =
    competingAccepted.length >= 2
      ? 'HIGH (Multiple Competing Acceptances)'
      : competingAccepted.length === 1
      ? 'MODERATE (1 Active External Commitment)'
      : 'LOW (Clear — No Competing Accepted Offers)';

  return {
    authorized: true,
    status: 'GRANT_VERIFIED',
    employerName: employer.name,
    grantId: activeGrant.grantId,
    grantExpiresAt: activeGrant.expiresAt,
    activeAcceptedElsewhereCount: competingAccepted.length,
    collisionRisk,
    competingJoiningDates: competingAccepted.map((o) => ({
      offerHash: o.offerHash,
      designation: o.designation,
      joiningDate: o.joiningDate,
      lifecycleStatus: o.lifecycleStatus
    })),
    message: `Consent Verified (${activeGrant.grantId}): Candidate holds ${competingAccepted.length} external accepted/joined offer(s).`
  };
}
