import { INTEGRITY_BADGES } from '../core/store.js';

export const K_ANONYMITY_THRESHOLD = 3;

/**
 * Compute linear-interpolated percentile on an ascending numeric array.
 * @param {number[]} sortedAsc
 * @param {number} p Percentile between 0 and 100
 * @returns {number}
 */
export function computePercentile(sortedAsc, p) {
  if (!Array.isArray(sortedAsc) || sortedAsc.length === 0) {
    return 0;
  }
  if (sortedAsc.length === 1) {
    return Number(sortedAsc[0].toFixed(2));
  }
  const rank = (p / 100) * (sortedAsc.length - 1);
  const lower = Math.floor(rank);
  const upper = Math.ceil(rank);
  const weight = rank - lower;
  const val = sortedAsc[lower] * (1 - weight) + sortedAsc[upper] * weight;
  return Number(val.toFixed(2));
}

function normalizeRoleKey(role) {
  return String(role || '').trim().toLowerCase();
}

/**
 * Aggregate role-wise salary percentiles (P25, Median, P75) with k-anonymity privacy guarantee.
 * Never exposes private candidate IDs, names, emails, or individual unconsented records.
 * @param {Array<{ role: string, ctc: number }>} benchmarkRecords
 * @param {Array<object>} offers
 * @param {{ cache?: { get: Function, set: Function } }} [opts]
 */
export function computeRoleBenchmarks(benchmarkRecords = [], offers = [], opts = {}) {
  const cacheKey = `benchmarks:${benchmarkRecords.length}:${offers.length}:${offers.map((o) => o.integrityStatus + o.totalCtc).join('|')}`;
  if (opts.cache) {
    const cached = opts.cache.get(cacheKey);
    if (cached) {
      return cached;
    }
  }

  /** @type {Map<string, { role: string, values: number[] }>} */
  const groups = new Map();

  for (const rec of benchmarkRecords) {
    const ctc = Number(rec?.ctc);
    if (!rec?.role || !Number.isFinite(ctc) || ctc <= 0) {
      continue;
    }
    const key = normalizeRoleKey(rec.role);
    if (!groups.has(key)) {
      groups.set(key, { role: rec.role.trim(), values: [] });
    }
    groups.get(key).values.push(ctc);
  }

  // Only include non-forged verified offers from the vault in market aggregates
  for (const offer of offers) {
    if (offer.integrityStatus !== INTEGRITY_BADGES.VERIFIED) {
      continue;
    }
    const ctc = Number(offer.totalCtc);
    if (!offer.designation || !Number.isFinite(ctc) || ctc <= 0) {
      continue;
    }
    const key = normalizeRoleKey(offer.designation);
    if (!groups.has(key)) {
      groups.set(key, { role: offer.designation.trim(), values: [] });
    }
    groups.get(key).values.push(ctc);
  }

  const results = [];
  for (const group of groups.values()) {
    const sorted = [...group.values].sort((a, b) => a - b);
    const n = sorted.length;
    const suppressed = n < K_ANONYMITY_THRESHOLD;
    const mean = Number((sorted.reduce((sum, v) => sum + v, 0) / n).toFixed(2));
    results.push({
      role: group.role,
      sampleSize: n,
      suppressed,
      p25: suppressed ? null : computePercentile(sorted, 25),
      median: suppressed ? null : computePercentile(sorted, 50),
      p75: suppressed ? null : computePercentile(sorted, 75),
      mean: suppressed ? null : mean,
      privacyNote: suppressed
        ? `Suppressed (k=${n} < ${K_ANONYMITY_THRESHOLD} anonymity threshold)`
        : 'k-Anonymous Aggregate (Zero PII)'
    });
  }

  results.sort((a, b) => (b.median || 0) - (a.median || 0));
  if (opts.cache) {
    opts.cache.set(cacheKey, results);
  }
  return results;
}

/**
 * Retrieve numeric reference distribution for a role (used internally by Forensic Outlier engine).
 * @param {string} designation
 * @param {Array<{ role: string, ctc: number }>} benchmarkRecords
 * @param {Array<object>} offers
 */
export function getRoleSalaryReference(designation, benchmarkRecords = [], offers = []) {
  const target = normalizeRoleKey(designation);
  const all = computeRoleBenchmarks(benchmarkRecords, offers);
  const exact = all.find((b) => normalizeRoleKey(b.role) === target && !b.suppressed);
  if (exact) {
    return exact;
  }
  // Fuzzy fallback match (e.g. "Junior Backend Engineer" -> "Backend Engineer")
  const partial = all.find(
    (b) =>
      !b.suppressed &&
      (target.includes(normalizeRoleKey(b.role)) || normalizeRoleKey(b.role).includes(target))
  );
  if (partial) {
    return partial;
  }
  // Ecosystem-wide baseline fallback
  const pooled = benchmarkRecords.map((r) => Number(r.ctc)).filter((v) => Number.isFinite(v) && v > 0).sort((a, b) => a - b);
  if (pooled.length === 0) {
    return null;
  }
  return {
    role: 'Ecosystem Baseline',
    sampleSize: pooled.length,
    suppressed: false,
    p25: computePercentile(pooled, 25),
    median: computePercentile(pooled, 50),
    p75: computePercentile(pooled, 75),
    mean: Number((pooled.reduce((s, v) => s + v, 0) / pooled.length).toFixed(2))
  };
}

/**
 * Compute Privacy-Preserving University Placement Command Center metrics.
 * Strips all personal candidate fields (no names, IDs, or individual offers exposed).
 * @param {object} state
 * @returns {object}
 */
export function getUniversityCommandMetrics(state) {
  const candidates = Array.isArray(state?.candidates) ? state.candidates : [];
  const offers = Array.isArray(state?.offers) ? state.offers : [];

  const totalCandidates = candidates.length;
  const placedSet = new Set();
  const verifiedOffers = [];
  const velocityHours = [];
  let forgeryBlockedCount = 0;

  for (const offer of offers) {
    if (offer.integrityStatus === INTEGRITY_BADGES.FORGERY) {
      forgeryBlockedCount += 1;
    }
    if (offer.integrityStatus === INTEGRITY_BADGES.VERIFIED) {
      verifiedOffers.push(offer);
      if (offer.lifecycleStatus === 'Accepted' || offer.lifecycleStatus === 'Joined') {
        placedSet.add(offer.candidateId);
        if (offer.issuedAt && offer.acceptedAt) {
          const issuedMs = Date.parse(offer.issuedAt);
          const acceptedMs = Date.parse(offer.acceptedAt);
          if (Number.isFinite(issuedMs) && Number.isFinite(acceptedMs) && acceptedMs >= issuedMs) {
            velocityHours.push((acceptedMs - issuedMs) / 3600000);
          }
        }
      }
    }
  }

  const placedCount = placedSet.size;
  const placementPct = totalCandidates === 0 ? 0 : Number(((placedCount / totalCandidates) * 100).toFixed(1));

  const verifiedActiveCtcs = verifiedOffers
    .filter((o) => o.lifecycleStatus === 'Accepted' || o.lifecycleStatus === 'Joined')
    .map((o) => Number(o.totalCtc))
    .filter((n) => Number.isFinite(n) && n > 0)
    .sort((a, b) => a - b);

  const avgVerifiedCtc =
    verifiedActiveCtcs.length === 0
      ? 0
      : Number((verifiedActiveCtcs.reduce((s, v) => s + v, 0) / verifiedActiveCtcs.length).toFixed(2));
  const medianVerifiedCtc = computePercentile(verifiedActiveCtcs, 50);

  const avgVelocityHours =
    velocityHours.length === 0
      ? 0
      : Number((velocityHours.reduce((s, v) => s + v, 0) / velocityHours.length).toFixed(1));

  const avgVelocityDays = Number((avgVelocityHours / 24).toFixed(1));

  return {
    totalCandidates,
    placedCount,
    placementPct,
    verifiedOfferCount: verifiedOffers.length,
    avgVerifiedCtc,
    medianVerifiedCtc,
    avgVelocityHours,
    avgVelocityDays,
    forgeryBlockedCount,
    privacyGuarantee: 'Zero candidate PII or unconsented salary records exposed.'
  };
}
