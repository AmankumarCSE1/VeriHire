import { sha256Hex } from '../core/security.js';
import { INTEGRITY_BADGES } from '../core/store.js';
import { getRoleSalaryReference } from './analytics.js';

const FREE_OR_IMPERSONATION_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.in', 'outlook.com', 'hotmail.com',
  'live.com', 'proton.me', 'protonmail.com', 'icloud.com', 'mail.com', 'consultant.com',
  'hr-desk.xyz', 'recruiters.org', 'careers-portal.info', 'yandex.com', 'rediffmail.com'
]);

const CIN_REGEX = /^[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}$/;

function levenshtein(a, b) {
  const s = String(a || '');
  const t = String(b || '');
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function extractDomain(emailOrDomain) {
  const raw = String(emailOrDomain || '').trim().toLowerCase();
  if (!raw) return '';
  const atIdx = raw.lastIndexOf('@');
  return atIdx >= 0 ? raw.slice(atIdx + 1) : raw;
}

/**
 * Decode PDF binary/ASCII streams cleanly with zero external dependencies.
 * Supports literal PDF text operators (Tj/TJ) and native FlateDecode deflation when available.
 * @param {Uint8Array} bytes
 * @returns {Promise<string>}
 */
export async function extractTextFromPdfBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    return '';
  }
  const latin1 = new TextDecoder('latin1').decode(bytes);
  const chunks = [];

  // Attempt native Web Streams FlateDecode decompression on PDF stream blocks
  if (typeof globalThis.DecompressionStream === 'function') {
    const streamRegex = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    let match;
    while ((match = streamRegex.exec(latin1)) !== null) {
      const rawBody = match[1];
      const streamBytes = new Uint8Array(rawBody.length);
      for (let i = 0; i < rawBody.length; i++) {
        streamBytes[i] = rawBody.charCodeAt(i) & 0xff;
      }
      for (const fmt of ['deflate', 'deflate-raw']) {
        try {
          const ds = new globalThis.DecompressionStream(fmt);
          const writer = ds.writable.getWriter();
          writer.write(streamBytes);
          writer.close();
          const decompressed = await new Response(ds.readable).text();
          if (decompressed && /[A-Za-z0-9]{3,}/.test(decompressed)) {
            chunks.push(extractPdfTextOperators(decompressed));
            break;
          }
        } catch {
          // Non-deflate or corrupt stream; fallback handled below
        }
      }
    }
  }

  // Also parse uncompressed text operators directly from raw PDF source
  chunks.push(extractPdfTextOperators(latin1));

  const joined = chunks.filter(Boolean).join('\n').trim();
  if (joined.length >= 24) {
    return joined;
  }

  // Last-resort printable ASCII run extraction (useful for minimal/hybrid PDFs)
  const asciiMatches = latin1.match(/[A-Za-z0-9@.,:/₹+\-()\s]{10,}/g) || [];
  return asciiMatches
    .filter((line) => !/^(obj|endobj|stream|endstream|xref|trailer)/i.test(line.trim()))
    .join('\n')
    .trim();
}

function extractPdfTextOperators(pdfSource) {
  const tokens = [];
  // Match literal parenthesized strings inside PDF Tj / TJ blocks
  const litRegex = /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(?:Tj|'|")|\[\s*([\s\S]*?)\s*\]\s*TJ/g;
  let match;
  while ((match = litRegex.exec(pdfSource)) !== null) {
    if (match[1] !== undefined) {
      tokens.push(unescapePdfString(match[1]));
    } else if (match[2] !== undefined) {
      const inner = match[2];
      const parts = [];
      const partRegex = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
      let p;
      while ((p = partRegex.exec(inner)) !== null) {
        parts.push(unescapePdfString(p[1]));
      }
      if (parts.length > 0) {
        tokens.push(parts.join(''));
      }
    }
  }
  return tokens.join('\n');
}

function unescapePdfString(str) {
  return str
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\\(/g, '(')
    .replace(/\\\)/g, ')')
    .replace(/\\\\/g, '\\');
}

function parseMonetaryLpa(rawVal) {
  if (typeof rawVal === 'number' && Number.isFinite(rawVal)) {
    return rawVal > 10000 ? Number((rawVal / 100000).toFixed(2)) : Number(rawVal.toFixed(2));
  }
  const str = String(rawVal || '').replace(/,/g, '').trim();
  const numMatch = /([\d]+(?:\.\d+)?)/.exec(str);
  if (!numMatch) return 0;
  let val = Number(numMatch[1]);
  if (/lakh|lpa/i.test(str)) {
    return Number(val.toFixed(2));
  }
  // Convert raw INR annual figures (e.g. 1600000) into LPA
  if (val >= 100000) {
    val = val / 100000;
  }
  return Number(val.toFixed(2));
}

/**
 * Parse offer letters from .json, .txt, .pdf, or raw pasted contract text.
 * @param {{ filename?: string, textContent?: string, rawBytes?: Uint8Array }} input
 * @returns {Promise<object>}
 */
export async function parseOfferDocument(input) {
  const filename = String(input?.filename || 'pasted-offer.txt');
  const ext = filename.includes('.') ? filename.split('.').pop().toLowerCase() : 'txt';
  let text = String(input?.textContent || '').trim();

  if (ext === 'pdf' && input?.rawBytes instanceof Uint8Array) {
    const pdfExtracted = await extractTextFromPdfBytes(input.rawBytes);
    text = pdfExtracted || text;
  }

  if (ext === 'json' || text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      const fixedPay = parseMonetaryLpa(parsed.fixedPay ?? parsed.fixed ?? 0);
      const variablePay = parseMonetaryLpa(parsed.variablePay ?? parsed.variable ?? 0);
      const retirals = parseMonetaryLpa(parsed.retirals ?? parsed.benefits ?? 0);
      const totalCtc = parseMonetaryLpa(parsed.totalCtc ?? parsed.ctc ?? fixedPay + variablePay + retirals);
      return {
        format: 'json',
        company: String(parsed.company || parsed.employer || 'Unknown Entity').trim(),
        companyCin: String(parsed.companyCin || parsed.cin || '').trim().toUpperCase(),
        issuerEmail: String(parsed.issuerEmail || parsed.hrEmail || '').trim().toLowerCase(),
        designation: String(parsed.designation || parsed.role || 'SDE-1').trim(),
        fixedPay,
        variablePay,
        retirals,
        totalCtc,
        joiningDate: String(parsed.joiningDate || '2026-07-15').trim(),
        joiningWindowEnd: String(parsed.joiningWindowEnd || parsed.joiningDate || '2026-07-30').trim(),
        location: String(parsed.location || 'Bengaluru, KA').trim(),
        probationMonths: Number(parsed.probationMonths ?? 6),
        noticeDays: Number(parsed.noticeDays ?? 60),
        bondMonths: Number(parsed.bondMonths ?? 0),
        offerHash: String(parsed.offerHash || '').trim(),
        clauseText: String(parsed.clauseText || parsed.terms || text.slice(0, 400)),
        rawText: text
      };
    } catch {
      // Fall through to structured regex contract parser
    }
  }

  const pick = (regex, fallback = '') => {
    const m = regex.exec(text);
    return m ? m[1].trim() : fallback;
  };

  const company = pick(/(?:company|employer|organization)\s*[:\-]\s*([^\n\r]+)/i, 'Unverified Employer');
  const companyCin = pick(/(?:cin|corporate id|registration)\s*[:\-]\s*([A-Za-z0-9\-]+)/i, '').toUpperCase();
  const issuerEmail = pick(/(?:issuer|hr\s*email|from|contact)\s*[:\-]\s*([^\s,\n\r]+@[^\s,\n\r]+)/i, '');
  const designation = pick(/(?:designation|role|position|title)\s*[:\-]\s*([^\n\r]+)/i, 'SDE-1');

  const fixedPay = parseMonetaryLpa(pick(/(?:fixed(?:\s*pay|\s*ctc)?|base\s*salary)\s*[:\-]\s*([^\n\r]+)/i, '0'));
  const variablePay = parseMonetaryLpa(pick(/(?:variable(?:\s*pay|\s*bonus)?|performance\s*bonus)\s*[:\-]\s*([^\n\r]+)/i, '0'));
  const retirals = parseMonetaryLpa(pick(/(?:retirals?|pf|benefits|gratuity)\s*[:\-]\s*([^\n\r]+)/i, '0'));
  const totalRaw = pick(/(?:total\s*ctc|annual\s*ctc|gross\s*ctc|package)\s*[:\-]\s*([^\n\r]+)/i, '');
  const totalCtc = totalRaw ? parseMonetaryLpa(totalRaw) : Number((fixedPay + variablePay + retirals).toFixed(2));

  const joiningDate = pick(/(?:joining\s*(?:date|window)?|start\s*date|doj)\s*[:\-]\s*(\d{4}-\d{2}-\d{2})/i, '2026-07-15');
  const location = pick(/(?:work\s*location|location|office)\s*[:\-]\s*([^\n\r]+)/i, 'Bengaluru, KA');
  const offerHash = pick(/(?:offer\s*hash|certificate\s*id|verihire\s*id)\s*[:\-]\s*(VH-[A-Z0-9]+)/i, '');

  const probMatch = /(\d+)\s*[- ]?month[s]?\s*probation|probation\s*[:\-]\s*(\d+)\s*month/i.exec(text);
  const probationMonths = probMatch ? Number(probMatch[1] || probMatch[2]) : 6;

  const noticeMatch = /(\d+)\s*[- ]?day[s]?\s*(?:mutual\s*)?notice|notice(?:\s*period)?\s*[:\-]\s*(\d+)\s*day/i.exec(text);
  const noticeDays = noticeMatch ? Number(noticeMatch[1] || noticeMatch[2]) : 60;

  const bondMatch = /(\d+)\s*[- ]?(?:month|yr|year)[s]?\s*(?:mandatory\s*)?(?:service\s*)?bond|bond\s*[:\-]\s*(\d+)\s*month/i.exec(text);
  let bondMonths = bondMatch ? Number(bondMatch[1] || bondMatch[2]) : 0;
  if (bondMatch && /yr|year/i.test(bondMatch[0])) {
    bondMonths *= 12;
  }

  return {
    format: ext === 'pdf' ? 'pdf' : 'text',
    company,
    companyCin,
    issuerEmail: issuerEmail.toLowerCase(),
    designation,
    fixedPay,
    variablePay,
    retirals,
    totalCtc,
    joiningDate,
    joiningWindowEnd: joiningDate,
    location,
    probationMonths,
    noticeDays,
    bondMonths,
    offerHash,
    clauseText: text.slice(0, 600),
    rawText: text
  };
}

/**
 * 5-Point AI Forensic Document Analyzer:
 * 1. Arithmetic Integrity
 * 2. Domain Impersonation Check
 * 3. Statutory Clause Verification
 * 4. Entity Registration Validation
 * 5. Statistical Salary Outlier Alert
 * @param {object} offerInput
 * @param {{ companies: Array<object>, fraudReports: Array<object>, benchmarkRecords: Array<object>, offers: Array<object>, cache?: object, nowMs?: number }} context
 */
export function runFivePointForensicAudit(offerInput, context) {
  const companies = context?.companies || [];
  const fraudReports = context?.fraudReports || [];
  const benchmarkRecords = context?.benchmarkRecords || [];
  const existingOffers = context?.offers || [];
  const nowMs = context?.nowMs ?? Date.now();

  const fingerprint = sha256Hex(
    JSON.stringify({
      company: offerInput.company,
      companyCin: offerInput.companyCin,
      issuerEmail: offerInput.issuerEmail,
      designation: offerInput.designation,
      fixedPay: offerInput.fixedPay,
      variablePay: offerInput.variablePay,
      retirals: offerInput.retirals,
      totalCtc: offerInput.totalCtc,
      probationMonths: offerInput.probationMonths,
      noticeDays: offerInput.noticeDays,
      bondMonths: offerInput.bondMonths,
      clauseText: offerInput.clauseText,
      expiresAt: offerInput.expiresAt,
      companyCount: companies.length,
      fraudCount: fraudReports.length
    })
  );

  if (context?.cache) {
    const hit = context.cache.get(`forensic:${fingerprint}`);
    if (hit) {
      return hit;
    }
  }

  const fixed = Number(offerInput.fixedPay || 0);
  const variable = Number(offerInput.variablePay || 0);
  const retirals = Number(offerInput.retirals || 0);
  const total = Number(offerInput.totalCtc || 0);
  const componentSum = Number((fixed + variable + retirals).toFixed(2));
  const delta = Number(Math.abs(componentSum - total).toFixed(2));

  // 1. Arithmetic Integrity
  let check1;
  if (total <= 0 || fixed <= 0 || fixed < 0 || variable < 0 || retirals < 0) {
    check1 = {
      id: 'arithmetic',
      name: '1. Arithmetic Integrity',
      status: 'FAIL',
      penalty: 25,
      detail: `Invalid salary breakdown (Fixed=${fixed} LPA, Total=${total} LPA).`
    };
  } else if (delta > 0.05) {
    check1 = {
      id: 'arithmetic',
      name: '1. Arithmetic Integrity',
      status: 'FAIL',
      penalty: 28,
      detail: `Sum mismatch: Fixed (${fixed}) + Variable (${variable}) + Retirals (${retirals}) = ${componentSum} LPA vs Claimed Total CTC ${total} LPA (Δ ${delta} LPA).`
    };
  } else {
    check1 = {
      id: 'arithmetic',
      name: '1. Arithmetic Integrity',
      status: 'PASS',
      penalty: 0,
      detail: `Exact match: ${fixed} + ${variable} + ${retirals} = ${componentSum} LPA == ${total} LPA.`
    };
  }

  // 2. Domain Impersonation Check
  const issuerDomain = extractDomain(offerInput.issuerEmail);
  const registeredEntity =
    companies.find((c) => c.cin === String(offerInput.companyCin || '').toUpperCase()) ||
    companies.find((c) => c.name.toLowerCase() === String(offerInput.company || '').trim().toLowerCase());

  const blacklistedMatch = fraudReports.find(
    (r) =>
      r.status === 'Blacklist Confirmed' &&
      ((issuerDomain && r.subjectDomain === issuerDomain && issuerDomain !== 'gmail.com') ||
        (offerInput.issuerEmail && r.subjectContact.toLowerCase() === String(offerInput.issuerEmail).toLowerCase()) ||
        (offerInput.company && r.subjectName.toLowerCase() === String(offerInput.company).toLowerCase()))
  );

  const typosquatTarget = issuerDomain
    ? companies.find((c) => c.domain !== issuerDomain && levenshtein(c.domain, issuerDomain) <= 2)
    : null;

  let check2;
  if (!issuerDomain) {
    check2 = {
      id: 'domain',
      name: '2. Domain Impersonation Check',
      status: 'WARN',
      penalty: 12,
      detail: 'No corporate issuer email supplied; domain authenticity unconfirmed.'
    };
  } else if (blacklistedMatch) {
    check2 = {
      id: 'domain',
      name: '2. Domain Impersonation Check',
      status: 'FAIL',
      penalty: 35,
      detail: `Matched Blacklisted Fraud Actor (${blacklistedMatch.id}: ${blacklistedMatch.subjectContact}).`
    };
  } else if (FREE_OR_IMPERSONATION_DOMAINS.has(issuerDomain)) {
    check2 = {
      id: 'domain',
      name: '2. Domain Impersonation Check',
      status: 'FAIL',
      penalty: 30,
      detail: `Generic/free domain "@${issuerDomain}" masquerading as enterprise recruiter.`
    };
  } else if (typosquatTarget) {
    check2 = {
      id: 'domain',
      name: '2. Domain Impersonation Check',
      status: 'FAIL',
      penalty: 30,
      detail: `Lookalike typosquatted domain "@${issuerDomain}" closely imitates verified "${typosquatTarget.domain}".`
    };
  } else if (registeredEntity && registeredEntity.domain !== issuerDomain) {
    check2 = {
      id: 'domain',
      name: '2. Domain Impersonation Check',
      status: 'FAIL',
      penalty: 25,
      detail: `Issuer domain "@${issuerDomain}" does not match MCA-bound domain "@${registeredEntity.domain}".`
    };
  } else {
    check2 = {
      id: 'domain',
      name: '2. Domain Impersonation Check',
      status: 'PASS',
      penalty: 0,
      detail: `Authenticated corporate domain "@${issuerDomain}" aligned with employer identity.`
    };
  }

  // 3. Statutory Clause Verification
  const probation = Number(offerInput.probationMonths ?? 6);
  const notice = Number(offerInput.noticeDays ?? 60);
  const bond = Number(offerInput.bondMonths ?? 0);
  const clauseBlob = `${offerInput.clauseText || ''} ${offerInput.rawText || ''}`;

  const coercivePatterns = [
    { rx: /(?:security|training|verification|laptop)\s*(?:deposit|fee|charge)/i, label: 'Upfront security/verification fee' },
    { rx: /original\s*(?:degree|certificate|marksheet|passport)/i, label: 'Surrender of original academic/identity documents' },
    { rx: /non-?refundable\s*(?:fee|deposit)/i, label: 'Non-refundable candidate charge' }
  ];
  const matchedCoercion = coercivePatterns.filter((p) => p.rx.test(clauseBlob)).map((p) => p.label);

  let check3;
  if (matchedCoercion.length > 0 || bond > 12 || probation > 9 || notice > 120) {
    const reasons = [...matchedCoercion];
    if (bond > 12) reasons.push(`Coercive ${bond}-month bond`);
    if (probation > 9) reasons.push(`Excessive ${probation}-month probation`);
    if (notice > 120) reasons.push(`Restrictive ${notice}-day notice`);
    check3 = {
      id: 'statutory',
      name: '3. Statutory Clause Verification',
      status: 'FAIL',
      penalty: 25,
      detail: `Coercive statutory red flag(s): ${reasons.join('; ')}.`
    };
  } else if (bond > 0 || probation > 6 || notice > 90) {
    check3 = {
      id: 'statutory',
      name: '3. Statutory Clause Verification',
      status: 'WARN',
      penalty: 10,
      detail: `Elevated lock-in terms (Probation=${probation}m, Notice=${notice}d, Bond=${bond}m).`
    };
  } else {
    check3 = {
      id: 'statutory',
      name: '3. Statutory Clause Verification',
      status: 'PASS',
      penalty: 0,
      detail: `Balanced terms (Probation=${probation}m, Notice=${notice}d, Zero bond/deposits).`
    };
  }

  // 4. Entity Registration Validation (MCA / CIN)
  const cin = String(offerInput.companyCin || '').trim().toUpperCase();
  const matchedByCin = companies.find((c) => c.cin === cin);
  const matchedByName = companies.find((c) =>
    String(offerInput.company || '').trim().toLowerCase().includes(c.name.toLowerCase().replace(/\s+(pvt\s+ltd|ltd)$/i, ''))
  );

  let check4;
  if (!cin || !CIN_REGEX.test(cin)) {
    check4 = {
      id: 'entity',
      name: '4. Entity Registration Validation',
      status: 'FAIL',
      penalty: 20,
      detail: cin ? `Malformed MCA CIN "${cin}" (failed RoC format check).` : 'Missing MCA Corporate Identity Number (CIN).'
    };
  } else if (!matchedByCin) {
    check4 = {
      id: 'entity',
      name: '4. Entity Registration Validation',
      status: 'WARN',
      penalty: 15,
      detail: `CIN ${cin} passes syntax check but is absent from VeriHire Verified MCA Registry.`
    };
  } else if (!matchedByCin.verified || matchedByCin.status !== 'Active') {
    check4 = {
      id: 'entity',
      name: '4. Entity Registration Validation',
      status: 'FAIL',
      penalty: 25,
      detail: `Entity ${matchedByCin.name} (${cin}) status is "${matchedByCin.status}".`
    };
  } else if (matchedByName && matchedByName.cin !== matchedByCin.cin) {
    check4 = {
      id: 'entity',
      name: '4. Entity Registration Validation',
      status: 'FAIL',
      penalty: 25,
      detail: `Company name mismatch: claimed "${offerInput.company}" vs CIN belongs to "${matchedByCin.name}".`
    };
  } else {
    check4 = {
      id: 'entity',
      name: '4. Entity Registration Validation',
      status: 'PASS',
      penalty: 0,
      detail: `Active MCA entity verified: ${matchedByCin.name} (${matchedByCin.roc}).`
    };
  }

  // 5. Statistical Salary Outlier Alert
  const ref = getRoleSalaryReference(offerInput.designation, benchmarkRecords, existingOffers);
  let check5;
  if (!ref || total <= 0) {
    check5 = {
      id: 'outlier',
      name: '5. Statistical Salary Outlier Alert',
      status: 'WARN',
      penalty: 5,
      detail: 'Insufficient role benchmark data for statistical verification.'
    };
  } else {
    const iqr = Math.max(2.0, (ref.p75 || ref.median) - (ref.p25 || ref.median * 0.7));
    const upperOutlierThreshold = Number(Math.max(ref.p75 * 1.8, ref.median + 2.5 * iqr).toFixed(2));
    const lowerOutlierThreshold = Number(Math.max(1.8, ref.p25 * 0.35).toFixed(2));

    if (total > upperOutlierThreshold) {
      check5 = {
        id: 'outlier',
        name: '5. Statistical Salary Outlier Alert',
        status: 'FAIL',
        penalty: 20,
        detail: `Extreme compensation spike: ${total} LPA exceeds ${ref.role} upper bound (${upperOutlierThreshold} LPA vs P75=${ref.p75} LPA).`
      };
    } else if (total < lowerOutlierThreshold) {
      check5 = {
        id: 'outlier',
        name: '5. Statistical Salary Outlier Alert',
        status: 'WARN',
        penalty: 10,
        detail: `Unusually low compensation (${total} LPA vs ${ref.role} P25=${ref.p25} LPA); verify full-time validity.`
      };
    } else {
      check5 = {
        id: 'outlier',
        name: '5. Statistical Salary Outlier Alert',
        status: 'PASS',
        penalty: 0,
        detail: `Within ${ref.role} market distribution (P25=${ref.p25}, Median=${ref.median}, P75=${ref.p75} LPA).`
      };
    }
  }

  const checks = [check1, check2, check3, check4, check5];
  const totalPenalty = checks.reduce((sum, c) => sum + c.penalty, 0);
  const score = Math.max(0, 100 - totalPenalty);
  const failCount = checks.filter((c) => c.status === 'FAIL').length;
  const warnCount = checks.filter((c) => c.status === 'WARN').length;

  // Determine Integrity Badge
  let badge = INTEGRITY_BADGES.VERIFIED;
  const expiresMs = offerInput.expiresAt ? Date.parse(offerInput.expiresAt) : NaN;
  const isExpired =
    Number.isFinite(expiresMs) &&
    expiresMs < nowMs &&
    offerInput.lifecycleStatus !== 'Accepted' &&
    offerInput.lifecycleStatus !== 'Joined';

  if (failCount >= 2 || score < 60 || check1.status === 'FAIL' && check2.status === 'FAIL') {
    badge = INTEGRITY_BADGES.FORGERY;
  } else if (failCount === 1 || score < 78) {
    badge = INTEGRITY_BADGES.FORGERY;
  } else if (isExpired) {
    badge = INTEGRITY_BADGES.LAPSED;
  } else if (warnCount >= 1 || score < 95) {
    badge = INTEGRITY_BADGES.PENDING;
  }

  const report = {
    fingerprint,
    score,
    badge,
    failCount,
    warnCount,
    checks
  };

  if (context?.cache) {
    context.cache.set(`forensic:${fingerprint}`, report);
  }
  return report;
}

/**
 * Dual-Offer Collision Radar:
 * Detects candidates holding 2+ active Accepted/Joined offers or overlapping joining windows.
 * @param {Array<object>} offers
 * @param {Array<object>} candidates
 * @returns {Array<object>}
 */
export function detectDualOfferCollisions(offers = [], candidates = []) {
  const byCandidate = new Map();
  for (const offer of offers) {
    if (!offer.candidateId) continue;
    if (offer.lifecycleStatus === 'Accepted' || offer.lifecycleStatus === 'Joined' || offer.lifecycleStatus === 'Under Review') {
      if (!byCandidate.has(offer.candidateId)) {
        byCandidate.set(offer.candidateId, []);
      }
      byCandidate.get(offer.candidateId).push(offer);
    }
  }

  const collisions = [];
  for (const [candidateId, list] of byCandidate.entries()) {
    const committed = list.filter((o) => o.lifecycleStatus === 'Accepted' || o.lifecycleStatus === 'Joined');
    const underReview = list.filter((o) => o.lifecycleStatus === 'Under Review');
    const cand = candidates.find((c) => c.id === candidateId);

    if (committed.length >= 2) {
      let minDateGapDays = Infinity;
      for (let i = 0; i < committed.length; i++) {
        for (let j = i + 1; j < committed.length; j++) {
          const d1 = Date.parse(committed[i].joiningDate);
          const d2 = Date.parse(committed[j].joiningDate);
          if (Number.isFinite(d1) && Number.isFinite(d2)) {
            const gapDays = Math.abs(Math.round((d1 - d2) / 86400000));
            minDateGapDays = Math.min(minDateGapDays, gapDays);
          }
        }
      }
      const isDateOverlap = minDateGapDays <= 30;
      collisions.push({
        candidateId,
        candidateName: cand?.name || candidateId,
        severity: 'CRITICAL',
        reason: isDateOverlap
          ? `${committed.length} simultaneous accepted/joined offers with overlapping joining window (${minDateGapDays}d gap).`
          : `${committed.length} simultaneous active accepted/joined offers held concurrently.`,
        minDateGapDays: Number.isFinite(minDateGapDays) ? minDateGapDays : null,
        conflictingOffers: committed
      });
    } else if (committed.length === 1 && underReview.length >= 1) {
      const acceptedOffer = committed[0];
      const overlappingReview = underReview.filter((rev) => {
        const d1 = Date.parse(acceptedOffer.joiningDate);
        const d2 = Date.parse(rev.joiningDate);
        return Number.isFinite(d1) && Number.isFinite(d2) && Math.abs((d1 - d2) / 86400000) <= 30;
      });
      if (overlappingReview.length > 0) {
        collisions.push({
          candidateId,
          candidateName: cand?.name || candidateId,
          severity: 'WATCH',
          reason: `1 accepted offer + ${overlappingReview.length} overlapping offer(s) under active review.`,
          minDateGapDays: 0,
          conflictingOffers: [acceptedOffer, ...overlappingReview]
        });
      }
    }
  }

  return collisions.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'CRITICAL' ? -1 : 1));
}
