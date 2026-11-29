import { SESSION_VAULT } from './security.js';

const GEMINI_ENDPOINT =
  'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent';

/**
 * Request an optional AI forensic narrative using the RAM-only SESSION_VAULT key.
 * Falls back cleanly with zero errors when offline or when no API key is mounted.
 * @param {object} forensicReport
 * @param {object} offerSnapshot
 * @returns {Promise<{ usedGemini: boolean, summary: string, model: string }>}
 */
export async function generateForensicNarrative(forensicReport, offerSnapshot) {
  if (!SESSION_VAULT.hasKey()) {
    return {
      usedGemini: false,
      model: 'VeriHire Deterministic Forensic Engine v2.4',
      summary: buildDeterministicSummary(forensicReport, offerSnapshot)
    };
  }

  try {
    const prompt = [
      'You are a Principal Recruitment Fraud & Document Forensics Analyst.',
      'Provide a concise 3-sentence executive verdict on this offer audit.',
      'Never ask for or invent personal info. Focus on arithmetic, domain trust, statutory clauses, CIN match, and salary outlier signals.',
      `Score: ${forensicReport.score}/100 | Badge: ${forensicReport.badge}`,
      `Company: ${offerSnapshot.company} | Role: ${offerSnapshot.designation} | Total CTC: ${offerSnapshot.totalCtc} LPA`,
      `Findings: ${forensicReport.checks.map((c) => `${c.name}: ${c.status} (${c.detail})`).join(' ; ')}`
    ].join('\n');

    const text = await SESSION_VAULT.withKey(async (apiKey) => {
      const response = await fetch(GEMINI_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': apiKey
        },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            temperature: 0.2,
            maxOutputTokens: 220
          }
        })
      });
      if (!response.ok) {
        throw new Error(`Gemini HTTP ${response.status}`);
      }
      const data = await response.json();
      const candidateText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!candidateText) {
        throw new Error('Empty Gemini response');
      }
      return candidateText.trim();
    });

    return {
      usedGemini: true,
      model: 'Gemini 2.5 Flash (Ephemeral RAM Vault)',
      summary: text
    };
  } catch (err) {
    return {
      usedGemini: false,
      model: 'VeriHire Deterministic Forensic Engine v2.4 (Fallback)',
      summary: `${buildDeterministicSummary(forensicReport, offerSnapshot)} [Live AI note: ${err.message}]`
    };
  }
}

function buildDeterministicSummary(report, offer) {
  const failed = report.checks.filter((c) => c.status === 'FAIL');
  const warned = report.checks.filter((c) => c.status === 'WARN');
  if (failed.length === 0 && warned.length === 0) {
    return `${offer.company} (${offer.designation}) passed all 5 forensic checks (${report.score}/100) with verified arithmetic, authentic corporate entity alignment, and balanced statutory clauses.`;
  }
  const issues = [...failed, ...warned].map((c) => `${c.name}: ${c.detail}`).join(' | ');
  return `Forensic review flagged ${failed.length} critical failure(s) and ${warned.length} warning(s) (${report.score}/100): ${issues}`;
}
