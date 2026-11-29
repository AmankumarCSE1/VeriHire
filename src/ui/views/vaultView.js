import {
  createScopedBuilder,
  announce,
  formatLpa,
  formatShortDate,
  badgeClassForIntegrity,
  badgeClassForLifecycle
} from '../dom.js';
import { mintOfferCertificate } from '../../core/security.js';
import { INTEGRITY_BADGES } from '../../core/store.js';
import {
  PASSPORT_MODES,
  projectZeroKnowledgePassport,
  createRecruiterGrant,
  transitionOfferLifecycle
} from '../../engine/passport.js';
import { parseOfferDocument, runFivePointForensicAudit } from '../../engine/forensics.js';

const SAMPLE_DOCUMENTS = Object.freeze({
  clean: `Company: ZetaCore Systems Pvt Ltd
CIN: U72900KA2019PTC128412
Issuer: offers@zetacore.in
Designation: SDE-1
Fixed Pay: 14.50 LPA
Variable Pay: 1.50 LPA
Retirals: 0.50 LPA
Total CTC: 16.50 LPA
Joining Date: 2026-08-03
Work Location: Bengaluru, KA (Hybrid)
Terms: 6 months probation, 60 days mutual notice period, zero employment bond.`,
  tampered: `Company: ZetaCore Systems Pvt Ltd
CIN: U72900KA2019PTC128412
Issuer: offers@zetacore.in
Designation: SDE-1
Fixed Pay: 12.00 LPA
Variable Pay: 2.00 LPA
Retirals: 0.50 LPA
Total CTC: 23.00 LPA
Joining Date: 2026-07-20
Work Location: Bengaluru, KA
Terms: 6 months probation, 60 days mutual notice period.`,
  spoofed: `Company: FinPulse Technologies Ltd
CIN: U99999MH2025PTC000000
Issuer: finpulse-careers@gmail.com
Designation: Product Analyst
Fixed Pay: 10.00 LPA
Variable Pay: 2.00 LPA
Retirals: 0.00 LPA
Total CTC: 34.00 LPA
Joining Date: 2026-07-10
Work Location: Remote
Terms: 12 months probation, 120 days notice period, 24 month mandatory bond. Candidate must pay ₹25,000 security deposit and submit original degree certificates.`
});

export function renderVaultView(container, appCtx) {
  const { store, registry, state, uiState, navigate } = appCtx;
  const h = createScopedBuilder(registry, 'view');
  const candidates = state.candidates;
  const candidate = candidates.find((c) => c.id === state.activeCandidateId) || candidates[0];
  const candOffers = state.offers.filter((o) => o.candidateId === candidate.id);

  const viewerCin = uiState.passportPreviewCin || '';
  const passport = projectZeroKnowledgePassport(candidate, state.offers, {
    viewerEmployerCin: viewerCin
  });

  const header = h(
    'div',
    { className: 'view-header' },
    h(
      'div',
      null,
      h('h2', { className: 'view-title' }, 'Module 1: Candidate Career Vault & Compensation Passports'),
      h(
        'p',
        { className: 'view-desc' },
        'Manage offer lifecycle transitions, Zero-Knowledge Compensation Passports, and multi-format contract ingestion.'
      )
    ),
    h(
      'div',
      { className: 'btn-row' },
      h('label', { htmlFor: 'cand-select', className: 'sr-only' }, 'Active Candidate Dossier'),
      h(
        'select',
        {
          id: 'cand-select',
          'aria-label': 'Active Candidate Dossier',
          value: candidate.id,
          listeners: {
            change: (ev) => {
              store.mutate((draft) => {
                draft.activeCandidateId = ev.target.value;
              });
              announce(`Switched dossier to ${ev.target.value}`);
            }
          }
        },
        candidates.map((c) =>
          h('option', { value: c.id, selected: c.id === candidate.id }, `${c.name} (${c.id}) — ${c.institution}`)
        )
      )
    )
  );

  // Dossier Offers Card
  const offerRows = candOffers.map((offer) => {
    const canReview = offer.lifecycleStatus === 'Issued';
    const canAccept = offer.lifecycleStatus === 'Issued' || offer.lifecycleStatus === 'Under Review';
    const canDecline = offer.lifecycleStatus === 'Issued' || offer.lifecycleStatus === 'Under Review';
    const canWithdraw =
      offer.lifecycleStatus === 'Issued' ||
      offer.lifecycleStatus === 'Under Review' ||
      offer.lifecycleStatus === 'Accepted';

    const updateLifecycle = (nextStatus, note) => {
      try {
        store.mutate(
          (draft) => {
            const target = draft.offers.find((o) => o.id === offer.id);
            transitionOfferLifecycle(target, nextStatus, {
              actor: candidate.id,
              note
            });
          },
          {
            category: 'LIFECYCLE_CHANGE',
            actor: candidate.id,
            subjectId: offer.offerHash || offer.id,
            summary: `Candidate updated ${offer.id} (${offer.company}) to "${nextStatus}".`
          }
        );
        announce(`Offer ${offer.id} moved to ${nextStatus}`);
      } catch (err) {
        announce(err.message);
      }
    };

    return h(
      'tr',
      null,
      h(
        'td',
        null,
        h('strong', null, offer.company),
        h('div', { className: 'muted-text' }, `${offer.designation} · ${offer.location}`),
        h('div', { className: 'mono' }, `${offer.offerHash} · ${offer.issuerEmail}`)
      ),
      h(
        'td',
        null,
        h('strong', null, formatLpa(offer.totalCtc)),
        h(
          'div',
          { className: 'muted-text' },
          `Fix ${offer.fixedPay} + Var ${offer.variablePay} + Ret ${offer.retirals}`
        )
      ),
      h(
        'td',
        null,
        h('div', null, `${formatShortDate(offer.joiningDate)}`),
        h('div', { className: 'muted-text' }, `Window -> ${formatShortDate(offer.joiningWindowEnd)}`)
      ),
      h(
        'td',
        null,
        h('div', null, h('span', { className: badgeClassForIntegrity(offer.integrityStatus) }, offer.integrityStatus)),
        h('div', { className: 'btn-row' }, h('span', { className: badgeClassForLifecycle(offer.lifecycleStatus) }, offer.lifecycleStatus)),
        h(
          'details',
          null,
          h('summary', null, `Audit Trail (${(offer.auditStamps || []).length})`),
          h(
            'ul',
            null,
            (offer.auditStamps || []).map((st) =>
              h('li', null, `${formatShortDate(st.timestamp)} [${st.to}] by ${st.actor}: ${st.note}`)
            )
          )
        )
      ),
      h(
        'td',
        null,
        h(
          'div',
          { className: 'btn-row' },
          canReview &&
            h(
              'button',
              {
                type: 'button',
                className: 'btn btn-sm btn-outline',
                listeners: { click: () => updateLifecycle('Under Review', 'Moved under candidate evaluation.') }
              },
              'Review'
            ),
          canAccept &&
            h(
              'button',
              {
                type: 'button',
                className: 'btn btn-sm btn-primary',
                listeners: { click: () => updateLifecycle('Accepted', 'Digitally accepted by candidate.') }
              },
              'Accept'
            ),
          canDecline &&
            h(
              'button',
              {
                type: 'button',
                className: 'btn btn-sm btn-ghost',
                listeners: { click: () => updateLifecycle('Declined', 'Candidate declined offer.') }
              },
              'Decline'
            ),
          canWithdraw &&
            h(
              'button',
              {
                type: 'button',
                className: 'btn btn-sm btn-danger',
                listeners: { click: () => updateLifecycle('Withdrawn', 'Candidate withdrew commitment.') }
              },
              'Withdraw'
            ),
          h(
            'button',
            {
              type: 'button',
              className: 'btn btn-sm btn-outline',
              listeners: {
                click: () => {
                  uiState.selectedForensicOfferId = offer.id;
                  uiState.customForensicDraft = null;
                  navigate('forensics');
                }
              }
            },
            'Audit'
          )
        )
      )
    );
  });

  const dossierCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, `Candidate Offer Dossier — ${candidate.name}`),
      h('span', { className: 'badge badge-neutral' }, `${candOffers.length} Offer(s)`)
    ),
    candOffers.length === 0
      ? h('p', { className: 'muted-text' }, 'No offers in this candidate dossier yet.')
      : h(
          'div',
          { className: 'table-wrap' },
          h(
            'table',
            null,
            h(
              'thead',
              null,
              h(
                'tr',
                null,
                h('th', { scope: 'col' }, 'Employer & Role'),
                h('th', { scope: 'col' }, 'CTC Breakdown'),
                h('th', { scope: 'col' }, 'Joining Window'),
                h('th', { scope: 'col' }, 'Integrity & Lifecycle'),
                h('th', { scope: 'col' }, 'Lifecycle Actions')
              )
            ),
            h('tbody', null, offerRows)
          )
        )
  );

  // Zero-Knowledge Compensation Passport Card
  const modeOptions = [
    {
      id: PASSPORT_MODES.ANONYMOUS,
      title: 'Anonymous Mode',
      desc: 'Confirms a verified offer exists without revealing company or pay.'
    },
    {
      id: PASSPORT_MODES.BAND,
      title: 'Band Sharing Mode',
      desc: 'Discloses industry compensation tier (e.g. Tier A: 14-18 LPA) without exact pay.'
    },
    {
      id: PASSPORT_MODES.EXPLICIT,
      title: 'Explicit Recruiter Grant',
      desc: 'Requires 48-hour temporary viewing pass for authorized HR.'
    }
  ];

  const grantEmployerSelectId = 'grant-employer-select';
  const grantEmailInputId = 'grant-email-input';

  const activeGrants = (candidate.grants || []).filter((g) => !g.revoked && Date.parse(g.expiresAt) > Date.now());

  const passportCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, 'Zero-Knowledge Compensation Passport'),
      h('span', { className: 'badge badge-ok' }, `Mode: ${candidate.passportMode}`)
    ),
    h(
      'div',
      { className: 'radio-grid', role: 'radiogroup', 'aria-label': 'Passport Privacy Mode' },
      modeOptions.map((opt) =>
        h(
          'label',
          {
            className: `radio-card ${candidate.passportMode === opt.id ? 'radio-card-active' : ''}`
          },
          h('input', {
            type: 'radio',
            name: 'passport-mode',
            value: opt.id,
            checked: candidate.passportMode === opt.id,
            listeners: {
              change: () => {
                store.mutate(
                  (draft) => {
                    const target = draft.candidates.find((c) => c.id === candidate.id);
                    target.passportMode = opt.id;
                  },
                  {
                    category: 'PASSPORT_MODE',
                    actor: candidate.id,
                    subjectId: candidate.id,
                    summary: `Passport access barrier updated to ${opt.id}.`
                  }
                );
                announce(`Passport mode set to ${opt.id}`);
              }
            }
          }),
          h('div', null, h('strong', null, opt.title), h('div', { className: 'muted-text' }, opt.desc))
        )
      )
    ),
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: grantEmployerSelectId }, 'Authorize Verified Employer (48h Pass)'),
        h(
          'select',
          { id: grantEmployerSelectId },
          state.companies
            .filter((c) => c.verified)
            .map((c) => h('option', { value: c.cin }, `${c.name} (${c.domain})`))
        )
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: grantEmailInputId }, 'Authorized HR Email'),
        h('input', {
          id: grantEmailInputId,
          type: 'email',
          placeholder: 'recruiter@company.in',
          value: 'talent-audit@finpulse.co.in'
        })
      )
    ),
    h(
      'div',
      { className: 'btn-row' },
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          listeners: {
            click: () => {
              const sel = document.getElementById(grantEmployerSelectId);
              const emailEl = document.getElementById(grantEmailInputId);
              const comp = state.companies.find((c) => c.cin === sel.value);
              if (!comp) return;
              const grant = createRecruiterGrant(candidate, {
                employerCin: comp.cin,
                employerName: comp.name,
                recruiterEmail: emailEl.value || `hr@${comp.domain}`
              });
              store.mutate(
                (draft) => {
                  const target = draft.candidates.find((c) => c.id === candidate.id);
                  target.grants.push(grant);
                  target.passportMode = PASSPORT_MODES.EXPLICIT;
                },
                {
                  category: 'PASSPORT_GRANT',
                  actor: candidate.id,
                  subjectId: grant.grantId,
                  summary: `Issued 48h Explicit Viewing Pass (${grant.grantId}) to ${comp.name}.`
                }
              );
              uiState.passportPreviewCin = comp.cin;
              announce(`Issued 48h grant ${grant.grantId} to ${comp.name}`);
            }
          }
        },
        'Mint 48h Explicit Grant'
      )
    ),
    activeGrants.length > 0 &&
      h(
        'div',
        { className: 'stack' },
        h('h3', { className: 'kpi-label' }, 'Active 48-Hour Passes'),
        activeGrants.map((g) => {
          const hrsLeft = Math.max(0, Math.round((Date.parse(g.expiresAt) - Date.now()) / 3600000));
          return h(
            'div',
            { className: 'check-item' },
            h(
              'div',
              { className: 'check-item-head' },
              h('strong', null, `${g.employerName} (${g.grantId})`),
              h('span', { className: 'badge badge-ok' }, `${hrsLeft}h remaining`)
            ),
            h(
              'div',
              { className: 'btn-row' },
              h('span', { className: 'muted-text' }, `HR: ${g.recruiterEmail} · Expires ${g.expiresAt.slice(0, 16)}`),
              h(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-sm btn-danger',
                  listeners: {
                    click: () => {
                      store.mutate(
                        (draft) => {
                          const target = draft.candidates.find((c) => c.id === candidate.id);
                          const item = target.grants.find((x) => x.grantId === g.grantId);
                          if (item) item.revoked = true;
                        },
                        {
                          category: 'PASSPORT_REVOKE',
                          actor: candidate.id,
                          subjectId: g.grantId,
                          summary: `Revoked 48h Pass ${g.grantId} (${g.employerName}).`
                        }
                      );
                      announce(`Revoked pass ${g.grantId}`);
                    }
                  }
                },
                'Revoke'
              )
            )
          );
        })
      ),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'passport-preview-viewer' }, 'Simulate External Verifier Perspective'),
      h(
        'select',
        {
          id: 'passport-preview-viewer',
          value: viewerCin,
          listeners: {
            change: (ev) => {
              uiState.passportPreviewCin = ev.target.value;
              appCtx.rerender();
            }
          }
        },
        [
          h('option', { value: '', selected: viewerCin === '' }, 'Unauthenticated / Generic Recruiter'),
          ...state.companies
            .filter((c) => c.verified)
            .map((c) => h('option', { value: c.cin, selected: viewerCin === c.cin }, `${c.name} (${c.cin})`))
        ]
      )
    ),
    h(
      'div',
      { className: `callout ${passport.grantValid || passport.verifiedOfferExists ? 'callout-ok' : 'callout-warn'}` },
      h('div', null, h('strong', null, `External Output (${passport.mode}): `), passport.summary),
      h('pre', { className: 'mono' }, JSON.stringify(passport, null, 2))
    )
  );

  // Document Ingestion & Parser Card
  const parsedDraft = uiState.ingestedOfferDraft;
  const ingestionCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'Document Ingestion & Contract Parser (.pdf, .txt, .json)')),
    h(
      'div',
      { className: 'btn-row' },
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm btn-outline',
          listeners: {
            click: () => {
              uiState.ingestedRawText = SAMPLE_DOCUMENTS.clean;
              uiState.ingestedFilename = 'zetacore_sde1_offer.txt';
              appCtx.rerender();
            }
          }
        },
        'Load Clean Enterprise Offer'
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm btn-outline',
          listeners: {
            click: () => {
              uiState.ingestedRawText = SAMPLE_DOCUMENTS.tampered;
              uiState.ingestedFilename = 'tampered_ctc_offer.txt';
              appCtx.rerender();
            }
          }
        },
        'Load Arithmetic Tampered Offer'
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm btn-danger',
          listeners: {
            click: () => {
              uiState.ingestedRawText = SAMPLE_DOCUMENTS.spoofed;
              uiState.ingestedFilename = 'spoofed_agency_offer.txt';
              appCtx.rerender();
            }
          }
        },
        'Load Spoofed Agency Scam'
      )
    ),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'ingest-file' }, 'Upload Offer Letter File (.pdf, .txt, .json)'),
      h('input', {
        id: 'ingest-file',
        type: 'file',
        accept: '.pdf,.txt,.json',
        listeners: {
          change: async (ev) => {
            const file = ev.target.files?.[0];
            if (!file) return;
            const buf = new Uint8Array(await file.arrayBuffer());
            const textContent = file.name.toLowerCase().endsWith('.pdf')
              ? ''
              : new TextDecoder().decode(buf);
            const parsed = await parseOfferDocument({
              filename: file.name,
              textContent,
              rawBytes: buf
            });
            uiState.ingestedFilename = file.name;
            uiState.ingestedRawText = parsed.rawText || textContent;
            uiState.ingestedOfferDraft = parsed;
            announce(`Parsed uploaded document ${file.name}`);
            appCtx.rerender();
          }
        }
      })
    ),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'ingest-text' }, 'Or Paste Contract / Offer Text or JSON'),
      h('textarea', {
        id: 'ingest-text',
        placeholder: 'Paste offer letter fields (Company, CIN, Issuer, Designation, Fixed Pay, Variable Pay, Retirals, Total CTC, Joining Date, Terms)...',
        value: uiState.ingestedRawText || SAMPLE_DOCUMENTS.clean,
        listeners: {
          input: (ev) => {
            uiState.ingestedRawText = ev.target.value;
          }
        }
      })
    ),
    h(
      'div',
      { className: 'btn-row' },
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          listeners: {
            click: async () => {
              const raw = document.getElementById('ingest-text').value;
              const parsed = await parseOfferDocument({
                filename: uiState.ingestedFilename || 'pasted-offer.txt',
                textContent: raw
              });
              uiState.ingestedRawText = raw;
              uiState.ingestedOfferDraft = parsed;
              announce(`Parsed breakdown for ${parsed.company}`);
              appCtx.rerender();
            }
          }
        },
        'Parse & Verify Breakdown'
      )
    ),
    parsedDraft &&
      renderParsedBreakdown(h, parsedDraft, store, state, candidate, uiState, navigate)
  );

  const registerCandidateCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'Register Additional Candidate Profile')),
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'new-cand-name' }, 'Candidate Full Name'),
        h('input', { id: 'new-cand-name', type: 'text', placeholder: 'e.g. Kavya Sharma' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'new-cand-inst' }, 'Institution & Program'),
        h('input', { id: 'new-cand-inst', type: 'text', placeholder: 'e.g. BITS Pilani — B.E. CS (2026)' })
      )
    ),
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-outline',
        listeners: {
          click: () => {
            const nameEl = document.getElementById('new-cand-name');
            const instEl = document.getElementById('new-cand-inst');
            const name = nameEl.value.trim();
            if (!name) return;
            const id = `CAND-${101 + state.candidates.length}`;
            store.mutate(
              (draft) => {
                draft.candidates.push({
                  id,
                  name,
                  institution: instEl.value.trim() || 'Partner University (2026)',
                  passportMode: PASSPORT_MODES.ANONYMOUS,
                  grants: []
                });
                draft.activeCandidateId = id;
              },
              {
                category: 'CANDIDATE_REGISTERED',
                actor: 'PlacementAdmin',
                subjectId: id,
                summary: `Registered candidate dossier ${id} with default Anonymous Passport.`
              }
            );
            announce(`Registered candidate ${name}`);
          }
        }
      },
      'Create Protected Dossier'
    )
  );

  container.replaceChildren(header, dossierCard, h('div', { className: 'grid-2' }, passportCard, ingestionCard), registerCandidateCard);
}

function renderParsedBreakdown(h, parsed, store, state, candidate, uiState, navigate) {
  const report = runFivePointForensicAudit(parsed, {
    companies: state.companies,
    fraudReports: state.fraudReports,
    benchmarkRecords: state.benchmarkRecords,
    offers: state.offers,
    cache: store.getCache()
  });

  return h(
    'div',
    { className: 'callout callout-info' },
    h(
      'div',
      { className: 'check-item-head' },
      h('strong', null, `Instant Breakdown: ${parsed.company} — ${parsed.designation}`),
      h('span', { className: badgeClassForIntegrity(report.badge) }, `${report.badge} (${report.score}/100)`)
    ),
    h(
      'p',
      { className: 'muted-text' },
      `Fixed ${parsed.fixedPay} + Variable ${parsed.variablePay} + Retirals ${parsed.retirals} = ${(parsed.fixedPay + parsed.variablePay + parsed.retirals).toFixed(2)} LPA | Claimed CTC: ${parsed.totalCtc} LPA | Issuer: ${parsed.issuerEmail || 'N/A'} | CIN: ${parsed.companyCin || 'Missing'}`
    ),
    h(
      'div',
      { className: 'btn-row' },
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm btn-primary',
          listeners: {
            click: () => {
              const id = `OFR-${9001 + state.offers.length}`;
              const nowIso = new Date().toISOString();
              const baseOffer = {
                id,
                candidateId: candidate.id,
                company: parsed.company,
                companyCin: parsed.companyCin || 'UNVERIFIED',
                issuerEmail: parsed.issuerEmail || 'unknown@unverified',
                designation: parsed.designation,
                fixedPay: parsed.fixedPay,
                variablePay: parsed.variablePay,
                retirals: parsed.retirals,
                totalCtc: parsed.totalCtc,
                joiningDate: parsed.joiningDate,
                joiningWindowEnd: parsed.joiningWindowEnd,
                location: parsed.location,
                probationMonths: parsed.probationMonths,
                noticeDays: parsed.noticeDays,
                bondMonths: parsed.bondMonths,
                clauseText: parsed.clauseText,
                lifecycleStatus: 'Under Review',
                integrityStatus: report.badge,
                issuedAt: nowIso,
                acceptedAt: null,
                expiresAt: '2026-12-31',
                nonce: id
              };
              const cert =
                report.badge === INTEGRITY_BADGES.VERIFIED
                  ? mintOfferCertificate(baseOffer)
                  : { offerHash: parsed.offerHash || 'VH-UNVER', certificateDigest: 'UNVERIFIED-UPLOAD' };
              store.mutate(
                (draft) => {
                  draft.offers.unshift({
                    ...baseOffer,
                    ...cert,
                    auditStamps: [
                      {
                        from: null,
                        to: 'Under Review',
                        actor: candidate.id,
                        timestamp: nowIso,
                        note: `Ingested (${parsed.format.toUpperCase()}) & audited: ${report.badge}`
                      }
                    ]
                  });
                },
                {
                  category: 'DOCUMENT_INGESTED',
                  actor: candidate.id,
                  subjectId: id,
                  summary: `Ingested ${parsed.company} offer (${report.badge}, Score ${report.score}/100).`
                }
              );
              uiState.selectedForensicOfferId = id;
              announce(`Saved parsed offer ${id} to candidate vault`);
            }
          }
        },
        'Save to Candidate Vault'
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm btn-outline',
          listeners: {
            click: () => {
              uiState.customForensicDraft = parsed;
              navigate('forensics');
            }
          }
        },
        'Open 5-Point Forensic Analyzer'
      )
    )
  );
}
