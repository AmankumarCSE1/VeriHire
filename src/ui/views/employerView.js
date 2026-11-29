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
  verifyOfferByHash,
  evaluateCrossOfferRiskQuery,
  transitionOfferLifecycle
} from '../../engine/passport.js';

export function renderEmployerView(container, appCtx) {
  const { store, registry, state, uiState } = appCtx;
  const h = createScopedBuilder(registry, 'view');

  const verifiedCompanies = state.companies.filter((c) => c.verified);
  const employer =
    verifiedCompanies.find((c) => c.cin === state.activeEmployerCin) || verifiedCompanies[0];

  const employerOffers = state.offers.filter((o) => o.companyCin === employer.cin);

  const header = h(
    'div',
    { className: 'view-header' },
    h(
      'div',
      null,
      h('h2', { className: 'view-title' }, 'Module 2: Employer Trust Portal & Verifiable Offer Registry'),
      h(
        'p',
        { className: 'view-desc' },
        'Verified MCA/CIN corporate identity, cryptographic VH-XXXXX offer minting, consent-gated cross-offer risk queries, and hiring pipeline controls.'
      )
    ),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'employer-select' }, 'Active Verified Employer'),
      h(
        'select',
        {
          id: 'employer-select',
          value: employer.cin,
          listeners: {
            change: (ev) => {
              store.mutate((draft) => {
                draft.activeEmployerCin = ev.target.value;
              });
              uiState.crossOfferResult = null;
              announce(`Switched active employer to ${ev.target.value}`);
            }
          }
        },
        verifiedCompanies.map((c) =>
          h('option', { value: c.cin, selected: c.cin === employer.cin }, `${c.name} (${c.cin})`)
        )
      )
    )
  );

  // Corporate Identity & Verification Card
  const identityCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, 'Verified Corporate Identity Stamp'),
      h('span', { className: 'badge badge-ok' }, 'MCA / ROC Verified ✅')
    ),
    h(
      'div',
      { className: 'callout callout-ok' },
      h('div', null, h('strong', null, employer.name), ` — ${employer.industry}`),
      h('div', { className: 'mono' }, `CIN: ${employer.cin} · Registry: ${employer.roc} · Status: ${employer.status}`),
      h('div', { className: 'mono' }, `Authenticated Corporate Domain: @${employer.domain} (DKIM/DMARC Bound)`)
    ),
    h('h3', { className: 'kpi-label' }, 'Register / Verify New Corporate Entity'),
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'corp-name' }, 'Legal Entity Name'),
        h('input', { id: 'corp-name', type: 'text', placeholder: 'e.g. QuantEdge Labs Pvt Ltd' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'corp-cin' }, 'MCA CIN (21 chars)'),
        h('input', { id: 'corp-cin', type: 'text', placeholder: 'U72900KA2021PTC149812' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'corp-domain' }, 'Corporate Email Domain'),
        h('input', { id: 'corp-domain', type: 'text', placeholder: 'quantedge.in' })
      )
    ),
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-outline',
        listeners: {
          click: () => {
            const name = document.getElementById('corp-name').value.trim();
            const cin = document.getElementById('corp-cin').value.trim().toUpperCase();
            const domain = document.getElementById('corp-domain').value.trim().toLowerCase();
            if (!name || !/^[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}$/.test(cin) || !domain.includes('.')) {
              uiState.corpVerifyMsg = {
                ok: false,
                text: 'Validation failed: Ensure valid 21-char MCA CIN (e.g. U72900KA2021PTC149812) and corporate domain.'
              };
              appCtx.rerender();
              return;
            }
            store.mutate(
              (draft) => {
                if (!draft.companies.some((c) => c.cin === cin)) {
                  draft.companies.push({
                    cin,
                    name,
                    roc: 'RoC India (Verified)',
                    domain,
                    status: 'Active',
                    verified: true,
                    incorporationYear: 2021,
                    industry: 'Technology'
                  });
                }
                draft.activeEmployerCin = cin;
              },
              {
                category: 'ENTITY_VERIFIED',
                actor: 'MCA_Registry_Gate',
                subjectId: cin,
                summary: `Verified corporate identity for ${name} (@${domain}).`
              }
            );
            uiState.corpVerifyMsg = { ok: true, text: `Verified & activated ${name} (${cin}).` };
            announce(`Verified employer ${name}`);
          }
        }
      },
      'Verify & Activate Corporate Entity'
    ),
    uiState.corpVerifyMsg &&
      h('div', { className: `callout ${uiState.corpVerifyMsg.ok ? 'callout-ok' : 'callout-danger'}` }, uiState.corpVerifyMsg.text)
  );

  // Cryptographic Offer Minting Card
  const mintCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'Cryptographic Offer Minting (VH-XXXXX)')),
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-cand' }, 'Candidate'),
        h(
          'select',
          { id: 'mint-cand' },
          state.candidates.map((c) => h('option', { value: c.id }, `${c.name} (${c.id})`))
        )
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-role' }, 'Designation'),
        h('input', { id: 'mint-role', type: 'text', value: 'Backend Engineer' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-fixed' }, 'Fixed Pay (LPA)'),
        h('input', { id: 'mint-fixed', type: 'number', step: '0.1', value: '15.0' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-var' }, 'Variable Pay (LPA)'),
        h('input', { id: 'mint-var', type: 'number', step: '0.1', value: '2.0' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-ret' }, 'Retirals (LPA)'),
        h('input', { id: 'mint-ret', type: 'number', step: '0.1', value: '0.5' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-doj' }, 'Joining Date'),
        h('input', { id: 'mint-doj', type: 'date', value: '2026-07-15' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-loc' }, 'Work Location'),
        h('input', { id: 'mint-loc', type: 'text', value: 'Bengaluru, KA (Hybrid)' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'mint-email' }, 'Authenticated Issuer Email'),
        h('input', { id: 'mint-email', type: 'email', value: `offers@${employer.domain}` })
      )
    ),
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        listeners: {
          click: () => {
            const candidateId = document.getElementById('mint-cand').value;
            const designation = document.getElementById('mint-role').value.trim() || 'SDE-1';
            const fixedPay = Number(document.getElementById('mint-fixed').value || 0);
            const variablePay = Number(document.getElementById('mint-var').value || 0);
            const retirals = Number(document.getElementById('mint-ret').value || 0);
            const totalCtc = Number((fixedPay + variablePay + retirals).toFixed(2));
            const joiningDate = document.getElementById('mint-doj').value || '2026-07-15';
            const location = document.getElementById('mint-loc').value.trim() || 'Bengaluru, KA';
            const issuerEmail = document.getElementById('mint-email').value.trim().toLowerCase();
            const nowIso = new Date().toISOString();
            const id = `OFR-${9001 + state.offers.length}`;

            const payload = {
              id,
              candidateId,
              company: employer.name,
              companyCin: employer.cin,
              issuerEmail,
              designation,
              fixedPay,
              variablePay,
              retirals,
              totalCtc,
              joiningDate,
              joiningWindowEnd: joiningDate,
              location,
              probationMonths: 6,
              noticeDays: 60,
              bondMonths: 0,
              clauseText: 'Standard 6-month probation, 60-day mutual notice, zero bond.',
              lifecycleStatus: 'Issued',
              integrityStatus: INTEGRITY_BADGES.VERIFIED,
              issuedAt: nowIso,
              acceptedAt: null,
              expiresAt: '2026-12-31',
              nonce: `${id}-${Date.now()}`
            };
            const cert = mintOfferCertificate(payload);
            store.mutate(
              (draft) => {
                draft.offers.unshift({
                  ...payload,
                  ...cert,
                  auditStamps: [
                    {
                      from: null,
                      to: 'Issued',
                      actor: issuerEmail,
                      timestamp: nowIso,
                      note: `Minted tamper-evident certificate ${cert.offerHash}.`
                    }
                  ]
                });
              },
              {
                category: 'OFFER_MINTED',
                actor: issuerEmail,
                subjectId: cert.offerHash,
                summary: `Minted ${cert.offerHash} for ${candidateId} (${designation}, ${totalCtc} LPA).`
              }
            );
            uiState.lastMintedHash = cert.offerHash;
            announce(`Minted cryptographic offer ${cert.offerHash}`);
          }
        }
      },
      'Mint Tamper-Evident VH-XXXXX Offer'
    ),
    uiState.lastMintedHash &&
      h(
        'div',
        { className: 'callout callout-ok' },
        `Minted Certificate Hash: `,
        h('strong', { className: 'mono' }, uiState.lastMintedHash)
      )
  );

  // Hash Verification & Cross-Offer Consent-Gated Query
  const sampleHash = state.offers[0]?.offerHash || '';
  const verifyCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'VH-XXXXX Certificate Verification & Cross-Offer Risk Query')),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'hash-verify-input' }, 'Verify Offer Hash (e.g. VH-XXXXX)'),
      h('div', { className: 'btn-row' }, [
        h('input', {
          id: 'hash-verify-input',
          type: 'text',
          value: uiState.hashLookupValue || sampleHash,
          placeholder: 'VH-XXXXX'
        }),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-outline',
            listeners: {
              click: () => {
                const q = document.getElementById('hash-verify-input').value;
                uiState.hashLookupValue = q;
                uiState.hashVerifyResult = verifyOfferByHash(state.offers, state.companies, q);
                announce(uiState.hashVerifyResult.message);
                appCtx.rerender();
              }
            }
          },
          'Verify Certificate'
        )
      ])
    ),
    uiState.hashVerifyResult &&
      h(
        'div',
        {
          className: `callout ${
            uiState.hashVerifyResult.found && !uiState.hashVerifyResult.tampered ? 'callout-ok' : 'callout-danger'
          }`
        },
        h('div', null, h('strong', null, uiState.hashVerifyResult.message)),
        uiState.hashVerifyResult.found &&
          h(
            'div',
            { className: 'mono' },
            `Digest: ${uiState.hashVerifyResult.offer.certificateDigest.slice(0, 28)}... · Status: ${uiState.hashVerifyResult.offer.lifecycleStatus}`
          )
      ),
    h('hr', null),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'cross-cand-select' }, 'Cross-Offer Risk Query (Strictly Gated by 48h Candidate Passport Consent)'),
      h(
        'select',
        { id: 'cross-cand-select' },
        state.candidates.map((c) => h('option', { value: c.id }, `${c.name} (${c.id}) — Passport: ${c.passportMode}`))
      )
    ),
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        listeners: {
          click: () => {
            const candId = document.getElementById('cross-cand-select').value;
            const candidate = state.candidates.find((c) => c.id === candId);
            const result = evaluateCrossOfferRiskQuery({
              candidate,
              offers: state.offers,
              queryingEmployerCin: employer.cin,
              companies: state.companies
            });
            uiState.crossOfferResult = result;
            store.mutate(() => {}, {
              category: result.authorized ? 'CROSS_OFFER_GRANTED' : 'CROSS_OFFER_DENIED',
              actor: employer.cin,
              subjectId: candId,
              summary: result.message
            });
            announce(result.message);
          }
        }
      },
      `Run Cross-Offer Risk Query as ${employer.name}`
    ),
    uiState.crossOfferResult &&
      h(
        'div',
        { className: `callout ${uiState.crossOfferResult.authorized ? 'callout-ok' : 'callout-danger'}` },
        h('div', null, h('strong', null, uiState.crossOfferResult.status), ` — ${uiState.crossOfferResult.message}`),
        uiState.crossOfferResult.authorized &&
          h(
            'div',
            null,
            `Collision Risk: ${uiState.crossOfferResult.collisionRisk} | External Accepted/Joined Offers: ${uiState.crossOfferResult.activeAcceptedElsewhereCount}`
          )
      )
  );

  // Hiring Pipeline Table
  const pipelineCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, `Hiring Pipeline — ${employer.name}`),
      h('span', { className: 'badge badge-neutral' }, `${employerOffers.length} Issued Offer(s)`)
    ),
    employerOffers.length === 0
      ? h('p', { className: 'muted-text' }, 'No offers minted by this employer yet.')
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
                h('th', { scope: 'col' }, 'Hash & Candidate'),
                h('th', { scope: 'col' }, 'Role & CTC'),
                h('th', { scope: 'col' }, 'Integrity & Pipeline Status'),
                h('th', { scope: 'col' }, 'Employer Actions')
              )
            ),
            h(
              'tbody',
              null,
              employerOffers.map((offer) => {
                const canJoin = offer.lifecycleStatus === 'Accepted';
                const canRevoke =
                  offer.lifecycleStatus === 'Issued' ||
                  offer.lifecycleStatus === 'Under Review' ||
                  offer.lifecycleStatus === 'Accepted';

                const applyEmployerAction = (nextStatus, note) => {
                  store.mutate(
                    (draft) => {
                      const target = draft.offers.find((o) => o.id === offer.id);
                      transitionOfferLifecycle(target, nextStatus, {
                        actor: `hr@${employer.domain}`,
                        note
                      });
                    },
                    {
                      category: 'PIPELINE_STATUS',
                      actor: `hr@${employer.domain}`,
                      subjectId: offer.offerHash,
                      summary: `Employer updated ${offer.offerHash} to "${nextStatus}".`
                    }
                  );
                  announce(`Offer ${offer.offerHash} marked as ${nextStatus}`);
                };

                return h(
                  'tr',
                  null,
                  h(
                    'td',
                    null,
                    h('strong', { className: 'mono' }, offer.offerHash),
                    h('div', { className: 'muted-text' }, `Candidate: ${offer.candidateId}`)
                  ),
                  h('td', null, `${offer.designation} · ${formatLpa(offer.totalCtc)}`),
                  h(
                    'td',
                    null,
                    h('span', { className: badgeClassForIntegrity(offer.integrityStatus) }, offer.integrityStatus),
                    ' ',
                    h('span', { className: badgeClassForLifecycle(offer.lifecycleStatus) }, offer.lifecycleStatus)
                  ),
                  h(
                    'td',
                    null,
                    h(
                      'div',
                      { className: 'btn-row' },
                      canJoin &&
                        h(
                          'button',
                          {
                            type: 'button',
                            className: 'btn btn-sm btn-primary',
                            listeners: {
                              click: () => applyEmployerAction('Joined', 'Candidate reported on Day-1 onboarding.')
                            }
                          },
                          'Mark Joined'
                        ),
                      canRevoke &&
                        h(
                          'button',
                          {
                            type: 'button',
                            className: 'btn btn-sm btn-danger',
                            listeners: {
                              click: () => applyEmployerAction('Offer Revoked', 'Offer revoked via Employer Registry.')
                            }
                          },
                          'Flag Offer Revoked'
                        )
                    )
                  )
                );
              })
            )
          )
        )
  );

  container.replaceChildren(header, h('div', { className: 'grid-2' }, identityCard, mintCard), verifyCard, pipelineCard);
}
