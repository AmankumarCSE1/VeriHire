import {
  createScopedBuilder,
  announce,
  formatLpa,
  formatShortDate,
  badgeClassForIntegrity,
  badgeClassForLifecycle
} from '../dom.js';
import { verifyLedgerChain } from '../../core/store.js';
import { generateForensicNarrative } from '../../core/geminiClient.js';
import {
  runFivePointForensicAudit,
  detectDualOfferCollisions
} from '../../engine/forensics.js';
import { transitionOfferLifecycle } from '../../engine/passport.js';

export function renderForensicsView(container, appCtx) {
  const { store, registry, state, uiState } = appCtx;
  const h = createScopedBuilder(registry, 'view');

  const selectedOffer =
    uiState.customForensicDraft ||
    state.offers.find((o) => o.id === uiState.selectedForensicOfferId) ||
    state.offers.find((o) => o.id === 'OFR-9005') ||
    state.offers[0];

  const report = runFivePointForensicAudit(selectedOffer, {
    companies: state.companies,
    fraudReports: state.fraudReports,
    benchmarkRecords: state.benchmarkRecords,
    offers: state.offers,
    cache: store.getCache()
  });

  const collisions = detectDualOfferCollisions(state.offers, state.candidates);
  const ledgerVerification = verifyLedgerChain(state.ledger);

  const header = h(
    'div',
    { className: 'view-header' },
    h(
      'div',
      null,
      h('h2', { className: 'view-title' }, 'Module 3: AI Document Forensics & Dual-Offer Collision Radar'),
      h(
        'p',
        { className: 'view-desc' },
        '5-Point automated offer forensics, dual-acceptance collision radar, and SHA-256 tamper-evident audit ledger.'
      )
    )
  );

  // 5-Point Forensic Analyzer Card
  const forensicCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, '5-Point AI Forensic Document Analyzer'),
      h('span', { className: badgeClassForIntegrity(report.badge) }, report.badge)
    ),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'forensic-offer-select' }, 'Inspect Offer Record (Includes Suspected Forgeries & Ingested Drafts)'),
      h(
        'select',
        {
          id: 'forensic-offer-select',
          value: uiState.customForensicDraft ? '__CUSTOM__' : selectedOffer.id,
          listeners: {
            change: (ev) => {
              if (ev.target.value !== '__CUSTOM__') {
                uiState.customForensicDraft = null;
                uiState.selectedForensicOfferId = ev.target.value;
              }
              uiState.aiNarrativeResult = null;
              appCtx.rerender();
            }
          }
        },
        [
          uiState.customForensicDraft
            ? h('option', { value: '__CUSTOM__', selected: true }, `Ingested Draft: ${uiState.customForensicDraft.company}`)
            : null,
          ...state.offers.map((o) =>
            h(
              'option',
              { value: o.id, selected: !uiState.customForensicDraft && o.id === selectedOffer.id },
              `${o.id} (${o.offerHash}) — ${o.company} · ${o.designation} (${formatLpa(o.totalCtc)})`
            )
          )
        ]
      )
    ),
    h(
      'div',
      { className: 'callout callout-info' },
      h(
        'div',
        { className: 'check-item-head' },
        h('strong', null, `Forensic Trust Score: ${report.score} / 100`),
        h('span', { className: 'mono' }, `Digest: ${report.fingerprint.slice(0, 16)}...`)
      ),
      h('progress', { className: 'score-meter', value: String(report.score), max: '100', 'aria-label': 'Forensic Trust Score' })
    ),
    h(
      'div',
      { className: 'check-list' },
      report.checks.map((chk) => {
        const badgeCls =
          chk.status === 'PASS' ? 'badge badge-ok' : chk.status === 'WARN' ? 'badge badge-warn' : 'badge badge-danger';
        return h(
          'div',
          { className: 'check-item' },
          h(
            'div',
            { className: 'check-item-head' },
            h('strong', null, chk.name),
            h('span', { className: badgeCls }, chk.status)
          ),
          h('div', { className: 'muted-text' }, chk.detail)
        );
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
              const narrative = await generateForensicNarrative(report, selectedOffer);
              uiState.aiNarrativeResult = narrative;
              announce(`Generated forensic narrative via ${narrative.model}`);
              appCtx.rerender();
            }
          }
        },
        'Run AI Executive Verdict (RAM Vault / Local)'
      )
    ),
    uiState.aiNarrativeResult &&
      h(
        'div',
        { className: 'callout callout-ok' },
        h('div', null, h('strong', null, uiState.aiNarrativeResult.model)),
        h('div', null, uiState.aiNarrativeResult.summary)
      )
  );

  // Dual-Offer Collision Radar Card
  const collisionCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, 'Dual-Offer Collision Radar'),
      h(
        'span',
        { className: collisions.length > 0 ? 'badge badge-danger' : 'badge badge-ok' },
        collisions.length > 0 ? `${collisions.length} Active Collision(s)` : 'Zero Collisions'
      )
    ),
    collisions.length === 0
      ? h('div', { className: 'callout callout-ok' }, 'All candidates hold non-conflicting commitments.')
      : h(
          'div',
          { className: 'stack' },
          collisions.map((col) =>
            h(
              'div',
              { className: `callout ${col.severity === 'CRITICAL' ? 'callout-danger' : 'callout-warn'}` },
              h(
                'div',
                { className: 'check-item-head' },
                h('strong', null, `${col.candidateName} (${col.candidateId})`),
                h('span', { className: col.severity === 'CRITICAL' ? 'badge badge-danger' : 'badge badge-warn' }, col.severity)
              ),
              h('p', null, col.reason),
              h(
                'div',
                { className: 'stack' },
                col.conflictingOffers.map((o) =>
                  h(
                    'div',
                    { className: 'check-item' },
                    h(
                      'div',
                      { className: 'check-item-head' },
                      h('span', null, `${o.company} (${o.offerHash}) — Joining ${formatShortDate(o.joiningDate)}`),
                      h('span', { className: badgeClassForLifecycle(o.lifecycleStatus) }, o.lifecycleStatus)
                    ),
                    o.lifecycleStatus === 'Accepted' &&
                      h(
                        'button',
                        {
                          type: 'button',
                          className: 'btn btn-sm btn-danger',
                          listeners: {
                            click: () => {
                              store.mutate(
                                (draft) => {
                                  const target = draft.offers.find((x) => x.id === o.id);
                                  transitionOfferLifecycle(target, 'Withdrawn', {
                                    actor: col.candidateId,
                                    note: 'Resolved Dual-Offer Collision by withdrawing offer.'
                                  });
                                },
                                {
                                  category: 'COLLISION_RESOLVED',
                                  actor: col.candidateId,
                                  subjectId: o.offerHash,
                                  summary: `Withdrew ${o.offerHash} (${o.company}) to resolve dual-offer collision.`
                                }
                              );
                              announce(`Resolved collision by withdrawing ${o.offerHash}`);
                            }
                          }
                        },
                        'Resolve: Withdraw This Offer'
                      )
                  )
                )
              )
            )
          )
        )
  );

  // Tamper-Evident Activity Ledger Card
  const ledgerCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, 'Tamper-Evident SHA-256 Activity Ledger'),
      h(
        'span',
        { className: ledgerVerification.valid ? 'badge badge-ok' : 'badge badge-danger' },
        ledgerVerification.valid
          ? `Chain Valid (${ledgerVerification.checkedCount} Blocks)`
          : `Tamper Detected (#${ledgerVerification.brokenAtSeq})`
      )
    ),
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
              const check = verifyLedgerChain(state.ledger);
              uiState.ledgerDrillResult = {
                valid: check.valid,
                text: check.reason
              };
              announce(check.reason);
              appCtx.rerender();
            }
          }
        },
        'Verify Full Hash Chain'
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm btn-danger',
          listeners: {
            click: () => {
              const clone = state.ledger.map((item) => ({ ...item }));
              if (clone.length > 0) {
                clone[0].summary = '[SIMULATED TAMPERED LOG ENTRY]';
              }
              const drill = verifyLedgerChain(clone);
              uiState.ledgerDrillResult = {
                valid: drill.valid,
                text: `Tamper Drill Result: ${drill.reason} (Live ledger remains untouched & verified).`
              };
              announce(drill.reason);
              appCtx.rerender();
            }
          }
        },
        'Simulate Tamper-Detection Drill'
      )
    ),
    uiState.ledgerDrillResult &&
      h(
        'div',
        { className: `callout ${uiState.ledgerDrillResult.valid ? 'callout-ok' : 'callout-warn'}` },
        uiState.ledgerDrillResult.text
      ),
    h(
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
            h('th', { scope: 'col' }, '#'),
            h('th', { scope: 'col' }, 'Timestamp & Category'),
            h('th', { scope: 'col' }, 'Actor & Subject'),
            h('th', { scope: 'col' }, 'Summary'),
            h('th', { scope: 'col' }, 'SHA-256 Block Hash')
          )
        ),
        h(
          'tbody',
          null,
          [...state.ledger].reverse().map((entry) =>
            h(
              'tr',
              null,
              h('td', { className: 'mono' }, String(entry.seq)),
              h('td', null, h('div', null, entry.category), h('div', { className: 'muted-text' }, entry.timestamp.slice(0, 19))),
              h('td', null, h('div', null, entry.actor), h('div', { className: 'mono' }, entry.subjectId)),
              h('td', null, entry.summary),
              h('td', { className: 'mono' }, `${entry.entryHash.slice(0, 16)}...`)
            )
          )
        )
      )
    )
  );

  container.replaceChildren(header, h('div', { className: 'grid-2' }, forensicCard, collisionCard), ledgerCard);
}
