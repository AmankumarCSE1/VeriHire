import {
  createScopedBuilder,
  announce,
  formatShortDate,
  badgeClassForFraud
} from '../dom.js';
import {
  FRAUD_CATEGORIES,
  FRAUD_STATUSES,
  createFraudReport,
  advanceFraudDueProcess,
  getPublicDisqualificationLedger
} from '../../engine/fraudRegistry.js';

export function renderFraudView(container, appCtx) {
  const { store, registry, state, uiState } = appCtx;
  const h = createScopedBuilder(registry, 'view');

  const statusFilter = uiState.fraudStatusFilter || 'ALL';
  const searchQuery = uiState.fraudSearch || '';
  const { counts, entries } = getPublicDisqualificationLedger(state.fraudReports, {
    statusFilter,
    search: searchQuery
  });
  const blacklistedOnly = state.fraudReports.filter((r) => r.status === 'Blacklist Confirmed');

  const header = h(
    'div',
    { className: 'view-header' },
    h(
      'div',
      null,
      h('h2', { className: 'view-title' }, 'Module 5: Fraud Registry & Community Whistleblower Chamber'),
      h(
        'p',
        { className: 'view-desc' },
        'Evidence-backed fraud submissions, multi-tier due process resolution, and Public Disqualification Ledger.'
      )
    ),
    h(
      'div',
      { className: 'btn-row' },
      h('span', { className: 'badge badge-danger' }, `Blacklisted: ${counts.blacklisted}`),
      h('span', { className: 'badge badge-warn' }, `In Inquiry: ${counts.underInquiry + counts.reported}`),
      h('span', { className: 'badge badge-ok' }, `Vindicated: ${counts.vindicated}`)
    )
  );

  // Evidence-Backed Whistleblower Submission Card
  const reportCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'Submit Evidence-Backed Fraud Report')),
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'frd-category' }, 'Fraud Category'),
        h(
          'select',
          { id: 'frd-category' },
          FRAUD_CATEGORIES.map((cat) => h('option', { value: cat }, cat))
        )
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'frd-subject' }, 'Subject Agency / Contact / Candidate'),
        h('input', { id: 'frd-subject', type: 'text', placeholder: 'e.g. Horizon Talent Solutions' })
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'frd-contact' }, 'Reported Email / Domain'),
        h('input', { id: 'frd-contact', type: 'text', placeholder: 'e.g. hr-offer@horizon-desk.xyz' })
      )
    ),
    h(
      'div',
      { className: 'field-group' },
      h('label', { htmlFor: 'frd-evidence' }, 'Evidence Summary (Fee Receipts, DKIM Failures, Tampered Hash)'),
      h('textarea', {
        id: 'frd-evidence',
        placeholder: 'Describe verifiable artifacts, payment demand, or mismatched VH-XXXXX / CIN details...'
      })
    ),
    h(
      'label',
      { className: 'checkbox-row' },
      h('input', { id: 'frd-anon', type: 'checkbox', checked: true }),
      h('span', null, 'Protect my identity (hash whistleblower identifier before ledger sealing)')
    ),
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        listeners: {
          click: () => {
            const category = document.getElementById('frd-category').value;
            const subjectName = document.getElementById('frd-subject').value;
            const subjectContact = document.getElementById('frd-contact').value;
            const evidenceSummary = document.getElementById('frd-evidence').value;
            const anonymousReporter = document.getElementById('frd-anon').checked;
            try {
              const report = createFraudReport(
                {
                  category,
                  subjectName,
                  subjectContact,
                  evidenceSummary,
                  anonymousReporter,
                  reportedBy: state.activeCandidateId
                },
                state.fraudReports.length
              );
              store.mutate(
                (draft) => {
                  draft.fraudReports.unshift(report);
                },
                {
                  category: 'FRAUD_REPORTED',
                  actor: report.reportedBy,
                  subjectId: report.id,
                  summary: `Filed ${report.category} report against ${report.subjectName}.`
                }
              );
              uiState.fraudFormFeedback = { ok: true, msg: `Sealed report ${report.id} (Evidence SHA-256: ${report.evidenceHash.slice(0, 14)}...)` };
              announce(`Submitted fraud report ${report.id}`);
            } catch (err) {
              uiState.fraudFormFeedback = { ok: false, msg: err.message };
              appCtx.rerender();
            }
          }
        }
      },
      'Seal & Submit Fraud Report'
    ),
    uiState.fraudFormFeedback &&
      h('div', { className: `callout ${uiState.fraudFormFeedback.ok ? 'callout-ok' : 'callout-danger'}` }, uiState.fraudFormFeedback.msg)
  );

  // Public Disqualification Ledger Card
  const publicLedgerCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, 'Public Disqualification Ledger (Confirmed Bad Actors)'),
      h('span', { className: 'badge badge-danger' }, `${blacklistedOnly.length} Disqualified`)
    ),
    blacklistedOnly.length === 0
      ? h('p', { className: 'muted-text' }, 'No confirmed disqualifications.')
      : h(
          'div',
          { className: 'stack' },
          blacklistedOnly.map((item) =>
            h(
              'div',
              { className: 'callout callout-danger' },
              h(
                'div',
                { className: 'check-item-head' },
                h('strong', null, `${item.subjectName} (${item.id})`),
                h('span', { className: 'badge badge-danger' }, item.category)
              ),
              h('div', { className: 'mono' }, `Contact/Domain: ${item.subjectContact} · Evidence: ${item.evidenceHash.slice(0, 18)}...`),
              h('p', null, item.evidenceSummary)
            )
          )
        )
  );

  // Due Process & Dispute Resolution Queue
  const dueProcessCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'Due Process Investigation & Dispute Queue')),
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'frd-filter' }, 'Filter by Due-Process Status'),
        h(
          'select',
          {
            id: 'frd-filter',
            value: statusFilter,
            listeners: {
              change: (ev) => {
                uiState.fraudStatusFilter = ev.target.value;
                appCtx.rerender();
              }
            }
          },
          [
            h('option', { value: 'ALL', selected: statusFilter === 'ALL' }, 'All Statuses'),
            ...FRAUD_STATUSES.map((st) => h('option', { value: st, selected: statusFilter === st }, st))
          ]
        )
      ),
      h(
        'div',
        { className: 'field-group' },
        h('label', { htmlFor: 'frd-search' }, 'Search Entity / Domain / Evidence'),
        h('input', {
          id: 'frd-search',
          type: 'search',
          value: searchQuery,
          placeholder: 'Filter reports...',
          listeners: {
            input: (ev) => {
              uiState.fraudSearch = ev.target.value;
              appCtx.rerender();
            }
          }
        })
      )
    ),
    h(
      'div',
      { className: 'stack' },
      entries.map((rep) => {
        const noteInputId = `dp-note-${rep.id}`;
        const runTransition = (nextStatus) => {
          const noteEl = document.getElementById(noteInputId);
          const note = noteEl?.value?.trim() || `Ombuds transitioned case ${rep.id} to ${nextStatus}.`;
          try {
            store.mutate(
              (draft) => {
                const target = draft.fraudReports.find((r) => r.id === rep.id);
                advanceFraudDueProcess(target, nextStatus, {
                  actor: 'VeriHire Trust Ombuds',
                  note
                });
              },
              {
                category: 'DUE_PROCESS_UPDATE',
                actor: 'VeriHire Trust Ombuds',
                subjectId: rep.id,
                summary: `${rep.id} (${rep.subjectName}) transitioned to "${nextStatus}": ${note}`
              }
            );
            announce(`Case ${rep.id} moved to ${nextStatus}`);
          } catch (err) {
            announce(err.message);
          }
        };

        return h(
          'article',
          { className: 'check-item' },
          h(
            'div',
            { className: 'check-item-head' },
            h('strong', null, `${rep.id} — ${rep.subjectName} (${rep.category})`),
            h('span', { className: badgeClassForFraud(rep.status) }, rep.status)
          ),
          h('div', { className: 'mono' }, `Target: ${rep.subjectContact} · Reported by: ${rep.reportedBy}`),
          h('p', null, rep.evidenceSummary),
          h(
            'details',
            null,
            h('summary', null, `Due Process Trail (${rep.dueProcessLog.length} steps)`),
            h(
              'ul',
              null,
              rep.dueProcessLog.map((d) =>
                h('li', null, `${formatShortDate(d.timestamp)} [${d.status}] ${d.actor}: ${d.note}`)
              )
            )
          ),
          h(
            'div',
            { className: 'form-grid' },
            h(
              'div',
              { className: 'field-group' },
              h('label', { htmlFor: noteInputId }, 'Ombuds / Appeal Rationale'),
              h('input', { id: noteInputId, type: 'text', placeholder: 'Enter verification rationale or appeal finding...' })
            )
          ),
          h(
            'div',
            { className: 'btn-row' },
            rep.status === 'Reported' &&
              h(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-sm btn-outline',
                  listeners: { click: () => runTransition('Under Formal Inquiry') }
                },
                'Open Formal Inquiry'
              ),
            (rep.status === 'Reported' || rep.status === 'Under Formal Inquiry') &&
              h(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-sm btn-danger',
                  listeners: { click: () => runTransition('Blacklist Confirmed') }
                },
                'Confirm Blacklist'
              ),
            rep.status !== 'Vindicated on Appeal' &&
              h(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-sm btn-primary',
                  listeners: { click: () => runTransition('Vindicated on Appeal') }
                },
                'Vindicate on Appeal'
              )
          )
        );
      })
    )
  );

  container.replaceChildren(header, h('div', { className: 'grid-2' }, reportCard, publicLedgerCard), dueProcessCard);
}
