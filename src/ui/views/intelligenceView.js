import {
  createScopedBuilder,
  announce,
  drawBenchmarkChart,
  formatLpa
} from '../dom.js';
import {
  computeRoleBenchmarks,
  getUniversityCommandMetrics,
  K_ANONYMITY_THRESHOLD
} from '../../engine/analytics.js';

export function renderIntelligenceView(container, appCtx) {
  const { store, registry, state, uiState } = appCtx;
  const h = createScopedBuilder(registry, 'view');

  const extraTestRecords = uiState.simulateLowKSuppression
    ? [{ role: 'Quantum Cryptography Intern', ctc: 29.0 }]
    : [];

  const benchmarks = computeRoleBenchmarks(
    [...state.benchmarkRecords, ...extraTestRecords],
    state.offers,
    { cache: store.getCache() }
  );
  const metrics = getUniversityCommandMetrics(state);

  const header = h(
    'div',
    { className: 'view-header' },
    h(
      'div',
      null,
      h('h2', { className: 'view-title' }, 'Module 4: Placement Ecosystem & Compensation Intelligence'),
      h(
        'p',
        { className: 'view-desc' },
        'Role-wise salary percentiles (P25, Median, P75) and Campus Placement Command Center with zero candidate PII exposure.'
      )
    ),
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-outline',
        listeners: {
          click: () => {
            uiState.simulateLowKSuppression = !uiState.simulateLowKSuppression;
            announce(
              uiState.simulateLowKSuppression
                ? 'Added single-record role to demonstrate k-anonymity suppression'
                : 'Removed single-record privacy demo'
            );
            appCtx.rerender();
          }
        }
      },
      uiState.simulateLowKSuppression ? 'Hide k<3 Suppression Demo' : 'Test k<3 Privacy Suppression'
    )
  );

  const protectionBanner = h(
    'div',
    { className: 'callout callout-ok' },
    h('strong', null, 'Data Protection Guarantee: '),
    `${metrics.privacyGuarantee} Any role bucket with fewer than k=${K_ANONYMITY_THRESHOLD} verified records is automatically suppressed from public percentile outputs.`
  );

  const commandCenterCard = h(
    'section',
    { className: 'card' },
    h('div', { className: 'card-title' }, h('span', null, 'University Placement Command Center (Privacy-Preserving Aggregates)')),
    h(
      'div',
      { className: 'kpi-strip' },
      h(
        'div',
        { className: 'kpi-card' },
        h('p', { className: 'kpi-label' }, 'Placement Rate'),
        h('p', { className: 'kpi-value' }, `${metrics.placementPct}%`),
        h('p', { className: 'kpi-foot' }, `${metrics.placedCount} of ${metrics.totalCandidates} registered candidates placed`)
      ),
      h(
        'div',
        { className: 'kpi-card' },
        h('p', { className: 'kpi-label' }, 'Average Verified Package'),
        h('p', { className: 'kpi-value' }, formatLpa(metrics.avgVerifiedCtc)),
        h('p', { className: 'kpi-foot' }, `Median Verified: ${formatLpa(metrics.medianVerifiedCtc)}`)
      ),
      h(
        'div',
        { className: 'kpi-card' },
        h('p', { className: 'kpi-label' }, 'Acceptance Velocity'),
        h('p', { className: 'kpi-value' }, `${metrics.avgVelocityDays} days`),
        h('p', { className: 'kpi-foot' }, `${metrics.avgVelocityHours} avg hours from issue to acceptance`)
      ),
      h(
        'div',
        { className: 'kpi-card' },
        h('p', { className: 'kpi-label' }, 'Forgeries Intercepted'),
        h('p', { className: 'kpi-value' }, String(metrics.forgeryBlockedCount)),
        h('p', { className: 'kpi-foot' }, `${metrics.verifiedOfferCount} cryptographically verified offers`)
      )
    )
  );

  const canvasEl = h('canvas', {
    id: 'benchmark-canvas',
    className: 'chart-canvas',
    width: '760',
    height: '320',
    'aria-label': 'Role-wise salary benchmark chart showing P25, Median, and P75 in LPA'
  });

  const chartCard = h(
    'section',
    { className: 'card' },
    h(
      'div',
      { className: 'card-title' },
      h('span', null, 'Role-Wise Compensation Percentiles (P25 / Median / P75)'),
      h('span', { className: 'badge badge-ok' }, 'Live Verified Corpus')
    ),
    canvasEl,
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
            h('th', { scope: 'col' }, 'Role'),
            h('th', { scope: 'col' }, 'Verified Sample (n)'),
            h('th', { scope: 'col' }, 'P25'),
            h('th', { scope: 'col' }, 'Median (P50)'),
            h('th', { scope: 'col' }, 'P75'),
            h('th', { scope: 'col' }, 'Privacy Shield')
          )
        ),
        h(
          'tbody',
          null,
          benchmarks.map((b) =>
            h(
              'tr',
              null,
              h('td', null, h('strong', null, b.role)),
              h('td', { className: 'mono' }, String(b.sampleSize)),
              h('td', { className: 'mono' }, b.suppressed ? 'Suppressed' : formatLpa(b.p25)),
              h('td', { className: 'mono' }, b.suppressed ? 'Suppressed' : formatLpa(b.median)),
              h('td', { className: 'mono' }, b.suppressed ? 'Suppressed' : formatLpa(b.p75)),
              h(
                'td',
                null,
                h('span', { className: b.suppressed ? 'badge badge-warn' : 'badge badge-ok' }, b.privacyNote)
              )
            )
          )
        )
      )
    )
  );

  container.replaceChildren(header, protectionBanner, commandCenterCard, chartCard);

  const theme = document.documentElement.getAttribute('data-theme') || 'dark';
  drawBenchmarkChart(canvasEl, benchmarks, theme);
}
