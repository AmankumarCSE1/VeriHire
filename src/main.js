import {
  SESSION_VAULT,
  EventListenerRegistry
} from './core/security.js';
import {
  createStore,
  verifyLedgerChain,
  INTEGRITY_BADGES
} from './core/store.js';
import { detectDualOfferCollisions } from './engine/forensics.js';
import { getUniversityCommandMetrics } from './engine/analytics.js';
import { h, announce, formatLpa } from './ui/dom.js';
import { renderVaultView } from './ui/views/vaultView.js';
import { renderEmployerView } from './ui/views/employerView.js';
import { renderForensicsView } from './ui/views/forensicsView.js';
import { renderIntelligenceView } from './ui/views/intelligenceView.js';
import { renderFraudView } from './ui/views/fraudView.js';

const VIEW_RENDERERS = Object.freeze({
  vault: renderVaultView,
  employer: renderEmployerView,
  forensics: renderForensicsView,
  intelligence: renderIntelligenceView,
  fraud: renderFraudView
});

const VIEW_LABELS = Object.freeze({
  vault: 'Candidate Career Vault & Compensation Passports',
  employer: 'Employer Trust Portal & Verifiable Offer Registry',
  forensics: 'AI Document Forensics & Dual-Offer Collision Radar',
  intelligence: 'Placement Ecosystem & Compensation Intelligence',
  fraud: 'Fraud Registry & Community Whistleblower Chamber'
});

const store = createStore();
const registry = new EventListenerRegistry();

const uiState = {
  activeView: 'vault',
  selectedForensicOfferId: 'OFR-9005',
  customForensicDraft: null,
  ingestedOfferDraft: null,
  ingestedRawText: '',
  ingestedFilename: 'pasted-offer.txt',
  passportPreviewCin: '',
  crossOfferResult: null,
  hashLookupValue: '',
  hashVerifyResult: null,
  lastMintedHash: '',
  corpVerifyMsg: null,
  aiNarrativeResult: null,
  ledgerDrillResult: null,
  simulateLowKSuppression: false,
  fraudStatusFilter: 'ALL',
  fraudSearch: '',
  fraudFormFeedback: null
};

function renderKpiStrip(state) {
  const kpiRoot = document.getElementById('kpi-strip');
  if (!kpiRoot) return;
  const metrics = getUniversityCommandMetrics(state);
  const collisions = detectDualOfferCollisions(state.offers, state.candidates);
  const blacklisted = state.fraudReports.filter((r) => r.status === 'Blacklist Confirmed').length;

  const cards = [
    {
      label: 'Verified Certificates',
      value: String(state.offers.filter((o) => o.integrityStatus === INTEGRITY_BADGES.VERIFIED).length),
      foot: `Across ${state.companies.filter((c) => c.verified).length} MCA-verified employers`
    },
    {
      label: 'Dual-Offer Collisions',
      value: String(collisions.length),
      foot: collisions.some((c) => c.severity === 'CRITICAL') ? 'Critical overlap detected' : 'Zero active overlaps'
    },
    {
      label: 'Forgeries Intercepted',
      value: String(metrics.forgeryBlockedCount),
      foot: `${blacklisted} blacklisted bad actor(s)`
    },
    {
      label: 'Campus Avg Verified CTC',
      value: formatLpa(metrics.avgVerifiedCtc),
      foot: `Placement Rate: ${metrics.placementPct}%`
    }
  ];

  kpiRoot.replaceChildren(
    ...cards.map((c) =>
      h(
        'article',
        { className: 'kpi-card' },
        h('p', { className: 'kpi-label' }, c.label),
        h('p', { className: 'kpi-value' }, c.value),
        h('p', { className: 'kpi-foot' }, c.foot)
      )
    )
  );
}

function updateTelemetry(state) {
  const ledgerEl = document.getElementById('telemetry-ledger');
  const vaultEl = document.getElementById('telemetry-vault');
  const cacheEl = document.getElementById('telemetry-cache');
  const listenersEl = document.getElementById('telemetry-listeners');

  const ledgerCheck = verifyLedgerChain(state.ledger);
  if (ledgerEl) {
    ledgerEl.textContent = ledgerCheck.valid
      ? `Ledger: Verified (${ledgerCheck.checkedCount})`
      : 'Ledger: TAMPERED';
    ledgerEl.className = `telemetry-pill ${ledgerCheck.valid ? 'pill-ok' : 'pill-danger'}`;
  }

  const vaultStatus = SESSION_VAULT.getMaskedStatus();
  if (vaultEl) {
    vaultEl.textContent = vaultStatus.armed
      ? `RAM Vault: Armed (${vaultStatus.maskedPreview})`
      : 'RAM Vault: Local Engine';
    vaultEl.className = `telemetry-pill ${vaultStatus.armed ? 'pill-ok' : 'pill-muted'}`;
  }

  const cacheStats = store.getCache().getStats();
  if (cacheEl) {
    cacheEl.textContent = `LRU: ${cacheStats.size}/${cacheStats.maxSize} (${cacheStats.hitRate}% hit)`;
  }

  if (listenersEl) {
    listenersEl.textContent = `Listeners: ${registry.getActiveCount()}`;
  }
}

function syncTabSelection() {
  const tabs = document.querySelectorAll('#module-tablist [role="tab"]');
  for (const tab of tabs) {
    const selected = tab.dataset.view === uiState.activeView;
    tab.setAttribute('aria-selected', selected ? 'true' : 'false');
    tab.tabIndex = selected ? 0 : -1;
  }
  const panel = document.getElementById('view-root');
  if (panel) {
    panel.setAttribute('aria-labelledby', `tab-${uiState.activeView}`);
  }
}

function renderActiveView() {
  const root = document.getElementById('view-root');
  if (!root) return;

  // Clean up every view-scoped DOM listener before replacing children (zero detached-DOM leaks)
  registry.cleanupScope('view');

  const state = store.getState();
  syncTabSelection();
  renderKpiStrip(state);

  const renderer = VIEW_RENDERERS[uiState.activeView] || renderVaultView;
  renderer(root, {
    store,
    registry,
    state,
    uiState,
    navigate: (viewId) => {
      if (VIEW_RENDERERS[viewId]) {
        uiState.activeView = viewId;
        renderActiveView();
        announce(`Navigated to ${VIEW_LABELS[viewId]}`);
      }
    },
    rerender: renderActiveView
  });

  updateTelemetry(state);
}

function setupRovingTabNavigation() {
  const tablist = document.getElementById('module-tablist');
  if (!tablist) return;
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];

  const activateTab = (tab, moveFocus = false) => {
    const viewId = tab.dataset.view;
    if (!viewId || !VIEW_RENDERERS[viewId]) return;
    uiState.activeView = viewId;
    renderActiveView();
    if (moveFocus) {
      tab.focus();
    }
    announce(`Opened ${VIEW_LABELS[viewId]}`);
  };

  for (const tab of tabs) {
    registry.on(
      tab,
      'click',
      () => activateTab(tab, false),
      false,
      'chrome'
    );
  }

  registry.on(
    tablist,
    'keydown',
    (ev) => {
      const currentIdx = tabs.indexOf(document.activeElement);
      if (currentIdx === -1) return;

      let nextIdx = currentIdx;
      if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') {
        nextIdx = (currentIdx + 1) % tabs.length;
      } else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') {
        nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
      } else if (ev.key === 'Home') {
        nextIdx = 0;
      } else if (ev.key === 'End') {
        nextIdx = tabs.length - 1;
      } else if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        activateTab(tabs[currentIdx], true);
        return;
      } else {
        return;
      }

      ev.preventDefault();
      for (let i = 0; i < tabs.length; i++) {
        tabs[i].tabIndex = i === nextIdx ? 0 : -1;
      }
      tabs[nextIdx].focus();
      activateTab(tabs[nextIdx], true);
    },
    false,
    'chrome'
  );
}

function setupGlobalControls() {
  const themeBtn = document.getElementById('btn-theme-toggle');
  const resetBtn = document.getElementById('btn-reset-demo');
  const openVaultBtn = document.getElementById('btn-open-vault');
  const closeVaultBtn = document.getElementById('btn-close-vault');
  const armVaultBtn = document.getElementById('btn-arm-vault');
  const clearVaultBtn = document.getElementById('btn-clear-vault');
  const vaultModal = document.getElementById('vault-modal');
  const vaultInput = document.getElementById('vault-key-input');
  const vaultStatusBox = document.getElementById('vault-status-box');

  const refreshVaultModalBox = () => {
    const status = SESSION_VAULT.getMaskedStatus();
    if (vaultStatusBox) {
      vaultStatusBox.className = `callout ${status.armed ? 'callout-ok' : 'callout-info'}`;
      vaultStatusBox.textContent = status.armed
        ? `RAM Vault Armed (${status.maskedPreview}) — loaded at ${status.loadedAt}. Never persisted to disk.`
        : 'RAM Vault Empty — Running 100% locally on deterministic forensic engine.';
    }
  };

  if (themeBtn) {
    registry.on(
      themeBtn,
      'click',
      () => {
        const html = document.documentElement;
        const current = html.getAttribute('data-theme') || 'dark';
        const next = current === 'dark' ? 'light' : 'dark';
        html.setAttribute('data-theme', next);
        themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
        themeBtn.setAttribute('aria-pressed', next === 'dark' ? 'true' : 'false');
        renderActiveView();
        announce(`Switched to ${next} theme`);
      },
      false,
      'chrome'
    );
  }

  if (resetBtn) {
    registry.on(
      resetBtn,
      'click',
      () => {
        store.resetToSeed();
        uiState.customForensicDraft = null;
        uiState.ingestedOfferDraft = null;
        uiState.crossOfferResult = null;
        uiState.hashVerifyResult = null;
        uiState.aiNarrativeResult = null;
        uiState.ledgerDrillResult = null;
        announce('Reset VeriHire workspace to verified seed snapshot');
      },
      false,
      'chrome'
    );
  }

  if (openVaultBtn && vaultModal) {
    registry.on(
      openVaultBtn,
      'click',
      () => {
        refreshVaultModalBox();
        if (typeof vaultModal.showModal === 'function') {
          vaultModal.showModal();
        }
      },
      false,
      'chrome'
    );
  }

  if (closeVaultBtn && vaultModal) {
    registry.on(
      closeVaultBtn,
      'click',
      () => {
        if (typeof vaultModal.close === 'function') {
          vaultModal.close();
        }
      },
      false,
      'chrome'
    );
  }

  if (armVaultBtn && vaultInput) {
    registry.on(
      armVaultBtn,
      'click',
      () => {
        try {
          const status = SESSION_VAULT.setKey(vaultInput.value);
          vaultInput.value = '';
          refreshVaultModalBox();
          updateTelemetry(store.getState());
          announce(`Mounted ephemeral Gemini API key in RAM (${status.maskedPreview})`);
        } catch (err) {
          if (vaultStatusBox) {
            vaultStatusBox.className = 'callout callout-danger';
            vaultStatusBox.textContent = err.message;
          }
        }
      },
      false,
      'chrome'
    );
  }

  if (clearVaultBtn && vaultInput) {
    registry.on(
      clearVaultBtn,
      'click',
      () => {
        SESSION_VAULT.clearKey();
        vaultInput.value = '';
        refreshVaultModalBox();
        updateTelemetry(store.getState());
        announce('Wiped API key from volatile RAM vault');
      },
      false,
      'chrome'
    );
  }
}

function bootstrap() {
  store.subscribe(() => {
    renderActiveView();
  });
  setupRovingTabNavigation();
  setupGlobalControls();
  renderActiveView();
}

bootstrap();
