import { parseToSafeFragment } from '../core/security.js';
import { INTEGRITY_BADGES } from '../core/store.js';

/**
 * Create a DOM element cleanly with zero innerHTML and EventListenerRegistry tracking.
 * @param {string} tag
 * @param {object} [props]
 * @param {...any} children
 * @returns {HTMLElement}
 */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  const { listeners, scope = 'view', ...attrs } = props || {};

  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) {
      continue;
    }
    if (key === 'className') {
      el.className = String(val);
    } else if (key === 'textContent') {
      el.textContent = String(val);
    } else if (key === 'value' && ('value' in el)) {
      el.value = String(val);
    } else if (key === 'checked' && ('checked' in el)) {
      el.checked = Boolean(val);
    } else if (key === 'selected' && ('selected' in el)) {
      el.selected = Boolean(val);
    } else if (key === 'disabled' && ('disabled' in el)) {
      el.disabled = Boolean(val);
    } else if (key === 'htmlFor') {
      el.htmlFor = String(val);
    } else if (key === 'tabIndex') {
      el.tabIndex = Number(val);
    } else if (key === 'dataset' && typeof val === 'object') {
      for (const [dk, dv] of Object.entries(val)) {
        el.dataset[dk] = String(dv);
      }
    } else if (val === true) {
      el.setAttribute(key, '');
    } else {
      el.setAttribute(key, String(val));
    }
  }

  if (listeners && typeof listeners === 'object' && props._registry) {
    for (const [evType, handler] of Object.entries(listeners)) {
      if (typeof handler === 'function') {
        props._registry.on(el, evType, handler, false, scope);
      }
    }
  } else if (listeners && typeof listeners === 'object') {
    for (const [evType, handler] of Object.entries(listeners)) {
      if (typeof handler === 'function') {
        el.addEventListener(evType, handler);
      }
    }
  }

  appendChildren(el, children);
  return el;
}

function appendChildren(parent, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (Array.isArray(child)) {
      appendChildren(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
}

/**
 * Bound element builder bound to a specific EventListenerRegistry & view scope.
 * Guarantees zero detached-DOM listener leaks across view switches.
 * @param {import('../core/security.js').EventListenerRegistry} registry
 * @param {string} scope
 */
export function createScopedBuilder(registry, scope) {
  return (tag, props = {}, ...children) => h(tag, { ...props, _registry: registry, scope }, ...children);
}

/**
 * Mount untrusted/template HTML safely through the mXSS & DOM Clobbering sanitizer.
 * @param {HTMLElement} container
 * @param {string} dirtyHtml
 */
export function mountSafeHtml(container, dirtyHtml) {
  const fragment = parseToSafeFragment(dirtyHtml, document);
  container.replaceChildren(fragment);
}

/**
 * Announce live status changes to screen readers via #sr-announcer.
 * @param {string} message
 */
export function announce(message) {
  const region = document.getElementById('sr-announcer');
  if (!region) return;
  region.textContent = '';
  requestAnimationFrame(() => {
    region.textContent = String(message);
  });
}

export function formatLpa(value) {
  const num = Number(value || 0);
  return `${num.toFixed(2)} LPA`;
}

export function formatShortDate(iso) {
  if (!iso) return 'N/A';
  return String(iso).slice(0, 10);
}

export function badgeClassForIntegrity(badge) {
  if (badge === INTEGRITY_BADGES.VERIFIED) return 'badge badge-ok';
  if (badge === INTEGRITY_BADGES.PENDING) return 'badge badge-warn';
  if (badge === INTEGRITY_BADGES.FORGERY) return 'badge badge-danger';
  return 'badge badge-neutral';
}

export function badgeClassForLifecycle(status) {
  if (status === 'Joined' || status === 'Accepted') return 'badge badge-ok';
  if (status === 'Under Review' || status === 'Issued') return 'badge badge-warn';
  if (status === 'Offer Revoked') return 'badge badge-danger';
  return 'badge badge-neutral';
}

export function badgeClassForFraud(status) {
  if (status === 'Blacklist Confirmed') return 'badge badge-danger';
  if (status === 'Under Formal Inquiry' || status === 'Reported') return 'badge badge-warn';
  return 'badge badge-ok';
}

/**
 * Render P25 / Median / P75 Role Salary Benchmark chart on HTML5 Canvas 2D.
 * @param {HTMLCanvasElement} canvas
 * @param {Array<object>} benchmarks
 * @param {string} theme
 */
export function drawBenchmarkChart(canvas, benchmarks, theme = 'dark') {
  if (!canvas || typeof canvas.getContext !== 'function') return;
  const visible = benchmarks.filter((b) => !b.suppressed).slice(0, 8);
  const ctx = canvas.getContext('2d');
  const width = 760;
  const height = Math.max(240, 48 + visible.length * 36);
  canvas.width = width;
  canvas.height = height;

  const isLight = theme === 'light';
  const textCol = isLight ? '#06281e' : '#ecfdf5';
  const mutedCol = isLight ? '#3e6457' : '#8fb3a5';
  const gridCol = isLight ? 'rgba(6,95,70,0.14)' : 'rgba(52,211,153,0.14)';
  const rangeCol = isLight ? 'rgba(4,120,87,0.32)' : 'rgba(16,185,129,0.34)';
  const strokeCol = isLight ? '#047857' : '#34d399';
  const medianCol = isLight ? '#065f46' : '#6ee7b7';

  ctx.clearRect(0, 0, width, height);
  const leftPad = 185;
  const rightPad = 45;
  const topPad = 24;
  const plotW = width - leftPad - rightPad;
  const maxLpa = Math.max(32, ...visible.map((b) => (b.p75 || 0) * 1.15));

  ctx.font = '12px Inter, Segoe UI, system-ui, sans-serif';
  ctx.textBaseline = 'middle';

  // Vertical scale ticks
  for (let tick = 0; tick <= 32; tick += 8) {
    const x = leftPad + (tick / maxLpa) * plotW;
    ctx.strokeStyle = gridCol;
    ctx.beginPath();
    ctx.moveTo(x, topPad);
    ctx.lineTo(x, height - 22);
    ctx.stroke();

    ctx.fillStyle = mutedCol;
    ctx.textAlign = 'center';
    ctx.fillText(`${tick}L`, x, height - 10);
  }

  visible.forEach((b, idx) => {
    const y = topPad + idx * 36 + 18;
    const x25 = leftPad + ((b.p25 || 0) / maxLpa) * plotW;
    const x50 = leftPad + ((b.median || 0) / maxLpa) * plotW;
    const x75 = leftPad + ((b.p75 || 0) / maxLpa) * plotW;

    ctx.fillStyle = textCol;
    ctx.textAlign = 'right';
    ctx.fillText(`${b.role} (n=${b.sampleSize})`, leftPad - 12, y);

    // P25-P75 interquartile bar
    ctx.fillStyle = rangeCol;
    ctx.strokeStyle = strokeCol;
    ctx.lineWidth = 1.5;
    const barW = Math.max(6, x75 - x25);
    ctx.fillRect(x25, y - 8, barW, 16);
    ctx.strokeRect(x25, y - 8, barW, 16);

    // Median diamond
    ctx.fillStyle = medianCol;
    ctx.beginPath();
    ctx.moveTo(x50, y - 9);
    ctx.lineTo(x50 + 7, y);
    ctx.lineTo(x50, y + 9);
    ctx.lineTo(x50 - 7, y);
    ctx.closePath();
    ctx.fill();

    ctx.fillStyle = mutedCol;
    ctx.textAlign = 'left';
    ctx.fillText(`${b.p25}-${b.p75}L`, x75 + 6, y);
  });
}
