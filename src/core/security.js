/**
 * Core security primitives for VeriHire:
 * - Synchronous FIPS 180-4 SHA-256 hashing & VH-XXXXX certificate minting
 * - Ephemeral RAM-Only Gemini API Vault (SESSION_VAULT)
 * - mXSS & DOM Clobbering resistant HTML sanitizer preserving form controls
 * - Bounded LRUCache
 * - Zero-leak EventListenerRegistry
 */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const TEXT_ENCODER = new TextEncoder();

/**
 * Compute deterministic SHA-256 hex digest synchronously.
 * @param {string} message
 * @returns {string}
 */
export function sha256Hex(message) {
  const bytes = TEXT_ENCODER.encode(String(message ?? ''));
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  return Array.from(h, (word) => word.toString(16).padStart(8, '0')).join('');
}

const BASE32_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/**
 * Derive a tamper-evident VH-XXXXX offer code and full SHA-256 certificate digest.
 * @param {object} payload
 * @returns {{ offerHash: string, certificateDigest: string }}
 */
export function mintOfferCertificate(payload) {
  const canonical = JSON.stringify({
    companyCin: String(payload.companyCin || '').trim().toUpperCase(),
    candidateId: String(payload.candidateId || '').trim().toUpperCase(),
    designation: String(payload.designation || '').trim(),
    totalCtc: Number(payload.totalCtc || 0),
    joiningDate: String(payload.joiningDate || '').trim(),
    issuedAt: String(payload.issuedAt || '').trim(),
    nonce: String(payload.nonce || '')
  });
  const certificateDigest = sha256Hex(canonical);
  let code = '';
  for (let i = 0; i < 5; i++) {
    const byteVal = parseInt(certificateDigest.slice(i * 2, i * 2 + 2), 16);
    code += BASE32_ALPHABET[byteVal % BASE32_ALPHABET.length];
  }
  return {
    offerHash: `VH-${code}`,
    certificateDigest
  };
}

/**
 * Ephemeral RAM-only vault for user-supplied Gemini API key.
 * Keys live strictly inside closure RAM and never touch persistent storage or cookies.
 */
function createSessionVault() {
  let ramKey = '';
  let loadedAt = null;

  return Object.freeze({
    setKey(rawKey) {
      const normalized = typeof rawKey === 'string' ? rawKey.trim() : '';
      if (!normalized || normalized.length < 12 || /[\r\n\0\s]/.test(normalized)) {
        throw new Error('Invalid API key format: must be >= 12 non-whitespace characters.');
      }
      ramKey = normalized;
      loadedAt = new Date().toISOString();
      return this.getMaskedStatus();
    },
    hasKey() {
      return ramKey.length >= 12;
    },
    getMaskedStatus() {
      if (!ramKey) {
        return { armed: false, maskedPreview: 'Unset (Local Engine)', loadedAt: null };
      }
      const head = ramKey.slice(0, 4);
      const tail = ramKey.slice(-3);
      return {
        armed: true,
        maskedPreview: `${head}••••${tail}`,
        loadedAt
      };
    },
    clearKey() {
      ramKey = '';
      loadedAt = null;
    },
    async withKey(fn) {
      if (!ramKey) {
        throw new Error('SESSION_VAULT is empty. Supply an ephemeral key in RAM first.');
      }
      return fn(ramKey);
    },
    toJSON() {
      return '[REDACTED_RAM_VAULT]';
    }
  });
}

export const SESSION_VAULT = createSessionVault();

/**
 * Bounded O(1) LRU Cache backed by native Map insertion order.
 */
export class LRUCache {
  /**
   * @param {number} [maxSize=64]
   */
  constructor(maxSize = 64) {
    if (!Number.isInteger(maxSize) || maxSize < 1) {
      throw new RangeError('LRUCache maxSize must be a positive integer.');
    }
    this.maxSize = maxSize;
    this.cache = new Map();
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
  }

  get(key) {
    if (!this.cache.has(key)) {
      this.misses += 1;
      return undefined;
    }
    const val = this.cache.get(key);
    this.cache.delete(key);
    this.cache.set(key, val);
    this.hits += 1;
    return val;
  }

  set(key, value) {
    if (this.cache.has(key)) {
      this.cache.delete(key);
    } else if (this.cache.size >= this.maxSize) {
      const oldestKey = this.cache.keys().next().value;
      this.cache.delete(oldestKey);
      this.evictions += 1;
    }
    this.cache.set(key, value);
    return this;
  }

  has(key) {
    return this.cache.has(key);
  }

  delete(key) {
    return this.cache.delete(key);
  }

  clear() {
    this.cache.clear();
  }

  get size() {
    return this.cache.size;
  }

  getStats() {
    const total = this.hits + this.misses;
    return {
      size: this.cache.size,
      maxSize: this.maxSize,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      hitRate: total === 0 ? 0 : Math.round((this.hits / total) * 100)
    };
  }
}

/**
 * Centralized EventListenerRegistry preventing detached-DOM listener leaks across view renders.
 */
export class EventListenerRegistry {
  constructor() {
    /** @type {Map<string, Array<{ target: EventTarget, type: string, listener: Function, options: any }>>} */
    this.scopes = new Map();
  }

  /**
   * Register an event listener bound to a logical scope (typically a view name).
   * @param {EventTarget} target
   * @param {string} type
   * @param {Function} listener
   * @param {boolean|AddEventListenerOptions} [options=false]
   * @param {string} [scope='global']
   */
  on(target, type, listener, options = false, scope = 'global') {
    if (!target || typeof target.addEventListener !== 'function') {
      return;
    }
    target.addEventListener(type, listener, options);
    if (!this.scopes.has(scope)) {
      this.scopes.set(scope, []);
    }
    this.scopes.get(scope).push({ target, type, listener, options });
  }

  /**
   * Unregister all listeners associated with a given scope.
   * @param {string} scope
   * @returns {number}
   */
  cleanupScope(scope) {
    const entries = this.scopes.get(scope);
    if (!entries || entries.length === 0) {
      return 0;
    }
    for (const entry of entries) {
      if (entry.target && typeof entry.target.removeEventListener === 'function') {
        entry.target.removeEventListener(entry.type, entry.listener, entry.options);
      }
    }
    const removed = entries.length;
    this.scopes.delete(scope);
    return removed;
  }

  cleanupAll() {
    let total = 0;
    for (const scope of [...this.scopes.keys()]) {
      total += this.cleanupScope(scope);
    }
    return total;
  }

  getActiveCount(scope) {
    if (scope) {
      return (this.scopes.get(scope) || []).length;
    }
    let count = 0;
    for (const list of this.scopes.values()) {
      count += list.length;
    }
    return count;
  }
}

// --- DOM Sanitizer (mXSS + DOM Clobbering Defense) ---

const ALLOWED_TAGS = new Set([
  'A', 'ARTICLE', 'ASIDE', 'B', 'BLOCKQUOTE', 'BR', 'BUTTON', 'CANVAS', 'CAPTION',
  'CODE', 'DETAILS', 'DIV', 'EM', 'FIELDSET', 'FOOTER', 'FORM', 'H1', 'H2', 'H3',
  'H4', 'H5', 'H6', 'HEADER', 'HR', 'I', 'IMG', 'INPUT', 'LABEL', 'LEGEND', 'LI',
  'MAIN', 'MARK', 'NAV', 'OL', 'OPTGROUP', 'OPTION', 'OUTPUT', 'P', 'PRE', 'PROGRESS',
  'S', 'SECTION', 'SELECT', 'SMALL', 'SPAN', 'STRONG', 'SUMMARY', 'TABLE', 'TBODY',
  'TD', 'TEXTAREA', 'TFOOT', 'TH', 'THEAD', 'TIME', 'TR', 'U', 'UL'
]);

// Tags whose entire inner subtree must be dropped (prevents mXSS via noscript/svg/math/style/script)
const OPAQUE_BLOCKED_TAGS = new Set([
  'SCRIPT', 'STYLE', 'IFRAME', 'FRAME', 'FRAMESET', 'OBJECT', 'EMBED', 'APPLET',
  'SVG', 'MATH', 'NOSCRIPT', 'TEMPLATE', 'BASE', 'META', 'LINK', 'TITLE', 'XMP'
]);

const VOID_TAGS = new Set(['BR', 'HR', 'IMG', 'INPUT']);

const ALLOWED_ATTRS = new Set([
  'accept', 'alt', 'autocomplete', 'checked', 'class', 'cols', 'colspan', 'datetime',
  'disabled', 'download', 'for', 'height', 'href', 'id', 'max', 'maxlength', 'min',
  'minlength', 'multiple', 'name', 'placeholder', 'readonly', 'rel', 'required',
  'role', 'rows', 'rowspan', 'scope', 'selected', 'src', 'step', 'tabindex',
  'target', 'title', 'type', 'value', 'width'
]);

// Attributes prone to DOM Clobbering when given global/document/form property identifiers
const CLOBBERED_IDENTIFIERS = new Set([
  'window', 'document', 'self', 'top', 'parent', 'frames', 'location', 'history',
  'navigator', 'cookie', 'domain', 'referrer', 'title', 'body', 'head', 'forms',
  'images', 'links', 'scripts', 'embeds', 'anchors', 'applets', 'all', 'url',
  'defaultview', 'implementation', 'getelementbyid', 'queryselector', 'queryselectorall',
  'createelement', 'write', 'writeln', 'execcommand', 'localstorage', 'sessionstorage',
  'indexeddb', 'crypto', 'fetch', 'eval', 'function', 'constructor', '__proto__',
  'prototype', 'tostring', 'valueof', 'alert', 'confirm', 'prompt', 'addeventlistener',
  'submit', 'reset', 'action', 'method', 'elements', 'length', 'session_vault', 'verihire'
]);

const NAMED_ENTITIES = Object.freeze({
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  colon: ':'
});

function decodeEntities(value) {
  return String(value).replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);?/gi, (_, entity) => {
    const lower = entity.toLowerCase();
    if (lower.startsWith('#x')) {
      const code = parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(Math.min(code, 0x10ffff)) : '';
    }
    if (lower.startsWith('#')) {
      const code = parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(Math.min(code, 0x10ffff)) : '';
    }
    return NAMED_ENTITIES[lower] ?? `&${entity};`;
  });
}

function escapeHtmlText(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeAttrValue(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function isSafeUrl(rawValue) {
  const decoded = decodeEntities(rawValue)
    .replace(/[\u0000-\u0020\u007f-\u009f]+/g, '')
    .trim();
  if (!decoded) {
    return false;
  }
  if (decoded.startsWith('#') || (decoded.startsWith('/') && !decoded.startsWith('//'))) {
    return true;
  }
  if (/^(https?:|mailto:)/i.test(decoded)) {
    return true;
  }
  // Relative path without scheme colon
  if (!decoded.includes(':')) {
    return true;
  }
  return false;
}

/**
 * Sanitize a single attribute name & value; returns null if attribute should be dropped.
 * @param {string} rawName
 * @param {string} rawValue
 * @returns {{ name: string, value: string } | null}
 */
export function sanitizeAttribute(rawName, rawValue) {
  const name = String(rawName || '').trim().toLowerCase();
  if (!name || name.startsWith('on') || name === 'style' || name === 'srcdoc' || name === 'formaction') {
    return null;
  }
  const isAriaOrData = /^aria-[a-z0-9-]+$/.test(name) || /^data-[a-z0-9-]+$/.test(name);
  if (!ALLOWED_ATTRS.has(name) && !isAriaOrData) {
    return null;
  }

  let value = decodeEntities(String(rawValue ?? '')).replace(/\u0000/g, '');

  if (name === 'href' || name === 'src') {
    if (!isSafeUrl(value)) {
      return null;
    }
  }

  if (name === 'id' || name === 'name') {
    const trimmed = value.trim();
    if (!trimmed) {
      return null;
    }
    if (CLOBBERED_IDENTIFIERS.has(trimmed.toLowerCase())) {
      value = `vh-safe-${trimmed}`;
    } else {
      value = trimmed;
    }
  }

  if (name === 'target' && value.toLowerCase() === '_blank') {
    // Kept safely; callers also enforce rel=noopener noreferrer on _blank anchors
    return { name, value: '_blank' };
  }

  return { name, value };
}

/**
 * Tokenize and build a sanitized lightweight AST from raw HTML string.
 * Works identically in both browser and Node environments without innerHTML.
 * @param {string} dirtyHtml
 * @returns {Array<object>}
 */
function parseSanitizedAst(dirtyHtml) {
  const input = String(dirtyHtml ?? '').replace(/\u0000/g, '');
  const rootChildren = [];
  const stack = [{ tag: 'ROOT', children: rootChildren }];
  let blockedDepth = 0;
  let blockedTagName = '';

  const len = input.length;
  let i = 0;

  while (i < len) {
    const lt = input.indexOf('<', i);
    if (lt === -1) {
      if (blockedDepth === 0) {
        const text = input.slice(i);
        if (text) {
          stack[stack.length - 1].children.push({ type: 'text', value: decodeEntities(text) });
        }
      }
      break;
    }

    if (lt > i && blockedDepth === 0) {
      const text = input.slice(i, lt);
      stack[stack.length - 1].children.push({ type: 'text', value: decodeEntities(text) });
    }

    // HTML comments or doctypes
    if (input.startsWith('<!--', lt)) {
      const endComment = input.indexOf('-->', lt + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }
    if (input.startsWith('<!', lt) || input.startsWith('<?', lt)) {
      const endDecl = input.indexOf('>', lt + 2);
      i = endDecl === -1 ? len : endDecl + 1;
      continue;
    }

    // Scan end of tag accounting for quoted attributes
    let cursor = lt + 1;
    let quote = '';
    while (cursor < len) {
      const ch = input[cursor];
      if (quote) {
        if (ch === quote) {
          quote = '';
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        break;
      }
      cursor += 1;
    }
    if (cursor >= len) {
      // Unterminated tag literal: emit as escaped text only outside blocked elements
      if (blockedDepth === 0) {
        stack[stack.length - 1].children.push({ type: 'text', value: input.slice(lt) });
      }
      break;
    }

    const rawTagBody = input.slice(lt + 1, cursor).trim();
    i = cursor + 1;

    if (!rawTagBody) {
      continue;
    }

    const isClosing = rawTagBody.startsWith('/');
    const tagHeader = isClosing ? rawTagBody.slice(1).trim() : rawTagBody;
    const tagMatch = /^([a-zA-Z][a-zA-Z0-9-]*)/.exec(tagHeader);
    if (!tagMatch) {
      continue;
    }
    const tagUpper = tagMatch[1].toUpperCase();

    if (blockedDepth > 0) {
      if (isClosing && tagUpper === blockedTagName) {
        blockedDepth -= 1;
        if (blockedDepth === 0) {
          blockedTagName = '';
        }
      } else if (!isClosing && tagUpper === blockedTagName) {
        blockedDepth += 1;
      }
      continue;
    }

    if (OPAQUE_BLOCKED_TAGS.has(tagUpper)) {
      if (!isClosing && !rawTagBody.endsWith('/')) {
        blockedDepth = 1;
        blockedTagName = tagUpper;
      }
      continue;
    }

    if (isClosing) {
      if (ALLOWED_TAGS.has(tagUpper)) {
        for (let s = stack.length - 1; s >= 1; s--) {
          if (stack[s].tag === tagUpper) {
            stack.length = s;
            break;
          }
        }
      }
      continue;
    }

    if (!ALLOWED_TAGS.has(tagUpper)) {
      // Unknown/disallowed non-executable tag: unwrap children safely
      continue;
    }

    // Parse attributes safely
    const attrStr = tagHeader.slice(tagMatch[1].length);
    const selfClosing = rawTagBody.endsWith('/') || VOID_TAGS.has(tagUpper);
    const attrs = new Map();
    const attrRegex = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let m;
    while ((m = attrRegex.exec(attrStr)) !== null) {
      const attrRawName = m[1];
      if (attrRawName === '/') {
        continue;
      }
      const attrRawVal = m[2] ?? m[3] ?? m[4] ?? '';
      const clean = sanitizeAttribute(attrRawName, attrRawVal);
      if (clean && !attrs.has(clean.name)) {
        attrs.set(clean.name, clean.value);
      }
    }

    if (tagUpper === 'A' && attrs.get('target') === '_blank') {
      attrs.set('rel', 'noopener noreferrer');
    }

    const node = {
      type: 'element',
      tag: tagUpper,
      attrs: Object.fromEntries(attrs.entries()),
      children: []
    };
    stack[stack.length - 1].children.push(node);

    if (!selfClosing) {
      stack.push(node);
    }
  }

  return rootChildren;
}

function serializeAst(nodes) {
  let out = '';
  for (const node of nodes) {
    if (node.type === 'text') {
      out += escapeHtmlText(node.value);
      continue;
    }
    const tagLower = node.tag.toLowerCase();
    const attrParts = [];
    for (const [k, v] of Object.entries(node.attrs)) {
      attrParts.push(v === '' && (k === 'disabled' || k === 'checked' || k === 'selected' || k === 'readonly' || k === 'required' || k === 'multiple')
        ? k
        : `${k}="${escapeAttrValue(v)}"`);
    }
    const open = attrParts.length > 0 ? `<${tagLower} ${attrParts.join(' ')}>` : `<${tagLower}>`;
    if (VOID_TAGS.has(node.tag)) {
      out += open;
    } else {
      out += `${open}${serializeAst(node.children)}</${tagLower}>`;
    }
  }
  return out;
}

/**
 * Sanitize untrusted HTML string against XSS, mXSS, and DOM Clobbering,
 * while explicitly preserving form controls (SELECT, OPTION, CANVAS, INPUT, BUTTON).
 * @param {string} dirtyHtml
 * @returns {string}
 */
export function sanitizeHTML(dirtyHtml) {
  // Two-pass normalization ensures idempotent output free of mXSS mutation surprises
  const firstPass = serializeAst(parseSanitizedAst(dirtyHtml));
  return serializeAst(parseSanitizedAst(firstPass));
}

/**
 * Build an inert, sanitized DOM DocumentFragment without ever assigning innerHTML.
 * Browser calls use real DOM nodes; also verifies with DOMParser when available.
 * @param {string} dirtyHtml
 * @param {Document} [doc]
 * @returns {DocumentFragment}
 */
export function parseToSafeFragment(dirtyHtml, doc = globalThis.document) {
  if (!doc || typeof doc.createDocumentFragment !== 'function') {
    throw new Error('parseToSafeFragment requires a DOM Document.');
  }

  const fragment = doc.createDocumentFragment();
  const safeHtml = sanitizeHTML(dirtyHtml);

  // Use browser native DOMParser when available for canonical HTML5 parsing,
  // then walk nodes and recreate via createElement/createTextNode (zero innerHTML!).
  if (typeof globalThis.DOMParser === 'function') {
    const parser = new globalThis.DOMParser();
    const parsedDoc = parser.parseFromString(safeHtml, 'text/html');
    const appendWalked = (sourceNode, targetParent) => {
      for (const child of sourceNode.childNodes) {
        if (child.nodeType === 3) {
          targetParent.appendChild(doc.createTextNode(child.nodeValue || ''));
        } else if (child.nodeType === 1) {
          const tag = child.tagName.toUpperCase();
          if (OPAQUE_BLOCKED_TAGS.has(tag)) {
            continue;
          }
          if (!ALLOWED_TAGS.has(tag)) {
            appendWalked(child, targetParent);
            continue;
          }
          const el = doc.createElement(tag.toLowerCase());
          for (const attr of child.attributes) {
            const clean = sanitizeAttribute(attr.name, attr.value);
            if (clean) {
              el.setAttribute(clean.name, clean.value);
            }
          }
          if (tag === 'A' && el.getAttribute('target') === '_blank') {
            el.setAttribute('rel', 'noopener noreferrer');
          }
          appendWalked(child, el);
          targetParent.appendChild(el);
        }
      }
    };
    if (parsedDoc && parsedDoc.body) {
      appendWalked(parsedDoc.body, fragment);
    }
    return fragment;
  }

  const ast = parseSanitizedAst(safeHtml);
  const buildFromAst = (nodes, targetParent) => {
    for (const node of nodes) {
      if (node.type === 'text') {
        targetParent.appendChild(doc.createTextNode(node.value));
      } else {
        const el = doc.createElement(node.tag.toLowerCase());
        for (const [k, v] of Object.entries(node.attrs)) {
          el.setAttribute(k, v);
        }
        buildFromAst(node.children, el);
        targetParent.appendChild(el);
      }
    }
  };
  buildFromAst(ast, fragment);
  return fragment;
}
