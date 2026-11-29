import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

const MAX_SIZE_HARD_LIMIT = 1024 * 1024; // 1 MB strict ceiling
const TARGET_FOOTPRINT_LIMIT = 280 * 1024; // 280 KB target ceiling

const IGNORED_DIRS = new Set(['.git', 'node_modules', '.vercel']);
const CODE_EXTS = new Set(['.js', '.mjs', '.html', '.css', '.json']);

const SECRET_PATTERNS = [
  { name: 'Google/Gemini API key literal', rx: /AIza[0-9A-Za-z\-_]{25,}/g },
  { name: 'OpenAI-style key literal', rx: /sk-[0-9A-Za-z]{20,}/g },
  { name: 'GitHub token literal', rx: /ghp_[0-9A-Za-z]{20,}/g },
  { name: 'AWS Access Key literal', rx: /AKIA[0-9A-Z]{16}/g },
  { name: 'Private key block', rx: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g }
];

async function collectFiles(dir) {
  const out = [];
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await collectFiles(full)));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

async function runLint() {
  const violations = [];
  const files = await collectFiles(ROOT_DIR);

  let totalBytes = 0;
  for (const file of files) {
    const stat = await fs.stat(file);
    totalBytes += stat.size;
  }

  if (totalBytes >= MAX_SIZE_HARD_LIMIT) {
    violations.push(`Footprint violation: ${totalBytes} bytes exceeds 1 MB ceiling.`);
  }
  if (totalBytes >= TARGET_FOOTPRINT_LIMIT) {
    violations.push(`Footprint target violation: ${totalBytes} bytes exceeds 280 KB spec.`);
  }

  // Verify package.json zero dependencies & ESM
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  if (pkg.type !== 'module') {
    violations.push('package.json must set "type": "module".');
  }
  if (Object.keys(pkg.dependencies || {}).length > 0 || Object.keys(pkg.devDependencies || {}).length > 0) {
    violations.push('package.json must have 0 runtime and 0 dev dependencies.');
  }

  // Verify vercel.json CSP & HSTS headers
  const vercel = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'vercel.json'), 'utf8'));
  const headers = vercel?.headers?.[0]?.headers || [];
  const headerMap = new Map(headers.map((h) => [h.key.toLowerCase(), h.value]));
  const csp = headerMap.get('content-security-policy') || '';
  const hsts = headerMap.get('strict-transport-security') || '';
  if (!hsts.includes('max-age=')) {
    violations.push('vercel.json missing Strict-Transport-Security header.');
  }
  if (!csp.includes("default-src 'self'") || csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'")) {
    violations.push('vercel.json CSP must enforce strict policy without unsafe-inline or unsafe-eval.');
  }

  // Scan code files
  for (const file of files) {
    const rel = path.relative(ROOT_DIR, file).replace(/\\/g, '/');
    const ext = path.extname(file).toLowerCase();
    if (!CODE_EXTS.has(ext)) continue;

    const text = await fs.readFile(file, 'utf8');
    const isSelfLinter = rel === 'scripts/lint.js';
    const isTestFile = rel === 'test.js';

    if (!isSelfLinter && !isTestFile) {
      if (/\beval\s*\(/.test(text) || /\bnew\s+Function\s*\(/.test(text)) {
        violations.push(`${rel}: Disallowed dynamic code execution (eval / new Function).`);
      }
      if (/set(?:Timeout|Interval)\s*\(\s*['"`]/.test(text)) {
        violations.push(`${rel}: Disallowed string-evaluated timer call.`);
      }
      if (/\.innerHTML\b|\.outerHTML\b|\.insertAdjacentHTML\b|document\.write\s*\(/i.test(text)) {
        violations.push(`${rel}: Disallowed unescaped HTML sink (innerHTML/outerHTML/insertAdjacentHTML/document.write).`);
      }
    }

    if (rel === 'index.html') {
      if (/\son[a-z]+\s*=/i.test(text)) {
        violations.push('index.html: Inline event handler attributes are forbidden by CSP.');
      }
      if (/\sstyle\s*=/i.test(text)) {
        violations.push('index.html: Inline style attributes are forbidden by strict style-src.');
      }
    }

    if (!isSelfLinter && !isTestFile) {
      for (const pat of SECRET_PATTERNS) {
        if (pat.rx.test(text)) {
          violations.push(`${rel}: Potential hardcoded credential detected (${pat.name}).`);
        }
        pat.rx.lastIndex = 0;
      }
    }

    if (rel === 'src/core/security.js') {
      if (/localStorage|sessionStorage|document\.cookie/.test(text)) {
        violations.push('src/core/security.js: SESSION_VAULT module must never touch persistent storage or cookies.');
      }
    }
  }

  const kb = (totalBytes / 1024).toFixed(2);
  if (violations.length > 0) {
    process.stderr.write(`VeriHire Security Linter FAILED (${kb} KB total):\n`);
    for (const v of violations) {
      process.stderr.write(`  - ${v}\n`);
    }
    process.exit(1);
  }

  process.stdout.write(
    `VeriHire Security Linter PASSED: ${files.length} files, ${kb} KB total (< 280 KB target), 0 evals, 0 innerHTML sinks, 0 secret leaks.\n`
  );
}

runLint();
