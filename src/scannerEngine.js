'use strict';

const fs = require('node:fs');
const path = require('node:path');

const FULL_SHA_RX = /@[a-f0-9]{40}(?:\s+#.*)?$/i;
const COPYLEFT_RX = /\b(?:A?GPL(?:-[0-9.]+(?:-only|-or-later)?)?|SSPL(?:-[0-9.]+)?)\b/i;
const UNTRUSTED_EXPR_RX = /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_ref|discussion|review|commits)[^}]*\}\}/i;
const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.slopsquat-audit',
  '.vibeship-remediation',
  '.mcp-optimized',
  'dist',
  'build',
  '.next',
  '__pycache__',
  '.venv',
]);

function normalizeSlashes(p) {
  return String(p || '').replace(/\\/g, '/');
}

function isWorkflowPath(filePath) {
  const norm = normalizeSlashes(filePath).toLowerCase();
  return norm.includes('/.github/workflows/') && (norm.endsWith('.yml') || norm.endsWith('.yaml'));
}

function isSupportedTarget(filePath) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  return base === 'package.json' || base === 'requirements.txt' || isWorkflowPath(filePath);
}

function findLineNumber(lines, pattern, startIndex = 0) {
  for (let i = startIndex; i < lines.length; i += 1) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return 1;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function stripVersionPrefix(spec) {
  const raw = String(spec || '').trim();
  if (!raw || raw === '*' || raw.toLowerCase() === 'latest') return null;
  if (raw.startsWith('workspace:') || raw.startsWith('file:') || raw.startsWith('git+') || raw.startsWith('http')) {
    return null;
  }
  const cleaned = raw.replace(/^[\^~>=<\s]+/, '').split(/\s+/)[0];
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(cleaned) ? cleaned : null;
}

function daysSinceIso(isoStr, nowMs = Date.now()) {
  const ts = Date.parse(isoStr || '');
  if (!Number.isFinite(ts)) return null;
  return Math.max(0, Math.floor((nowMs - ts) / 86400000));
}

function encodeNpmPackage(name) {
  if (name.startsWith('@')) {
    return '@' + encodeURIComponent(name.slice(1));
  }
  return encodeURIComponent(name);
}

function scanPackageJson(filePath, text) {
  const findings = [];
  const packages = [];
  const lines = String(text || '').split(/\r?\n/);

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    findings.push({
      severity: 'WARN',
      code: 'INVALID_PACKAGE_JSON',
      filePath,
      line: 1,
      target: path.basename(filePath),
      detail: `Unable to parse package.json cleanly: ${err.message}`,
      fix: 'Fix JSON syntax errors so dependencies and license metadata can be verified.',
    });
    return { filePath, targetType: 'package.json', findings, packages };
  }

  if (parsed && typeof parsed === 'object') {
    const rawLicense = typeof parsed.license === 'string'
      ? parsed.license
      : Array.isArray(parsed.licenses)
        ? parsed.licenses.map((x) => (x && x.type) || '').join(' ')
        : '';
    if (rawLicense && COPYLEFT_RX.test(rawLicense)) {
      const line = findLineNumber(lines, /"license"\s*:/i);
      findings.push({
        severity: 'HIGH',
        code: 'COPYLEFT_LICENSE_RISK',
        filePath,
        line,
        target: rawLicense,
        detail: `Declared license "${rawLicense}" includes strong copyleft terms (GPL/AGPL/SSPL).`,
        fix: 'Verify commercial/SaaS legal compatibility or replace with MIT/Apache-2.0/BSD-licensed alternatives.',
      });
    }

    const depSections = ['dependencies', 'devDependencies', 'optionalDependencies'];
    for (const section of depSections) {
      const block = parsed[section];
      if (!block || typeof block !== 'object') continue;
      for (const [name, rawVer] of Object.entries(block)) {
        const verStr = String(rawVer || '').trim();
        const keyRx = new RegExp(`"${escapeRegExp(name)}"\\s*:`);
        const line = findLineNumber(lines, keyRx);
        if (!verStr || verStr === '*' || verStr.toLowerCase() === 'latest' || verStr === 'x') {
          findings.push({
            severity: 'HIGH',
            code: 'UNPINNED_WILDCARD_DEP',
            filePath,
            line,
            target: `${name}: "${verStr}"`,
            detail: `Unpinned wildcard/latest npm version "${verStr || '(empty)'}" exposes builds to supply-chain drift.`,
            fix: `Pin "${name}" to an audited semver version or lockfile-verified release.`,
          });
        }
        packages.push({
          ecosystem: 'npm',
          name,
          rawSpec: verStr,
          cleanVersion: stripVersionPrefix(verStr),
          exactPin: /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(verStr),
          filePath,
          line,
        });
      }
    }
  }

  return { filePath, targetType: 'package.json', findings, packages };
}

function scanRequirementsTxt(filePath, text) {
  const findings = [];
  const packages = [];
  const lines = String(text || '').split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const noComment = rawLine.replace(/#.*$/, '').trim();
    if (!noComment || noComment.startsWith('-')) return;
    const match = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$/.exec(noComment);
    if (!match) return;
    const name = match[1];
    const spec = (match[2] || '').trim();
    const line = idx + 1;

    let cleanVersion = null;
    let exactPin = false;
    const eqMatch = /^==\s*([A-Za-z0-9._-]+)$/.exec(spec);
    if (eqMatch) {
      cleanVersion = eqMatch[1];
      exactPin = true;
    }

    if (!spec || spec.includes('*')) {
      findings.push({
        severity: 'HIGH',
        code: 'UNPINNED_PYTHON_DEP',
        filePath,
        line,
        target: noComment,
        detail: `Python dependency "${name}" has no exact "==" pin (${spec || 'unpinned'}), creating reproducible-build & slopsquat drift.`,
        fix: `Pin exact version after verifying PyPI metadata, e.g. "${name}==<verified-version>".`,
      });
    } else if (!exactPin) {
      findings.push({
        severity: 'WARN',
        code: 'LOOSE_PYTHON_RANGE',
        filePath,
        line,
        target: noComment,
        detail: `Python dependency "${name}" uses range "${spec}" instead of exact "==" pin.`,
        fix: `Pin "${name}==<version>" for deterministic CI/CD builds.`,
      });
    }

    packages.push({
      ecosystem: 'pypi',
      name,
      rawSpec: spec || 'latest',
      cleanVersion,
      exactPin,
      filePath,
      line,
    });
  });

  return { filePath, targetType: 'requirements.txt', findings, packages };
}

function scanWorkflowYaml(filePath, text) {
  const findings = [];
  const lines = String(text || '').split(/\r?\n/);

  let hasPullRequestTarget = false;
  let prTargetLine = 1;
  let hasWriteAll = false;

  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;

    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      hasWriteAll = true;
      findings.push({
        severity: 'CRITICAL',
        code: 'OVERBROAD_WRITE_ALL_PERMISSIONS',
        filePath,
        line: lineNum,
        target: trimmed,
        detail: 'Top-level "permissions: write-all" grants full GITHUB_TOKEN write scope across all jobs.',
        fix: 'Replace with least-privilege "permissions: { contents: read }" and scope job tokens narrowly.',
      });
    }

    if (/\bpull_request_target\b/.test(trimmed)) {
      hasPullRequestTarget = true;
      prTargetLine = lineNum;
      findings.push({
        severity: 'WARN',
        code: 'PULL_REQUEST_TARGET_TRIGGER',
        filePath,
        line: lineNum,
        target: 'pull_request_target',
        detail: 'Workflow uses "pull_request_target" which executes with base-repo secrets.',
        fix: 'Prefer "pull_request" or never checkout/execute untrusted fork code under "pull_request_target".',
      });
    }

    const usesMatch = /^(?:-\s*)?uses\s*:\s*['"]?([^'"#\s]+(?:\s+#.*)?)/i.exec(trimmed);
    if (usesMatch) {
      const refClean = usesMatch[1].replace(/\s+#.*$/, '').trim();
      if (refClean && !refClean.startsWith('./') && !refClean.startsWith('docker://') && !FULL_SHA_RX.test(refClean)) {
        findings.push({
          severity: 'HIGH',
          code: 'UNPINNED_ACTION_TAG',
          filePath,
          line: lineNum,
          target: refClean,
          detail: `GitHub Action "${refClean}" uses a mutable tag/branch instead of a 40-char immutable commit SHA.`,
          fix: `Pin "${refClean.split('@')[0]}@<40-char-commit-sha> # ${refClean.split('@')[1] || 'tag'}".`,
        });
      }
    }

    if (UNTRUSTED_EXPR_RX.test(rawLine)) {
      findings.push({
        severity: 'CRITICAL',
        code: 'GHA_SCRIPT_INJECTION',
        filePath,
        line: lineNum,
        target: trimmed.slice(0, 80),
        detail: 'Untrusted ${{ github.event.* }} expression interpolated directly inside workflow step.',
        fix: 'Pass untrusted event strings via an intermediate "env:" variable and quote "$ENV_VAR" in shell.',
      });
    }
  });

  if (
    hasPullRequestTarget &&
    /actions\/checkout/i.test(text) &&
    /(?:github\.event\.pull_request\.head|github\.head_ref)/i.test(text)
  ) {
    findings.push({
      severity: 'CRITICAL',
      code: 'PR_TARGET_FORK_CHECKOUT',
      filePath,
      line: prTargetLine,
      target: 'pull_request_target + fork head checkout',
      detail: 'Checking out pull_request.head under "pull_request_target" lets fork PRs execute arbitrary code with write secrets.',
      fix: 'Never checkout PR head ref in a pull_request_target workflow; split privileged artifact handling into workflow_run.',
    });
  }

  if (!hasWriteAll && !/^\s*permissions\s*:/m.test(text)) {
    findings.push({
      severity: 'WARN',
      code: 'MISSING_EXPLICIT_PERMISSIONS',
      filePath,
      line: 1,
      target: path.basename(filePath),
      detail: 'Workflow omits an explicit top-level "permissions:" block.',
      fix: 'Add "permissions: { contents: read }" at workflow top level.',
    });
  }

  return { filePath, targetType: 'github-workflow', findings, packages: [] };
}

function scanFileContent(filePath, text) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  if (base === 'package.json') return scanPackageJson(filePath, text);
  if (base === 'requirements.txt') return scanRequirementsTxt(filePath, text);
  if (isWorkflowPath(filePath)) return scanWorkflowYaml(filePath, text);
  return { filePath, targetType: 'unsupported', findings: [], packages: [] };
}

function collectWorkspaceFiles(rootDir) {
  const results = [];
  if (!rootDir || !fs.existsSync(rootDir)) return results;

  function walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) walk(fullPath);
      } else if (entry.isFile() && isSupportedTarget(fullPath)) {
        results.push(fullPath);
      }
    }
  }

  walk(rootDir);
  return results.sort();
}

function summarizeFindings(findings) {
  let criticalCount = 0;
  let highCount = 0;
  let warnCount = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') criticalCount += 1;
    else if (f.severity === 'HIGH') highCount += 1;
    else warnCount += 1;
  }
  return {
    total: findings.length,
    criticalCount,
    highCount,
    warnCount,
  };
}

function scanWorkspaceDirectory(rootDir) {
  const files = collectWorkspaceFiles(rootDir);
  const findings = [];
  const packages = [];

  for (const filePath of files) {
    const text = fs.readFileSync(filePath, 'utf8');
    const res = scanFileContent(filePath, text);
    findings.push(...res.findings);
    packages.push(...res.packages);
  }

  return {
    rootDir,
    scannedFiles: files,
    findings,
    packages,
    metrics: summarizeFindings(findings),
  };
}

async function fetchJsonSafe(url, { fetchImpl = fetch, method = 'GET', body = undefined, timeoutMs = 6000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method,
      signal: controller.signal,
      headers: body ? { 'Content-Type': 'application/json', Accept: 'application/json' } : { Accept: 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 404) return { status: 404, data: null };
    if (!res.ok) return { status: res.status, data: null };
    return { status: res.status, data: await res.json() };
  } catch (err) {
    return { status: 0, error: err.message, data: null };
  } finally {
    clearTimeout(timer);
  }
}

async function checkPackageAgainstRegistry(pkg, { fetchImpl = fetch, minPackageAgeDays = 14, nowMs = Date.now() } = {}) {
  const findings = [];

  if (pkg.ecosystem === 'pypi') {
    const url = `https://pypi.org/pypi/${encodeURIComponent(pkg.name)}/json`;
    const { status, data } = await fetchJsonSafe(url, { fetchImpl });
    if (status === 404) {
      findings.push({
        severity: 'CRITICAL',
        code: 'PHANTOM_PACKAGE_404',
        filePath: pkg.filePath,
        line: pkg.line,
        target: pkg.name,
        detail: `PyPI package "${pkg.name}" returned 404 (unregistered slopsquatting / hallucinated package risk).`,
        fix: `Remove "${pkg.name}" immediately or verify intended official PyPI distribution name.`,
      });
      return { ...pkg, exists: false, versionExists: false, ageDays: null, license: 'UNKNOWN', findings };
    }
    if (!data) {
      return { ...pkg, exists: null, versionExists: null, ageDays: null, license: 'UNKNOWN', findings };
    }

    const releases = data.releases && typeof data.releases === 'object' ? data.releases : {};
    const allDates = Object.values(releases)
      .flat()
      .map((item) => item && item.upload_time_iso_8601)
      .filter(Boolean)
      .sort();
    const ageDays = allDates.length > 0 ? daysSinceIso(allDates[0], nowMs) : null;

    if (pkg.exactPin && pkg.cleanVersion && !releases[pkg.cleanVersion]) {
      findings.push({
        severity: 'CRITICAL',
        code: 'PHANTOM_VERSION_ETARGET',
        filePath: pkg.filePath,
        line: pkg.line,
        target: `${pkg.name}==${pkg.cleanVersion}`,
        detail: `PyPI package "${pkg.name}" exists, but version "${pkg.cleanVersion}" does not exist.`,
        fix: `Update "${pkg.name}" to an existing published release (latest: ${data.info?.version || 'unknown'}).`,
      });
    }

    if (ageDays !== null && ageDays < minPackageAgeDays) {
      findings.push({
        severity: 'HIGH',
        code: 'NEWLY_REGISTERED_SLOPSQUAT_RISK',
        filePath: pkg.filePath,
        line: pkg.line,
        target: pkg.name,
        detail: `PyPI package "${pkg.name}" is only ${ageDays} day(s) old (< ${minPackageAgeDays}d threshold).`,
        fix: 'Audit maintainer identity and repository provenance before installing.',
      });
    }

    const lic = String(
      data.info?.license || (Array.isArray(data.info?.classifiers) ? data.info.classifiers.join(' ') : 'UNKNOWN')
    );
    if (COPYLEFT_RX.test(lic)) {
      findings.push({
        severity: 'HIGH',
        code: 'COPYLEFT_LICENSE_RISK',
        filePath: pkg.filePath,
        line: pkg.line,
        target: `${pkg.name} (${lic.slice(0, 48)})`,
        detail: `PyPI package "${pkg.name}" declares copyleft license metadata (${lic.slice(0, 60)}).`,
        fix: 'Confirm legal compliance or swap for permissively licensed dependency.',
      });
    }

    return {
      ...pkg,
      exists: true,
      versionExists: pkg.exactPin && pkg.cleanVersion ? Boolean(releases[pkg.cleanVersion]) : true,
      resolvedVersion: pkg.cleanVersion || data.info?.version || null,
      ageDays,
      license: lic,
      findings,
    };
  }

  // npm ecosystem
  const url = `https://registry.npmjs.org/${encodeNpmPackage(pkg.name)}`;
  const { status, data } = await fetchJsonSafe(url, { fetchImpl });
  if (status === 404) {
    findings.push({
      severity: 'CRITICAL',
      code: 'PHANTOM_PACKAGE_404',
      filePath: pkg.filePath,
      line: pkg.line,
      target: pkg.name,
      detail: `npm package "${pkg.name}" returned 404 Not Found (unregistered slopsquatting / hallucinated dependency risk).`,
      fix: `Remove "${pkg.name}" or verify exact package spelling before running npm install.`,
    });
    return { ...pkg, exists: false, versionExists: false, ageDays: null, license: 'UNKNOWN', findings };
  }
  if (!data) {
    return { ...pkg, exists: null, versionExists: null, ageDays: null, license: 'UNKNOWN', findings };
  }

  const timeMap = data.time && typeof data.time === 'object' ? data.time : {};
  const createdIso = timeMap.created || Object.values(timeMap).sort()[0] || null;
  const ageDays = createdIso ? daysSinceIso(createdIso, nowMs) : null;
  const versions = data.versions && typeof data.versions === 'object' ? data.versions : {};
  const latestVer = data['dist-tags'] && data['dist-tags'].latest ? data['dist-tags'].latest : null;

  if (pkg.cleanVersion && !versions[pkg.cleanVersion]) {
    findings.push({
      severity: 'CRITICAL',
      code: 'PHANTOM_VERSION_ETARGET',
      filePath: pkg.filePath,
      line: pkg.line,
      target: `${pkg.name}@${pkg.cleanVersion}`,
      detail: `npm package "${pkg.name}" exists, but version "${pkg.cleanVersion}" is ETARGET / unpublished.`,
      fix: `Replace "${pkg.cleanVersion}" with a real published version (latest: ${latestVer || 'unknown'}).`,
    });
  }

  if (ageDays !== null && ageDays < minPackageAgeDays) {
    findings.push({
      severity: 'HIGH',
      code: 'NEWLY_REGISTERED_SLOPSQUAT_RISK',
      filePath: pkg.filePath,
      line: pkg.line,
      target: pkg.name,
      detail: `npm package "${pkg.name}" was created ${ageDays} day(s) ago (< ${minPackageAgeDays}d threshold).`,
      fix: 'Verify npm publisher provenance and GitHub repository ownership before installing.',
    });
  }

  const verMeta = (pkg.cleanVersion && versions[pkg.cleanVersion]) || (latestVer && versions[latestVer]) || {};
  const lic = String(verMeta.license || data.license || 'UNKNOWN');
  if (COPYLEFT_RX.test(lic)) {
    findings.push({
      severity: 'HIGH',
      code: 'COPYLEFT_LICENSE_RISK',
      filePath: pkg.filePath,
      line: pkg.line,
      target: `${pkg.name} (${lic})`,
      detail: `npm package "${pkg.name}" uses strong copyleft license "${lic}".`,
      fix: 'Review copyleft obligations or substitute an MIT/Apache-2.0 dependency.',
    });
  }

  return {
    ...pkg,
    exists: true,
    versionExists: pkg.cleanVersion ? Boolean(versions[pkg.cleanVersion]) : true,
    resolvedVersion: pkg.cleanVersion || latestVer || null,
    ageDays,
    license: lic,
    findings,
  };
}

async function queryOsvBatch(checkedPackages, { fetchImpl = fetch } = {}) {
  const candidates = checkedPackages.filter((p) => p.exists === true && p.resolvedVersion);
  if (candidates.length === 0) return [];

  const queries = candidates.map((p) => ({
    package: {
      ecosystem: p.ecosystem === 'pypi' ? 'PyPI' : 'npm',
      name: p.name,
    },
    version: p.resolvedVersion,
  }));

  const { status, data } = await fetchJsonSafe('https://api.osv.dev/v1/querybatch', {
    fetchImpl,
    method: 'POST',
    body: { queries },
  });

  if (status < 200 || status >= 300 || !data || !Array.isArray(data.results)) {
    return [];
  }

  const osvFindings = [];
  data.results.forEach((resItem, idx) => {
    const vulns = Array.isArray(resItem?.vulns) ? resItem.vulns : [];
    if (vulns.length === 0) return;
    const pkg = candidates[idx];
    const ids = vulns.map((v) => v.id).filter(Boolean).slice(0, 5);
    osvFindings.push({
      severity: 'CRITICAL',
      code: 'OSV_VULNERABILITY',
      filePath: pkg.filePath,
      line: pkg.line,
      target: `${pkg.name}@${pkg.resolvedVersion}`,
      detail: `OSV reported ${vulns.length} known vulnerability/advisory (${ids.join(', ')}).`,
      fix: `Upgrade "${pkg.name}" to a patched release outside affected OSV ranges.`,
    });
  });

  return osvFindings;
}

function buildSarifDocument(rootDir, findings) {
  const rulesMap = new Map();
  for (const f of findings) {
    if (!rulesMap.has(f.code)) {
      rulesMap.set(f.code, {
        id: f.code,
        shortDescription: { text: f.code.replace(/_/g, ' ') },
        defaultConfiguration: {
          level: f.severity === 'WARN' ? 'warning' : 'error',
        },
      });
    }
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SlopSquat & CI/CD Guard',
            version: '1.0.0',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.code,
          level: f.severity === 'WARN' ? 'warning' : 'error',
          message: { text: `${f.detail} Fix: ${f.fix}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: normalizeSlashes(path.relative(rootDir, f.filePath || rootDir) || path.basename(f.filePath || 'workspace')),
                },
                region: {
                  startLine: Math.max(1, f.line || 1),
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

function buildChecklistMarkdown(rootDir, findings, checkedPackages) {
  const metrics = summarizeFindings(findings);
  const lines = [
    '# SlopSquat & CI/CD Guard — PR Fix Checklist',
    '',
    `- **Workspace**: \`${normalizeSlashes(rootDir)}\``,
    `- **Packages Checked (npm/PyPI/OSV)**: ${checkedPackages.length}`,
    `- **Summary**: ${metrics.criticalCount} CRITICAL | ${metrics.highCount} HIGH | ${metrics.warnCount} WARN`,
    '',
    '## Actionable Findings',
    '',
  ];

  if (findings.length === 0) {
    lines.push('- [x] Zero supply-chain, slopsquatting, copyleft, OSV CVE, or GitHub Actions security issues detected.');
    return lines.join('\n') + '\n';
  }

  for (const f of findings) {
    const rel = normalizeSlashes(path.relative(rootDir, f.filePath || rootDir));
    lines.push(`- [ ] **[${f.severity}] \`${f.code}\`** (\`${rel}:${f.line || 1}\`) — ${f.target}`);
    lines.push(`  - Issue: ${f.detail}`);
    lines.push(`  - Fix: ${f.fix}`);
  }
  return lines.join('\n') + '\n';
}

async function runProWorkspaceAudit(
  rootDir,
  { fetchImpl = fetch, writeOutputs = true, minPackageAgeDays = 14, nowMs = Date.now() } = {}
) {
  const staticScan = scanWorkspaceDirectory(rootDir);
  const uniqueMap = new Map();
  for (const pkg of staticScan.packages) {
    const key = `${pkg.ecosystem}:${pkg.name}:${pkg.cleanVersion || ''}`;
    if (!uniqueMap.has(key)) uniqueMap.set(key, pkg);
  }

  const uniquePackages = Array.from(uniqueMap.values());
  const checkedPackages = [];
  const batchSize = 6;
  for (let i = 0; i < uniquePackages.length; i += batchSize) {
    const chunk = uniquePackages.slice(i, i + batchSize);
    const settled = await Promise.all(
      chunk.map((pkg) => checkPackageAgainstRegistry(pkg, { fetchImpl, minPackageAgeDays, nowMs }))
    );
    checkedPackages.push(...settled);
  }

  const registryFindings = checkedPackages.flatMap((p) => p.findings);
  const osvFindings = await queryOsvBatch(checkedPackages, { fetchImpl });
  const allFindings = [...staticScan.findings, ...registryFindings, ...osvFindings];
  const metrics = summarizeFindings(allFindings);

  const checklistMd = buildChecklistMarkdown(rootDir, allFindings, checkedPackages);
  const sarifObj = buildSarifDocument(rootDir, allFindings);

  let outputDir = null;
  let checklistPath = null;
  let sarifPath = null;
  if (writeOutputs && rootDir && fs.existsSync(rootDir)) {
    outputDir = path.join(rootDir, '.slopsquat-audit');
    fs.mkdirSync(outputDir, { recursive: true });
    checklistPath = path.join(outputDir, 'SLOPSQUAT_PR_FIX_CHECKLIST.md');
    sarifPath = path.join(outputDir, 'SLOPSQUAT_AUDIT.sarif.json');
    fs.writeFileSync(checklistPath, checklistMd, 'utf8');
    fs.writeFileSync(sarifPath, JSON.stringify(sarifObj, null, 2) + '\n', 'utf8');
  }

  return {
    rootDir,
    scannedFiles: staticScan.scannedFiles,
    checkedPackages,
    findings: allFindings,
    metrics,
    checklistMd,
    sarifObj,
    outputDir,
    checklistPath,
    sarifPath,
  };
}

module.exports = {
  buildChecklistMarkdown,
  buildSarifDocument,
  checkPackageAgainstRegistry,
  collectWorkspaceFiles,
  isSupportedTarget,
  isWorkflowPath,
  queryOsvBatch,
  runProWorkspaceAudit,
  scanFileContent,
  scanWorkspaceDirectory,
};
