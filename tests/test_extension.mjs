import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  runProWorkspaceAudit,
  scanFileContent,
  scanWorkspaceDirectory,
} = require('../src/scannerEngine.js');
const { verifyOfflineLicenseKey } = require('../src/licenseVerifier.js');

function signFixtureKey(payloadObj, { prefix = 'VB1', privateKey }) {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const msg = Buffer.from(`${prefix}.${payloadB64}`, 'utf8');
  const sigB64 = crypto.sign(null, msg, privateKey).toString('base64url');
  return `${prefix}.${payloadB64}.${sigB64}`;
}

test('Free static scanner catches wildcard deps, copyleft license, unpinned Python & GHA security risks', () => {
  const pkgPath = '/repo/package.json';
  const pkgScan = scanFileContent(
    pkgPath,
    JSON.stringify({
      name: 'demo-app',
      license: 'AGPL-3.0-only',
      dependencies: {
        express: '^4.19.2',
        'hallucinated-helper': '*',
        'another-lib': 'latest',
      },
    }, null, 2)
  );
  const pkgCodes = new Set(pkgScan.findings.map((f) => f.code));
  assert.ok(pkgCodes.has('COPYLEFT_LICENSE_RISK'));
  assert.ok(pkgCodes.has('UNPINNED_WILDCARD_DEP'));

  const reqScan = scanFileContent('/repo/requirements.txt', 'requests>=2.31.0\nfake-ml-pkg\npinned==1.2.3\n');
  const reqCodes = new Set(reqScan.findings.map((f) => f.code));
  assert.ok(reqCodes.has('LOOSE_PYTHON_RANGE'));
  assert.ok(reqCodes.has('UNPINNED_PYTHON_DEP'));

  const ghaYaml = [
    'name: PR Security Test',
    'on: pull_request_target',
    'permissions: write-all',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '      - run: echo "${{ github.event.pull_request.title }}"',
  ].join('\n');
  const ghaScan = scanFileContent('/repo/.github/workflows/ci.yml', ghaYaml);
  const ghaCodes = new Set(ghaScan.findings.map((f) => f.code));
  assert.ok(ghaCodes.has('OVERBROAD_WRITE_ALL_PERMISSIONS'));
  assert.ok(ghaCodes.has('UNPINNED_ACTION_TAG'));
  assert.ok(ghaCodes.has('PR_TARGET_FORK_CHECKOUT'));
  assert.ok(ghaCodes.has('GHA_SCRIPT_INJECTION'));
});

test('Pro license verifier accepts VB1 and BP1 Ed25519 keys and rejects expired/tampered keys', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const rawPubHex = Buffer.from(spkiDer).subarray(-32).toString('hex');

  const validVb1 = signFixtureKey(
    {
      holder: 'team@example.org',
      id: 'lic_001',
      exp: '2027-01-01',
    },
    { prefix: 'VB1', privateKey }
  );
  const okVb1 = verifyOfflineLicenseKey(validVb1, { publicKeyHex: rawPubHex, todayIso: '2026-12-17' });
  assert.equal(okVb1.valid, true);
  assert.equal(okVb1.tier, 'PRO');
  assert.equal(okVb1.family, 'VB1');

  const validBp1 = signFixtureKey(
    {
      holder: 'suite@example.org',
      id: 'lic_002',
      exp: '2027-06-01',
    },
    { prefix: 'BP1', privateKey }
  );
  const okBp1 = verifyOfflineLicenseKey(validBp1, { publicKeyHex: rawPubHex, todayIso: '2026-12-17' });
  assert.equal(okBp1.valid, true);
  assert.equal(okBp1.family, 'BP1');

  const expired = signFixtureKey(
    { holder: 'old@example.org', exp: '2025-01-01' },
    { prefix: 'VB1', privateKey }
  );
  assert.equal(verifyOfflineLicenseKey(expired, { publicKeyHex: rawPubHex, todayIso: '2026-12-17' }).valid, false);
  assert.equal(verifyOfflineLicenseKey(`${validVb1}x`, { publicKeyHex: rawPubHex }).valid, false);
});

test('Pro workspace audit detects npm/PyPI 404 phantoms, young packages, OSV CVEs & writes SARIF + PR checklist', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'slopsquat-pro-'));
  try {
    fs.mkdirSync(path.join(tmpDir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({
        name: 'fixture',
        dependencies: {
          'lodash': '4.17.20',
          'phantom-ai-pkg-404': '^1.0.0',
          'fresh-slop-pkg': '1.0.0',
        },
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'requirements.txt'),
      'missing-pypi-hallucination==0.1.0\ngpl-python-tool==2.0.0\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, '.github', 'workflows', 'deploy.yml'),
      'on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n',
      'utf8'
    );

    const recentIso = new Date(Date.now() - 3 * 86400000).toISOString();
    const oldIso = new Date(Date.now() - 400 * 86400000).toISOString();

    const mockFetch = async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith('/lodash')) {
        return {
          status: 200,
          ok: true,
          json: async () => ({
            time: { created: oldIso },
            'dist-tags': { latest: '4.17.21' },
            versions: { '4.17.20': { license: 'MIT' }, '4.17.21': { license: 'MIT' } },
          }),
        };
      }
      if (u.includes('phantom-ai-pkg-404') || u.includes('missing-pypi-hallucination')) {
        return { status: 404, ok: false, json: async () => ({}) };
      }
      if (u.includes('fresh-slop-pkg')) {
        return {
          status: 200,
          ok: true,
          json: async () => ({
            time: { created: recentIso },
            'dist-tags': { latest: '1.0.0' },
            versions: { '1.0.0': { license: 'MIT' } },
          }),
        };
      }
      if (u.includes('gpl-python-tool')) {
        return {
          status: 200,
          ok: true,
          json: async () => ({
            info: { version: '2.0.0', license: 'GPL-3.0' },
            releases: { '2.0.0': [{ upload_time_iso_8601: oldIso }] },
          }),
        };
      }
      if (u === 'https://api.osv.dev/v1/querybatch') {
        const body = JSON.parse(init.body);
        const results = body.queries.map((q) =>
          q.package.name === 'lodash' ? { vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] } : {}
        );
        return { status: 200, ok: true, json: async () => ({ results }) };
      }
      throw new Error(`Unexpected fetch URL in mock: ${u}`);
    };

    const staticPreview = scanWorkspaceDirectory(tmpDir);
    assert.equal(staticPreview.scannedFiles.length, 3);

    const pro = await runProWorkspaceAudit(tmpDir, { fetchImpl: mockFetch, writeOutputs: true });
    const codes = new Set(pro.findings.map((f) => f.code));
    assert.ok(codes.has('PHANTOM_PACKAGE_404'));
    assert.ok(codes.has('NEWLY_REGISTERED_SLOPSQUAT_RISK'));
    assert.ok(codes.has('COPYLEFT_LICENSE_RISK'));
    assert.ok(codes.has('OSV_VULNERABILITY'));

    assert.ok(fs.existsSync(pro.checklistPath));
    assert.ok(fs.existsSync(pro.sarifPath));
    const sarif = JSON.parse(fs.readFileSync(pro.sarifPath, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.length >= 4);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
