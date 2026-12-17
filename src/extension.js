'use strict';

const fs = require('node:fs');
const vscode = require('vscode');
const { isSupportedTarget, runProWorkspaceAudit, scanFileContent, scanWorkspaceDirectory } = require('./scannerEngine');
const { verifyOfflineLicenseKey } = require('./licenseVerifier');

const LICENSE_SECRET_KEY = 'slopsquatGuard.offlineLicenseKey';
const PURCHASE_URL = 'https://tryouraitools.com/tools/vibecheck-rls-claude-audit/';

class GuardTreeItem extends vscode.TreeItem {
  constructor(label, description = '', collapsibleState = vscode.TreeItemCollapsibleState.None, command = undefined) {
    super(label, collapsibleState);
    this.description = description;
    this.command = command;
  }
}

class SlopSquatTreeProvider {
  constructor() {
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
    this.lastAudit = null;
    this.licenseStatus = { valid: false, tier: 'FREE', family: null };
  }

  refresh(audit, licenseStatus) {
    this.lastAudit = audit;
    this.licenseStatus = licenseStatus;
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element) {
    return element;
  }

  getChildren(element) {
    if (element) return [];
    const items = [];
    const licLabel = this.licenseStatus?.valid
      ? `PRO UNLOCKED (${this.licenseStatus.family})`
      : 'FREE TIER (Activate VB1 / BP1)';
    items.push(
      new GuardTreeItem(
        `License: ${licLabel}`,
        this.licenseStatus?.valid ? this.licenseStatus.holder : 'Click to enter Ed25519 key',
        vscode.TreeItemCollapsibleState.None,
        { command: 'slopsquatGuard.activateLicense', title: 'Activate Offline License Key' }
      )
    );
    items.push(
      new GuardTreeItem(
        'Scan Open & Workspace Files',
        'package.json, requirements.txt, GHA YAML',
        vscode.TreeItemCollapsibleState.None,
        { command: 'slopsquatGuard.scanWorkspace', title: 'Scan Workspace' }
      )
    );
    items.push(
      new GuardTreeItem(
        'Pro: npm/PyPI + OSV CVE Audit & SARIF',
        this.licenseStatus?.valid ? 'Writes .slopsquat-audit/' : 'Requires VB1 / BP1 key',
        vscode.TreeItemCollapsibleState.None,
        { command: 'slopsquatGuard.runProAudit', title: 'Run Pro Batch Audit' }
      )
    );

    if (this.lastAudit) {
      const m = this.lastAudit.metrics;
      items.push(
        new GuardTreeItem(
          `Findings: ${m.criticalCount} CRIT / ${m.highCount} HIGH / ${m.warnCount} WARN`,
          `${this.lastAudit.scannedFiles.length} file(s)`
        )
      );
      for (const f of this.lastAudit.findings.slice(0, 30)) {
        const lineNum = Math.max(0, (f.line || 1) - 1);
        items.push(
          new GuardTreeItem(
            `[${f.severity}] ${f.code}`,
            `${f.target} — ${f.detail}`,
            vscode.TreeItemCollapsibleState.None,
            f.filePath && fs.existsSync(f.filePath)
              ? {
                  command: 'vscode.open',
                  title: 'Open Finding',
                  arguments: [vscode.Uri.file(f.filePath), { selection: new vscode.Range(lineNum, 0, lineNum, 0) }],
                }
              : undefined
          )
        );
      }
    }
    return items;
  }
}

function toVscodeSeverity(sev) {
  if (sev === 'CRITICAL' || sev === 'HIGH') return vscode.DiagnosticSeverity.Error;
  return vscode.DiagnosticSeverity.Warning;
}

function publishDiagnosticsForFindings(diagnostics, findings) {
  diagnostics.clear();
  const byFile = new Map();
  for (const f of findings) {
    if (!f.filePath) continue;
    if (!byFile.has(f.filePath)) byFile.set(f.filePath, []);
    const lineIdx = Math.max(0, (f.line || 1) - 1);
    const diag = new vscode.Diagnostic(
      new vscode.Range(lineIdx, 0, lineIdx, 200),
      `[${f.code}] ${f.detail} | Fix: ${f.fix}`,
      toVscodeSeverity(f.severity)
    );
    diag.source = 'SlopSquat & CI/CD Guard';
    diag.code = f.code;
    byFile.get(f.filePath).push(diag);
  }
  for (const [filePath, list] of byFile.entries()) {
    diagnostics.set(vscode.Uri.file(filePath), list);
  }
}

async function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('slopsquat-cicd-guard');
  const treeProvider = new SlopSquatTreeProvider();
  vscode.window.registerTreeDataProvider('slopsquatGuardView', treeProvider);

  async function getLicenseStatus() {
    const stored = await context.secrets.get(LICENSE_SECRET_KEY);
    return verifyOfflineLicenseKey(stored || '');
  }

  function getPrimaryRoot() {
    const folders = vscode.workspace.workspaceFolders;
    if (folders && folders.length > 0) return folders[0].uri.fsPath;
    const editor = vscode.window.activeTextEditor;
    if (editor && editor.document.uri.scheme === 'file') {
      return require('node:path').dirname(editor.document.uri.fsPath);
    }
    return null;
  }

  function lintDocument(doc) {
    if (!doc || doc.uri.scheme !== 'file') return;
    if (!isSupportedTarget(doc.uri.fsPath)) return;
    const res = scanFileContent(doc.uri.fsPath, doc.getText());
    const list = res.findings.map((f) => {
      const lineIdx = Math.max(0, (f.line || 1) - 1);
      const diag = new vscode.Diagnostic(
        new vscode.Range(lineIdx, 0, lineIdx, 200),
        `[${f.code}] ${f.detail} | Fix: ${f.fix}`,
        toVscodeSeverity(f.severity)
      );
      diag.source = 'SlopSquat & CI/CD Guard';
      diag.code = f.code;
      return diag;
    });
    diagnostics.set(doc.uri, list);
  }

  async function runStaticScan({ showToast = false } = {}) {
    const rootDir = getPrimaryRoot();
    const licenseStatus = await getLicenseStatus();
    if (!rootDir) {
      treeProvider.refresh(null, licenseStatus);
      return null;
    }
    const audit = scanWorkspaceDirectory(rootDir);
    publishDiagnosticsForFindings(diagnostics, audit.findings);
    for (const doc of vscode.workspace.textDocuments) {
      lintDocument(doc);
    }
    treeProvider.refresh(audit, licenseStatus);
    if (showToast) {
      vscode.window.showInformationMessage(
        `SlopSquat Guard: ${audit.metrics.criticalCount} CRITICAL, ${audit.metrics.highCount} HIGH, ${audit.metrics.warnCount} WARN across ${audit.scannedFiles.length} file(s).`
      );
    }
    return audit;
  }

  context.subscriptions.push(
    diagnostics,
    vscode.workspace.onDidOpenTextDocument((doc) => lintDocument(doc)),
    vscode.workspace.onDidChangeTextDocument((e) => lintDocument(e.document)),
    vscode.workspace.onDidSaveTextDocument(() => runStaticScan({ showToast: false })),
    vscode.commands.registerCommand('slopsquatGuard.scanWorkspace', async () => {
      await runStaticScan({ showToast: true });
    }),
    vscode.commands.registerCommand('slopsquatGuard.activateLicense', async () => {
      const key = await vscode.window.showInputBox({
        prompt: 'Enter your VB1. (Pro) or BP1. (Suite Pass) offline Ed25519 license key',
        placeHolder: 'VB1.eyJ...',
        ignoreFocusOut: true,
        password: true,
      });
      if (!key) return;
      const verified = verifyOfflineLicenseKey(key);
      if (!verified.valid) {
        vscode.window.showErrorMessage(`Invalid or expired offline license key (${verified.reason}).`);
        return;
      }
      await context.secrets.store(LICENSE_SECRET_KEY, key.trim());
      await runStaticScan({ showToast: false });
      vscode.window.showInformationMessage(
        `Unlocked ${verified.productLabel} for ${verified.holder} (valid until ${verified.expiresAt}).`
      );
    }),
    vscode.commands.registerCommand('slopsquatGuard.clearLicense', async () => {
      await context.secrets.delete(LICENSE_SECRET_KEY);
      await runStaticScan({ showToast: false });
      vscode.window.showInformationMessage('SlopSquat Guard license cleared (switched to Free tier).');
    }),
    vscode.commands.registerCommand('slopsquatGuard.runProAudit', async () => {
      const licenseStatus = await getLicenseStatus();
      if (!licenseStatus.valid) {
        const pick = await vscode.window.showWarningMessage(
          'Batch npm/PyPI slopsquatting audit, OSV CVE checks & SARIF export require a VB1 or BP1 license key.',
          'Activate License Key',
          'Get Pro License'
        );
        if (pick === 'Activate License Key') {
          await vscode.commands.executeCommand('slopsquatGuard.activateLicense');
        } else if (pick === 'Get Pro License') {
          vscode.env.openExternal(vscode.Uri.parse(PURCHASE_URL));
        }
        return;
      }
      const rootDir = getPrimaryRoot();
      if (!rootDir) {
        vscode.window.showWarningMessage('Open a workspace folder before running SlopSquat Pro Audit.');
        return;
      }
      const audit = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: 'SlopSquat Pro: Checking npm, PyPI & OSV advisories...',
          cancellable: false,
        },
        async () => runProWorkspaceAudit(rootDir, { writeOutputs: true })
      );
      publishDiagnosticsForFindings(diagnostics, audit.findings);
      treeProvider.refresh(audit, licenseStatus);
      vscode.window.showInformationMessage(
        `SlopSquat Pro complete: ${audit.checkedPackages.length} pkg(s) checked, ${audit.metrics.criticalCount} CRITICAL. Exported .slopsquat-audit/SARIF & PR checklist.`
      );
    })
  );

  await runStaticScan({ showToast: false });
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
};
