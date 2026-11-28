const vscode = require("vscode");
const fs = require("node:fs");
const path = require("node:path");

const CONFIG_GLOB = "**/{mcp.json,.mcp.json,claude_desktop_config.json}";

function severityToDiagnostic(sev) {
  if (sev === "critical" || sev === "high") return vscode.DiagnosticSeverity.Error;
  if (sev === "medium") return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

async function runAudit(collection) {
  collection.clear();
  const { scanConfigObject } = await import(path.resolve(__dirname, "../src/scanner.mjs"));
  const uris = await vscode.workspace.findFiles(CONFIG_GLOB, "**/node_modules/**");
  let total = 0;

  for (const uri of uris) {
    try {
      const raw = fs.readFileSync(uri.fsPath, "utf8");
      const parsed = JSON.parse(raw);
      const findings = scanConfigObject(parsed, uri.fsPath);
      total += findings.length;
      const diagnostics = findings.map((f) => {
        const range = new vscode.Range(0, 0, 0, 1);
        const diag = new vscode.Diagnostic(
          range,
          `[${f.ruleId}] (${f.subject}) ${f.detail} Fix: ${f.remediation}`,
          severityToDiagnostic(f.severity)
        );
        diag.source = "cybrxprt mcp-audit";
        return diag;
      });
      collection.set(uri, diagnostics);
    } catch (err) {
      vscode.window.showWarningMessage(`cybrxprt mcp-audit: failed to parse ${uri.fsPath}: ${err.message}`);
    }
  }

  vscode.window.showInformationMessage(
    `cybrxprt mcp-audit scanned ${uris.length} MCP config file(s): ${total} finding(s).`
  );
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("cybrxprt-mcp-audit");
  context.subscriptions.push(collection);

  const cmd = vscode.commands.registerCommand("cybrxprt.auditMcpConfigs", () => runAudit(collection));
  context.subscriptions.push(cmd);

  const watcher = vscode.workspace.onDidSaveTextDocument((doc) => {
    const base = path.basename(doc.fileName);
    if (base === "mcp.json" || base === ".mcp.json" || base === "claude_desktop_config.json") {
      runAudit(collection);
    }
  });
  context.subscriptions.push(watcher);
  runAudit(collection);
}

function deactivate() {}

module.exports = { activate, deactivate };
