const vscode = require("vscode");
const http = require("http");
const https = require("https");
const { URL } = require("url");

let lastFindings = [];

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("vulnscan.scanWorkspace", () => runScan("CODE")),
    vscode.commands.registerCommand("vulnscan.scanSecrets", () => runScan("SECRETS")),
    vscode.commands.registerCommand("vulnscan.showFindings", showFindings)
  );
}

async function runScan(type) {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) {
    vscode.window.showErrorMessage("Open a workspace folder first");
    return;
  }
  const cfg = vscode.workspace.getConfiguration("vulnscan");
  const apiUrl = cfg.get("apiUrl") || "http://localhost:8080";
  const apiKey = cfg.get("apiKey") || process.env.VULNSCAN_API_KEY || "";
  const target = folder.uri.fsPath;
  try {
    const scan = await request(apiUrl, "/api/v1/scans", "POST", apiKey, {
      targetType: type,
      target,
      wait: true
    });
    const findings = await request(apiUrl, `/api/v1/scans/${scan.id}/findings`, "GET", apiKey);
    lastFindings = Array.isArray(findings) ? findings : [];
    const crit = lastFindings.filter((f) => f.severity === "CRITICAL").length;
    vscode.window.showInformationMessage(
      `VulnScan ${type}: ${lastFindings.length} findings (${crit} critical). Run VulnScan: Show Last Findings.`
    );
    await showFindings();
  } catch (e) {
    vscode.window.showErrorMessage(`VulnScan failed: ${e.message}`);
  }
}

async function showFindings() {
  if (!lastFindings.length) {
    vscode.window.showInformationMessage("No findings cached — run a scan first");
    return;
  }
  const items = lastFindings.slice(0, 100).map((f) => ({
    label: `${f.severity || "?"} — ${f.title || "finding"}`,
    description: f.location || f.category || "",
    detail: f.remediation || f.description || "",
    finding: f
  }));
  const picked = await vscode.window.showQuickPick(items, { placeHolder: "VulnScan findings" });
  if (!picked?.finding?.location) return;
  const loc = String(picked.finding.location);
  const m = loc.match(/^(.*):(\d+)$/);
  if (!m) return;
  try {
    const doc = await vscode.workspace.openTextDocument(m[1]);
    const editor = await vscode.window.showTextDocument(doc);
    const line = Math.max(0, parseInt(m[2], 10) - 1);
    const pos = new vscode.Position(line, 0);
    editor.selection = new vscode.Selection(pos, pos);
    editor.revealRange(new vscode.Range(pos, pos));
  } catch (_) {
    /* path may be relative to another root */
  }
}

function request(base, path, method, apiKey, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(path, base.endsWith("/") ? base : base + "/");
    const lib = u.protocol === "https:" ? https : http;
    const data = body ? JSON.stringify(body) : null;
    const req = lib.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search,
        method,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(apiKey ? { "X-API-Key": apiKey } : {}),
          ...(data ? { "Content-Length": Buffer.byteLength(data) } : {})
        }
      },
      (res) => {
        let raw = "";
        res.on("data", (c) => (raw += c));
        res.on("end", () => {
          if (res.statusCode >= 400) {
            reject(new Error(`HTTP ${res.statusCode}: ${raw.slice(0, 200)}`));
            return;
          }
          try {
            resolve(raw ? JSON.parse(raw) : {});
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

function deactivate() {}

module.exports = { activate, deactivate };
