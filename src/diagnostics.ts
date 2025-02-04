import * as vscode from "vscode";
import { VulnerabilityResult } from "./scanner";

export class DiagnosticProvider {
  constructor(private collection: vscode.DiagnosticCollection) {}

  update(uri: vscode.Uri, results: VulnerabilityResult[]) {
    const diagnostics: vscode.Diagnostic[] = [];

    for (const result of results) {
      const line = Math.max(0, result.line);
      const range = new vscode.Range(line, 0, line, 200);

      for (const vuln of result.vulns) {
        const severity = this.mapSeverity(vuln.severity);
        const message = `${vuln.id}: ${vuln.summary} (${vuln.severity}, CVSS ${vuln.score})`;

        const diagnostic = new vscode.Diagnostic(range, message, severity);
        diagnostic.source = "dep-inspector";
        diagnostic.code = vuln.id;

        if (vuln.fixedVersion) {
          diagnostic.message += `\nFix: upgrade to ${vuln.fixedVersion}`;
        }

        diagnostics.push(diagnostic);
      }
    }

    this.collection.set(uri, diagnostics);
  }

  private mapSeverity(level: string): vscode.DiagnosticSeverity {
    switch (level) {
      case "CRITICAL":
      case "HIGH":
        return vscode.DiagnosticSeverity.Error;
      case "MEDIUM":
        return vscode.DiagnosticSeverity.Warning;
      case "LOW":
        return vscode.DiagnosticSeverity.Information;
      default:
        return vscode.DiagnosticSeverity.Hint;
    }
  }
}
