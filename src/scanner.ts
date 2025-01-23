import * as vscode from "vscode";
import { queryOsv, OsvVulnerability } from "./osv";

export interface VulnerabilityResult {
  packageName: string;
  version: string;
  line: number;
  vulns: OsvVulnerability[];
}

export class DependencyScanner {
  private cache = new Map<string, OsvVulnerability[]>();

  async scan(document: vscode.TextDocument): Promise<VulnerabilityResult[]> {
    const fileName = document.uri.fsPath;
    const results: VulnerabilityResult[] = [];

    if (fileName.endsWith("package.json")) {
      return this.scanPackageJson(document);
    } else if (fileName.endsWith("requirements.txt")) {
      return this.scanRequirements(document);
    }

    return results;
  }

  private async scanPackageJson(doc: vscode.TextDocument): Promise<VulnerabilityResult[]> {
    const results: VulnerabilityResult[] = [];
    const text = doc.getText();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return results;
    }

    for (const section of ["dependencies", "devDependencies"]) {
      const deps = parsed[section] || {};
      for (const [name, versionRange] of Object.entries(deps)) {
        const version = (versionRange as string).replace(/[^\d.]/g, "");
        const line = this.findLine(text, name);
        const vulns = await this.checkPackage(name, version, "npm");
        if (vulns.length > 0) {
          results.push({ packageName: name, version, line, vulns });
        }
      }
    }

    return results;
  }

  private async scanRequirements(doc: vscode.TextDocument): Promise<VulnerabilityResult[]> {
    const results: VulnerabilityResult[] = [];
    const lines = doc.getText().split("\n");

    for (let i = 0; i < lines.length; i++) {
      const match = lines[i].match(/^([a-zA-Z0-9_.-]+)\s*==\s*([\d.]+)/);
      if (match) {
        const [, name, version] = match;
        const vulns = await this.checkPackage(name, version, "PyPI");
        if (vulns.length > 0) {
          results.push({ packageName: name, version, line: i, vulns });
        }
      }
    }

    return results;
  }

  private async checkPackage(name: string, version: string, ecosystem: string): Promise<OsvVulnerability[]> {
    const cacheKey = `${ecosystem}:${name}@${version}`;
    if (this.cache.has(cacheKey)) {
      return this.cache.get(cacheKey)!;
    }
    const vulns = await queryOsv(name, version, ecosystem);
    this.cache.set(cacheKey, vulns);
    return vulns;
  }

  private findLine(text: string, pkg: string): number {
    const lines = text.split("\n");
    return lines.findIndex((l) => l.includes(`"${pkg}"`));
  }

  dispose() {
    this.cache.clear();
  }
}
