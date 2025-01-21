import * as vscode from "vscode";
import { DependencyScanner } from "./scanner";
import { DiagnosticProvider } from "./diagnostics";

let scanner: DependencyScanner;
let diagnosticProvider: DiagnosticProvider;

export function activate(context: vscode.ExtensionContext) {
  const diagnosticCollection = vscode.languages.createDiagnosticCollection("dep-inspector");
  scanner = new DependencyScanner();
  diagnosticProvider = new DiagnosticProvider(diagnosticCollection);

  const scanCommand = vscode.commands.registerCommand(
    "depInspector.scanWorkspace",
    () => scanWorkspace()
  );

  const fileWatcher = vscode.workspace.createFileSystemWatcher(
    "**/{package.json,requirements.txt}"
  );

  fileWatcher.onDidChange((uri) => scanFile(uri));
  fileWatcher.onDidCreate((uri) => scanFile(uri));

  context.subscriptions.push(diagnosticCollection, scanCommand, fileWatcher);

  const config = vscode.workspace.getConfiguration("depInspector");
  if (config.get("autoCheck", true)) {
    scanWorkspace();
  }
}

async function scanWorkspace() {
  const files = await vscode.workspace.findFiles(
    "**/{package.json,requirements.txt}",
    "**/node_modules/**"
  );
  for (const file of files) {
    await scanFile(file);
  }
}

async function scanFile(uri: vscode.Uri) {
  try {
    const doc = await vscode.workspace.openTextDocument(uri);
    const vulnerabilities = await scanner.scan(doc);
    diagnosticProvider.update(uri, vulnerabilities);
  } catch (err) {
    console.error(`dep-inspector: Error scanning ${uri.fsPath}:`, err);
  }
}

export function deactivate() {
  scanner?.dispose();
}
