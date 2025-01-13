# Dependency Inspector

VS Code extension that shows inline vulnerability warnings for project dependencies.

## Features

- Inline diagnostics for vulnerable npm and pip packages
- Hover information with CVE details and severity
- Quick-fix suggestions for upgrading to safe versions
- Works with `package.json` and `requirements.txt`

## How It Works

1. Detects dependency files in your workspace
2. Checks packages against the OSV vulnerability database
3. Shows inline warnings with severity and CVE details
4. Provides quick-fix actions to update to safe versions

## Configuration

```json
{
  "depInspector.enable": true,
  "depInspector.severity": "HIGH",
  "depInspector.autoCheck": true
}
```
