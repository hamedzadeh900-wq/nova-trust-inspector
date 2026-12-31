# NOVA Trust Inspector 0.2

A lightweight, dependency-free **static security checker** for MCP tool definitions and `mcpServers` configuration files.

NOVA Trust Inspector reviews JSON data and produces a risk report. It does **not** start, connect to, or execute the inspected MCP server or its tools.

## What it checks

- MCP tool lists: names, descriptions, annotations, and input schemas.
- `mcpServers` configurations: launch commands, package references, environment-variable names, and server metadata.
- Potentially risky patterns: prompt-injection-like text, hidden characters, sensitive tool names or inputs, broad path inputs, and insecure network URLs.
- Evidence and confidence labels for detected findings.
- Static scores and category-level assessments to help prioritize manual review.

Reports are available in Persian (default) and English (`--lang en`).

## Sample report

See [the English sample report](docs/demo-output.md).

This report uses synthetic example data to demonstrate static findings.
The inspected server and tools were not executed.


## What it does not do

- It does not execute tools, launch servers, or connect to inspected services.
- It does not verify runtime behavior, server identity, package integrity, or exploitability.
- It is not a security audit, certification, or guarantee that a tool is safe.

Checks use static patterns and heuristics. False positives and false negatives are possible. Scores use heuristic weights and are prioritization signals, not measurements of security. Confidence describes confidence in a detected signal; it does not prove exploitability.

## Requirements

- Python 3. Tested with Python 3.14.10.
- No third-party Python packages required.
- Git is needed only to clone the repository.

## Get the project

```bash
git clone https://github.com/hamedzadeh900-wq/nova-trust-inspector.git
cd nova-trust-inspector
python -m trust_layer inspect examples/tools.json -o report.md
python -m trust_layer inspect examples/tools.json --lang en -o report-en.md
python -m trust_layer inspect examples/config.json
python -m trust_layer inspect examples/tools.json --registry ./my-registry.json
python -m trust_layer list
python -m trust_layer list --registry ./my-registry.json
