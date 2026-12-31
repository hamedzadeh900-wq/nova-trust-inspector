# NOVA Trust Inspector 0.1

Static checker for MCP tool lists (`tools/list` output) and `mcpServers` configs.
Pure Python, no dependencies. It never runs the inspected server.
Reports are in Persian; add `--lang en` for English.

    python -m unittest discover -s tests -t .
    python -m trust_layer inspect examples/tools.json -o report.md

Exit codes: 0 no HIGH findings, 1 HIGH findings, 2 error.

Limitations: name and pattern heuristics with false positives and negatives.
Behavior is not tested. Scores are arbitrary weights, not a security certification.
