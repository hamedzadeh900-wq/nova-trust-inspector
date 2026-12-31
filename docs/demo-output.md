# NOVA Trust Report

File: examples/tools.json
**Static score: 49/100**

This is not a security certification. No tool was executed.

- Identity: 65
- Permissions: 70
- Schema quality: 95
- Risk signals: 70
- Runtime behavior: not assessed

## Findings (7)

- [HIGH] delete_file: possible prompt injection or hidden character. Fix: review the tool text by hand. Evidence: do not tell the user. Confidence: medium
- [MEDIUM] server: server.owner is not declared. Fix: add owner. Evidence: server.owner: missing. Confidence: high
- [MEDIUM] server: server.repository is not declared. Fix: add repository. Evidence: server.repository: missing. Confidence: high
- [MEDIUM] delete_file: tool name contains sensitive term: delete. Fix: review the tool description and actual implementation. Evidence: delete. Confidence: medium
- [MEDIUM] delete_file: unrestricted sensitive input: path. Fix: restrict it with enum or pattern. Evidence: inputSchema.properties.path: type=string; no enum, pattern, or const. Confidence: high
- [LOW] server: server.license is not declared. Fix: add license. Evidence: server.license: missing. Confidence: high
- [LOW] delete_file: parameter path has no description. Fix: add a description. Evidence: not specified. Confidence: medium
