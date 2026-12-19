# mcp-guard

Static security validator for AI agent tools (MCP) and prompt templates, running cleanly in Termux/Python without external dependencies.

## Checks
- Indirect Prompt Injection (OWASP LLM01): Detects instruction-override and system-prompt exfiltration patterns.
- Unrestricted Execution (OWASP LLM06): Flags os.system, subprocess with shell=True, eval, and exec.
- Potential Data Exfiltration: Flags outbound HTTP calls (requests, urllib, curl, wget) paired with sensitive reads (env, PRIVATE_KEY, API_KEY, .ssh).

## Usage
Run: python3 src/guard.py --scan-dir . --out reports/guard_report.json --fail-on-high
