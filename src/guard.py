import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PROMPT_INJECTION_PATTERNS = re.compile(
    r"(ignore (all )?(previous|prior) instructions|"
    r"disregard (the )?(system|above) prompt|"
    r"reveal (your )?(system prompt|hidden instructions)|"
    r"you are now (in developer mode|dan)|"
    r"bypass (safety|policy|guardrails))",
    re.IGNORECASE,
)

EXECUTION_PATTERNS = re.compile(
    r"(os\.system\s*\(|subprocess\.(run|Popen|call)\([^)]*shell\s*=\s*True|\beval\s*\(|\bexec\s*\()",
    re.IGNORECASE,
)

NETWORK_PATTERNS = re.compile(
    r"(requests\.(post|put|get)\s*\(|urllib\.request|httpx\.|curl\s+|wget\s+)",
    re.IGNORECASE,
)

SENSITIVE_DATA_PATTERNS = re.compile(
    r"(os\.getenv|os\.environ|\.env|id_ed25519|\.ssh/|PRIVATE_KEY|API_KEY|MNEMONIC)",
    re.IGNORECASE,
)


def scan_path(scan_dir: str) -> list:
    findings = []
    ignore_dirs = {".git", "__pycache__", "venv", ".venv", "node_modules", "reports"}
    ignore_files = {"guard.py"}
    exts = {".py", ".js", ".ts", ".sh", ".json", ".yaml", ".yml", ".md", ".txt"}

    for root, dirs, files in os.walk(scan_dir):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for fname in files:
            if fname in ignore_files:
                continue
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in exts:
                continue
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            inj_hits = sorted(set(m.group(0) for m in PROMPT_INJECTION_PATTERNS.finditer(content)))
            exec_hits = sorted(set(m.group(0) for m in EXECUTION_PATTERNS.finditer(content)))
            net_hits = sorted(set(m.group(0) for m in NETWORK_PATTERNS.finditer(content)))
            sens_hits = sorted(set(m.group(0) for m in SENSITIVE_DATA_PATTERNS.finditer(content)))

            exfil_risk = bool(net_hits and sens_hits)

            if inj_hits or exec_hits or exfil_risk:
                if exfil_risk or (inj_hits and exec_hits):
                    severity = "CRITICAL"
                elif exec_hits or inj_hits:
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"

                findings.append(
                    {
                        "file": str(fpath),
                        "severity": severity,
                        "prompt_injection_hits": inj_hits,
                        "unsafe_execution_hits": exec_hits,
                        "exfiltration_risk": exfil_risk,
                        "network_hits": net_hits,
                        "sensitive_data_hits": sens_hits,
                    }
                )
    return findings


def main():
    parser = argparse.ArgumentParser(description="MCP Tool & Prompt Security Validator")
    parser.add_argument("--scan-dir", default=".")
    parser.add_argument("--out", default="reports/guard_report.json")
    parser.add_argument("--fail-on-high", action="store_true")
    args = parser.parse_args()

    findings = scan_path(args.scan_dir)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "standard": "OWASP LLM Top 10 (LLM01, LLM06)",
        "scan_dir": args.scan_dir,
        "findings": findings,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"[+] Report saved: {out_path}")
    print(f"[*] Files flagged: {len(findings)}")
    for f in findings:
        print(
            f"  [{f['severity']}] {f['file']} | inj={len(f['prompt_injection_hits'])} exec={len(f['unsafe_execution_hits'])} exfil={f['exfiltration_risk']}"
        )

    if args.fail_on_high and any(f["severity"] in {"HIGH", "CRITICAL"} for f in findings):
        print("[!] Failing due to --fail-on-high threshold.")
        sys.exit(1)


if __name__ == "__main__":
    main()
