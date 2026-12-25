"""
Builds docs/APEX_Project_Documentation.docx (one Word report) from the Markdown documents and diagrams.
Requires pandoc.  Usage: python scripts/build_report.py
"""
import os, re, subprocess, sys, datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DOCS = os.path.join(ROOT, "docs")


def demote(md: str, by: int = 1) -> str:
    """Push headings down `by` levels (outside code fences) so each file becomes a chapter section."""
    out, fence = [], False
    for line in md.splitlines():
        if line.startswith("```"):
            fence = not fence
        out.append(("#" * by + line) if (not fence and re.match(r"#{1,5} ", line)) else line)
    return "\n".join(out)


def read(name: str) -> str:
    return open(os.path.join(DOCS, name), encoding="utf-8").read()


def fig(name: str, caption: str, width: str = "6.3in") -> str:
    return f"![{caption}](diagrams/{name}.png){{width={width}}}\n"


def main() -> int:
    parts = [f"""---
title: "APEX Protocol - AI-assisted Intrusion Prevention System"
subtitle: "Project documentation, test report and user manual"
date: "{datetime.date.today():%d %B %Y}"
---

# Introduction

APEX Protocol detects suspicious network activity, explains it, responds safely and keeps a record of every incident. This version upgrades the original statistical project in six areas:

| Upgrade | What was added |
|--|--------|
| 1. AI/ML detection | Isolation Forest (scikit-learn) learns the host's normal traffic and scores every 200 ms window; fused with the statistical engine |
| 2. Database | SQLite with four tables: security events, firewall audit trail, whitelist, traffic snapshots |
| 3. Firewall response | Optional real OS firewall mode (off by default) with safety checks, dry-run and mandatory manual confirmation |
| 4. Testing | 59 automated checks (50 test cases) plus mutation testing and a quantitative evaluation |
| 5. Threat analysis | Risk score /100, attack type, reason, confidence and recommended action for every alert |
| 6. Documentation | DFD, ERD, structure chart, decision tree, data dictionary, I/O examples, user manual, debug log |

# System Design

""" + fig("architecture", "Figure 1 - System architecture") + """
## Data flow diagrams

""" + fig("dfd0", "Figure 2 - DFD level 0 (context diagram)") + "\n" + fig("dfd1", "Figure 3 - DFD level 1", "3.9in") + """
## Entity relationship diagram

""" + fig("erd", "Figure 4 - ERD") + """
## Structure chart

""" + fig("structure_chart", "Figure 5 - Structure chart") + """
## Decision tree

""" + fig("decision_tree", "Figure 6 - Threat classification decision tree") + """
**Risk fusion.** Statistical score S (0-1) is the maximum of three sub-scores (volume Z-score, SYN ratio, port entropy). ML score M (0-1) is the calibrated Isolation-Forest score. Risk = 100 x (1 - (1 - 0.85 S)(1 - 0.65 M)). Either engine can raise an alarm; agreement raises it further; ML alone is capped at 65, so an ML-only anomaly can alert but never auto-quarantine.

## Safe response and optional real firewall

""" + fig("response_flow", "Figure 7 - Real-firewall safety flow") + "\n"]
    parts.append("# Data Dictionary\n\n" + demote(read("DATA_DICTIONARY.md").split("\n", 1)[1]))
    parts.append("# Input / Output Examples\n\n" + demote(read("IO_EXAMPLES.md").split("\n", 3)[3]))
    parts.append("# Detection Quality Evaluation\n\n" + demote(read("EVALUATION.md").split("\n", 1)[1]))
    parts.append("# Test Report\n\n" + demote(read("TEST_REPORT.md").split("\n", 1)[1]))
    parts.append("# Debugging Log\n\n" + demote(read("DEBUG_LOG.md").split("\n", 1)[1]))
    parts.append("# User Manual\n\n" + demote(read("USER_MANUAL.md").split("\n", 1)[1]))
    parts.append("# Screenshots\n\n*Insert your own screenshots here (see the checklist; each figure number matches a step).*\n\n"
                 + demote(read("SCREENSHOTS_GUIDE.md").split("\n", 1)[1]))
    src = os.path.join(DOCS, "_combined.md")
    open(src, "w", encoding="utf-8").write("\n\n".join(parts))
    out = os.path.join(DOCS, "APEX_Project_Documentation.docx")
    r = subprocess.run(["pandoc", src, "-o", out, "--toc", "--toc-depth=2", "--resource-path", DOCS, "-f", "markdown+pipe_tables"],
                       capture_output=True, text=True)
    os.remove(src)
    print(r.stderr.strip() or f"written {out}")
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
