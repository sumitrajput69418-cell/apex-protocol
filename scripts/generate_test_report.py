"""
Runs the automated tests and writes docs/TEST_REPORT.md (test cases, results, environment).
Usage:  python scripts/generate_test_report.py
"""
import ast, datetime, glob, json, os, platform, subprocess, sys, xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
XML = os.path.join(ROOT, "docs", "test_results.xml")

CATEGORY = {"test_detection": "Detection", "test_firewall": "Firewall", "test_database": "Database", "test_api": "API"}


def docstrings():
    out = {}
    for path in glob.glob(os.path.join(ROOT, "tests", "test_*.py")):
        mod = os.path.splitext(os.path.basename(path))[0]
        for node in ast.parse(open(path, encoding="utf-8").read()).body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                out[(mod, node.name)] = ast.get_docstring(node) or ""
    return out


def main():
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    proc = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", f"--junitxml={XML}", "-p", "no:cacheprovider"],
                          cwd=ROOT, capture_output=True, text=True)
    tree = ET.parse(XML)
    docs, rows = docstrings(), []
    for case in tree.iter("testcase"):
        mod = case.get("classname", "").split(".")[-1]
        full = case.get("name")
        base = full.split("[")[0]
        tc = base.split("_")[1]                     # test_TC01_xxx -> TC01
        status = "FAIL" if case.find("failure") is not None or case.find("error") is not None else ("SKIP" if case.find("skipped") is not None else "PASS")
        rows.append((tc, full, CATEGORY.get(mod, mod), docs.get((mod, base), ""), status, float(case.get("time", 0))))
    rows.sort(key=lambda r: (r[0], r[1]))
    total, passed = len(rows), sum(1 for r in rows if r[4] == "PASS")
    ids = sorted({r[0] for r in rows})
    suite = tree.getroot().find("testsuite") if tree.getroot().tag == "testsuites" else tree.getroot()
    md = [
        "# Test Report", "",
        f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}  |  Python {platform.python_version()}  |  {platform.system()} {platform.release()}  |  pytest",
        "", "## Summary", "",
        f"| Test cases (TC IDs) | Executed checks (incl. parametrised) | Passed | Failed | Total run time |", "|---|---|---|---|---|",
        f"| {len(ids)} | {total} | {passed} | {total - passed} | {float(suite.get('time', 0)):.1f} s |", "",
        "All detection tests use **simulated** traffic and a simulated clock (deterministic, seed-controlled). "
        "No test executes a real `iptables`/`netsh` command: the command runner is replaced by a recorder.", "",
        "## Test cases", "", "| ID | Category | What is verified (expected behaviour) | Result | Time |", "|---------|----------|---------------------------------------------|-------|-------|",
    ]
    seen = {}
    for tc, full, cat, doc, status, t in rows:
        if "[" in full:                      # parametrised case -> TC02.1, TC02.2 ...
            seen[tc] = seen.get(tc, 0) + 1
            label = f"{tc}.{seen[tc]}"
        else:
            label = tc
        md.append(f"| {label} | {cat} | {doc.replace('|', '/').replace(chr(10), ' ')} | **{status}** | {t:.2f}s |")
    md += ["", "## Requirement coverage", "",
           "| College requirement | Test cases |", "|---|---|",
           "| Normal traffic does not trigger unnecessary alerts | TC01, TC02 |",
           "| Simulated SYN floods are detected | TC03, TC04, TC05, TC11 |",
           "| Port scans are detected (and not mistaken for SYN floods) | TC06, TC07, TC18 |",
           "| Volumetric attacks detected | TC08 |",
           "| Whitelisted IPs are handled safely | TC09, TC10, TC21, TC25, TC31 |",
           "| AI/ML engine works and cannot be poisoned | TC12, TC13, TC14, TC17 |",
           "| Threat analysis output (risk, type, reason, confidence, action) | TC15, TC16 |",
           "| Statistical engine and feature extraction are correct | TC19, TC20 |",
           "| Database stores and returns events | TC37-TC42 |",
           "| Real firewall is opt-in, confirmed, safe and reversible | TC26-TC36 |",
           "| Dashboard alerts match backend events | TC44, TC45, TC46 |",
           "| API validation and security (CORS) | TC47-TC50 |", ""]
    if proc.returncode != 0:
        md += ["## Failures", "```", proc.stdout[-3000:], "```"]
    open(os.path.join(ROOT, "docs", "TEST_REPORT.md"), "w", encoding="utf-8").write("\n".join(md))
    print(proc.stdout.strip().splitlines()[-1])
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
