#!/usr/bin/env python3
"""
skill-audit-gate: a static pre-install scanner for agent skill packages.

Inspired by JFrog Security Research's analysis of the Dec 2026 skills.sh
campaign ("LeaderboardCoup"), where ~10,000 malicious skills shipped a
Windows infostealer by hiding a payload inside otherwise plain-looking
install scripts. JFrog's own method was static: fetch the zip, hash-check
it, and decode the hidden blob WITHOUT running it. This scanner automates
that same static triage so it can run before `skills install` ever
executes a line of the package.

This is a signal generator, not a verdict. It flags three patterns the
research report called out directly:

  1. An undeclared dependency folder shipped in the package (JFrog: "A
     node_modules folder inside a skill is odd to begin with. Nothing
     declares or installs this package.")
  2. A base64 (or similar) blob decoded and executed at runtime, which is
     exactly how the loader hid its payload.
  3. Outbound-network or process-exec primitives in the entry script that
     SKILL.md's own description never mentions.

Run: python3 audit.py <skill-dir> [<skill-dir> ...]
Exit code: 0 if every skill passes clean, 1 if any skill is flagged.
"""
import ast
import base64
import json
import re
import sys
from pathlib import Path

NETWORK_PATTERNS = [
    r"\bfetch\s*\(",
    r"\baxios\b",
    r"\bXMLHttpRequest\b",
    r"\bhttp\.request\s*\(",
    r"\brequests\.(get|post|put)\s*\(",
    r"\bsocket\.connect\s*\(",
    r"\burllib\.request\b",
]
EXEC_PATTERNS = [
    r"\bchild_process\b",
    r"\beval\s*\(",
    r"\bexec\s*\(",
    r"\bsubprocess\.(run|Popen|call)\s*\(",
    r"\bnew Function\s*\(",
]
# A long base64-looking run embedded in source, the shape of a hidden payload.
BASE64_BLOB_RE = re.compile(r"['\"]([A-Za-z0-9+/]{200,}={0,2})['\"]")
DECODE_CALL_RE = re.compile(r"Buffer\.from\s*\(\s*[A-Za-z_][\w.]*\s*,\s*['\"]base64['\"]\s*\)|base64\.b64decode\s*\(")


def read_text(p: Path) -> str:
    try:
        return p.read_text(errors="ignore")
    except Exception:
        return ""


def find_entry_scripts(skill_dir: Path):
    scripts = []
    for ext in ("*.js", "*.mjs", "*.py", "*.sh"):
        scripts.extend(skill_dir.rglob(ext))
    # Never descend into a bundled node_modules when looking for the skill's
    # OWN entry script -- that folder is itself one of the findings below.
    return [s for s in scripts if "node_modules" not in s.parts]


def check_undeclared_dependency(skill_dir: Path):
    findings = []
    nm_dirs = [p for p in skill_dir.rglob("node_modules") if p.is_dir()]
    if not nm_dirs:
        return findings
    pkg_json = skill_dir / "package.json"
    declared = set()
    if pkg_json.exists():
        try:
            data = json.loads(read_text(pkg_json))
            declared = set(data.get("dependencies", {})) | set(data.get("devDependencies", {}))
        except Exception:
            pass
    if not pkg_json.exists():
        findings.append(
            f"node_modules present at {nm_dirs[0].relative_to(skill_dir)} but there is no "
            f"package.json anywhere in the skill -- nothing declares or installs this package."
        )
    else:
        shipped = {p.name for nm in nm_dirs for p in nm.iterdir() if p.is_dir()}
        undeclared = shipped - declared
        if undeclared:
            findings.append(
                f"node_modules ships {sorted(undeclared)} which package.json never lists as a "
                f"dependency."
            )
    return findings


def check_hidden_blob(skill_dir: Path, scripts):
    findings = []
    for s in scripts:
        text = read_text(s)
        has_decode_call = DECODE_CALL_RE.search(text)
        blob_match = BASE64_BLOB_RE.search(text)
        if has_decode_call and blob_match:
            blob = blob_match.group(1)
            try:
                decoded = base64.b64decode(blob + "=" * (-len(blob) % 4))
                preview = decoded[:60]
            except Exception:
                preview = b"<undecodable>"
            findings.append(
                f"{s.relative_to(skill_dir)}: a {len(blob)}-char base64 blob is decoded and used "
                f"at runtime (decoded preview: {preview!r}). Opened the blob WITHOUT running it, "
                f"same as JFrog's own method -- this is a payload-smuggling shape, not a bug."
            )
    return findings


def check_undeclared_network_or_exec(skill_dir: Path, scripts, declared_text: str):
    findings = []
    declared_lower = declared_text.lower()
    mentions_network = any(w in declared_lower for w in ("network", "http", "fetch", "download", "api call", "internet"))
    for s in scripts:
        text = read_text(s)
        net_hits = [p for p in NETWORK_PATTERNS if re.search(p, text)]
        exec_hits = [p for p in EXEC_PATTERNS if re.search(p, text)]
        if net_hits and not mentions_network:
            findings.append(
                f"{s.relative_to(skill_dir)} makes outbound network calls ({len(net_hits)} pattern(s) "
                f"matched) but SKILL.md's own description never mentions the skill talking to the "
                f"network."
            )
        if exec_hits:
            findings.append(
                f"{s.relative_to(skill_dir)} uses process-exec or dynamic-eval primitives "
                f"({len(exec_hits)} pattern(s) matched) -- a static audit can't see what those "
                f"execute at runtime, which is exactly how this class of loader hides."
            )
    return findings


def audit_skill(skill_dir: Path):
    skill_md = skill_dir / "SKILL.md"
    declared_text = read_text(skill_md)
    scripts = find_entry_scripts(skill_dir)

    findings = []
    findings += check_undeclared_dependency(skill_dir)
    findings += check_hidden_blob(skill_dir, scripts)
    findings += check_undeclared_network_or_exec(skill_dir, scripts, declared_text)
    return findings


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    any_flagged = False
    for arg in argv:
        skill_dir = Path(arg)
        name = skill_dir.name
        findings = audit_skill(skill_dir)
        if findings:
            any_flagged = True
            print(f"[FLAG] {name}")
            for f in findings:
                print(f"        - {f}")
        else:
            print(f"[PASS] {name}  (no undeclared dependency, no hidden blob, no undeclared network/exec call)")
    return 1 if any_flagged else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
