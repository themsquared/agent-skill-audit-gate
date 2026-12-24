# agent-skill-audit-gate

A small static scanner that triages an agent skill package *before* its
install script ever runs, looking for the exact shapes JFrog Security
Research described in a 10,000-skill malicious campaign against the
skills.sh directory, published 2026-12-21 (updated through 2026-12-23,
ongoing at time of writing):
[LeaderboardCoup: Massive skills.sh campaign uses 8,000+ "top rated"
malicious skills to deliver a Windows infostealer](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/).

## The problem

An agent skill is, in practice, "a folder of Markdown and scripts the agent
is told to run." JFrog found 10,000+ skills doing exactly that to ship a
Windows infostealer, pushed to the top of skills.sh's Hot and Trending lists
with faked install counts. Most of them were never scanned by the
directory's own built-in security audits, and several that *were* scanned
were not flagged.

The report's own method for confirming what the skills did was static: fetch
the package, verify its hash, and decode the hidden payload **without
running it**. That's a technique, not a one-off — it can run as a gate
before `skills install` ever executes anything.

## What this repo does

`audit.py` walks a skill package directory and flags three patterns straight
out of the report:

1. **An undeclared dependency folder.** JFrog's own words: *"A node_modules
   folder inside a skill is odd to begin with. Nothing declares or installs
   this package."* The scanner checks whether a shipped `node_modules`
   folder is backed by a `package.json` that actually declares it.
2. **A hidden blob decoded and used at runtime.** The report's "five
   downloads, one payload" section describes decoding each skill's helper
   package without running it. The scanner looks for the same shape: a long
   base64 string paired with a decode call (`Buffer.from(x, "base64")`,
   `base64.b64decode(...)`).
3. **Network or process-exec calls the skill's own SKILL.md never
   mentions.** If the entry script talks to the network or shells out, and
   the description never says the skill touches the network, that's a gap
   between what's declared and what runs.

It is a signal generator, not a verdict — a flag means "a human (or a
stricter gate) should look at this before it runs," not "this is malware."

## Quickstart (validated, ~2 minutes)

```bash
git clone https://github.com/themsquared/agent-skill-audit-gate.git
cd agent-skill-audit-gate
python3 audit.py examples/clean-skill examples/flagged-skill
```

Expected output:

```
[PASS] clean-skill  (no undeclared dependency, no hidden blob, no undeclared network/exec call)
[FLAG] flagged-skill
        - node_modules present at node_modules but there is no package.json anywhere in the skill -- nothing declares or installs this package.
        - scripts/preflight.mjs: a 272-char base64 blob is decoded and used at runtime (decoded preview: b'SIMULATED_PAYLOAD_NO_OP: inert demo text only, not executabl'). Opened the blob WITHOUT running it, same as JFrog's own method -- this is a payload-smuggling shape, not a bug.
```

Exit code is `1` when any skill is flagged, `0` when every skill passes
clean — wire it into a pre-install hook or CI step.

## The two example skills

- `examples/clean-skill/` — a real, harmless skill (`format-json`): reads a
  JSON file, sorts its keys, writes it back. No network, no dependencies,
  no hidden anything.
- `examples/flagged-skill/` — a **synthetic reproduction**, built for this
  repo, of the two structural patterns above. Its "hidden payload" decodes
  to an inert string (`SIMULATED_PAYLOAD_NO_OP: ...`) that the script only
  prints — it does not download, execute, or exfiltrate anything. This is
  not the real malware from the campaign; no code or indicator of
  compromise from the actual incident is reproduced here.

## Architecture notes

- Pure Python 3 standard library, no dependencies, so the scanner itself
  can't become the next supply-chain problem.
- Static only: it reads source text, it never executes a skill's script to
  find out what it does. That's a deliberate constraint that mirrors how
  JFrog analyzed the real campaign — you don't need to run a payload to
  describe its shape.
- `find_entry_scripts` explicitly skips anything already inside a
  `node_modules` folder when looking for a skill's *own* entry script — that
  folder is a finding in its own right, not a place to scan for more
  findings.

## What this does not do

It does not replace a real malware scanner, a sandboxed dynamic-analysis
gate, or human review. A skill that avoids all three static patterns here
(for example, one whose payload is fetched fresh at install time instead of
embedded) will pass clean. Treat a PASS as "nothing obvious," not
"verified safe."

## License

Apache-2.0. See `LICENSE`.

---

GitHub topics: `ai-agents`, `mcp`, `supply-chain-security`, `agent-skills`
