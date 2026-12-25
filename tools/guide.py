#!/usr/bin/env python3
"""guide.py GUIDE [--skip SECTION]... [--only SECTION]...

A guide as the shell script its reader types, on stdout. It does what the guide says, in the guide's order:

- a block whose info string is "<language> <path>" is written to <path>;
- a `sh` block is run. All of them share one shell, so a variable set in one is there in the next;
- a line `# -> JSON` under a command says what the command answers: its `result` has to be that, with anything
  in place of a <name>;
- a `sh example` block is not run: it needs something that the guide does not make.

Any other block is an error, so that a new one is not left out by mistake: also one in a quote, or one between
tildes. Only code that is a block by its indent alone is not seen, so a guide does not use that form. The script
stops at the first command that fails. SECTION is a heading's number ("3.2"); its subsections go with it.

    python3 tools/guide.py docs/TUTORIAL.md | bash

does the whole tutorial with the published packages. The flake's check `tutorial` (nix/tutorial.nix) does it with
this repository's own."""

import argparse
import json
import re
import shlex
import sys


def blocks(lines):
    """Each fenced block: its line number, section, language, the info string's rest, its text."""
    section, rest = "", iter(enumerate(lines, 1))
    for n, line in rest:
        if m := re.match(r"#+ (?:Appendix )?([\d.]*\d|[A-Z])[.:]? ", line):
            section = m[1]
        if m := re.match(r"( *)```([^\s`]+) *([^`]*)$", line):
            body = []
            for _, inner in rest:
                if inner.strip() == "```":
                    break
                body.append(inner.removeprefix(m[1]))
            else:
                sys.exit(f"line {n}: a block without an end")
            yield n, section, m[2], m[3], "\n".join(body) + "\n"
        elif "```" in line or "~~~" in line:
            sys.exit(f"line {n}, section {section}: a block, or the end of one, in a form that this program does not know")


def checked(text, where):
    """`text` with each `# -> JSON` turned into a comparison with what the command above it answered."""
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*# -> (.*)", line)
        if not m:
            out.append(line)
            continue
        if not out or not out[-1].strip() or out[-1].startswith(("#", " ")):
            sys.exit(f"{where}: `# ->` belongs under a command of one line")
        want = json.dumps(json.loads(m[1]), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        want = "*".join(shlex.quote(part) for part in re.split(r"<[\w-]+>", want))
        said = shlex.quote(f"{where}: the guide says {m[1]}")
        out[-1] = (
            f"answer=$({out[-1]})\n"
            "printf '%s\\n' \"$answer\"\n"
            f'[[ $(jq -cS .result <<<"$answer") == {want} ]] || {{ echo {said} >&2; exit 1; }}'
        )
    return "\n".join(out) + "\n"


def within(section, chosen):
    return any(section == c or section.startswith(c + ".") for c in chosen)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("guide")
    p.add_argument("--skip", action="append", default=[], metavar="SECTION")
    p.add_argument("--only", action="append", default=[], metavar="SECTION")
    a = p.parse_args()
    with open(a.guide, encoding="utf-8") as f:
        found = list(blocks(f.read().split("\n")))
    for name in a.skip + a.only:
        if not any(within(section, [name]) for _, section, *_ in found):
            sys.exit(f"{a.guide}: no block in a section {name}")
    print("set -euo pipefail")
    for n, section, language, rest, text in found:
        where = f"{a.guide} line {n}, section {section}"
        if language == "sh" and rest == "example":
            continue
        if (language == "sh") == bool(rest):
            sys.exit(f"{where}: neither a file (```LANGUAGE PATH) nor a step (```sh, or ```sh example)")
        if within(section, a.skip) or a.only and not within(section, a.only):
            continue
        if language == "sh":
            print(f"echo {shlex.quote('== ' + where)}\n{checked(text, where)}", end="")
        else:
            print(f"mkdir -p {shlex.quote(rest.rpartition('/')[0] or '.')}")
            print(f"cat > {shlex.quote(rest)} <<'END_OF_THE_GUIDES_FILE'\n{text}END_OF_THE_GUIDES_FILE")


main()
