#!/usr/bin/env python3
"""nimble.lock is the lock Nimble writes from the nimble file (DECISIONS G436, G457, G765).

  nix develop -c python3 -I tools/ci/lock_check.py [--root DIR] [--nimble PROG]
  python3 -I tools/ci/lock_check.py --self-test

The committed lock is moved aside, `nimble --useSystemNim -y lock` writes one from scratch, online, and
the two must be the same file, byte for byte. The committed lock is put back whatever happens.

The one difference accepted is in the entry of a package of ours (stepW2-X-plan §6, G457: a new tag of
a base forces no relock of its dependents). Nimble takes the highest tag in range, and writes the first
address it met for a package, which may be one an old tag's nimble file required (the daemon's
re-solve names the SDK packages' former owner, from core's first tags). Such an entry passes when:
  - its URL is the address this nimble file requires;
  - its version lies inside that requirement's range;
  - its revision is the commit the tag `v<version>` names at that address; and
  - where Nimble took the same revision, the rest of the entry is what Nimble wrote.
Every other entry must be what Nimble wrote, and no entry may be missing or added.

Exits 0 when they match, 1 with the difference when they do not, 2 when there is nothing to compare
(no nimble file, no lock, or Nimble failed). Each repository carries its own copy of this file, as it
does tools/check_installs.nim.
"""

import argparse
import contextlib
import difflib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

REQUIRE = re.compile(r'^requires "(https://github\.com/logos-co/[a-z0-9-]+) ([^"]+)"', re.MULTILINE)


def version_tuple(text):
    return tuple(int(p) for p in text.split("."))


def in_range(version, requirement):
    """Whether `version` meets `requirement` (`>= 0.1.3 & < 0.2.0`, `== 1.2.3`)."""
    if not re.fullmatch(r"\d+(\.\d+)*", version):
        return False
    have = version_tuple(version)
    for clause in requirement.split("&"):
        m = re.fullmatch(r"\s*(==|>=|<=|>|<)\s*(\d+(?:\.\d+)*)\s*", clause)
        if m is None:
            return False
        want = version_tuple(m.group(2))
        if not {"==": have == want, ">=": have >= want, "<=": have <= want, ">": have > want, "<": have < want}[m.group(1)]:
            return False
    return True


def remote_tag(url, version):
    """The commit the tag `v<version>` names at `url` (an annotated tag's peeled commit), or ""."""
    ref = f"refs/tags/v{version}"
    out = subprocess.run(["git", "ls-remote", url, ref, ref + "^{}"], capture_output=True, text=True, check=True).stdout
    found = dict(reversed(line.split("\t")) for line in out.splitlines())
    return found.get(ref + "^{}") or found.get(ref, "")


def findings(nimble_text, committed, written, tag_of):
    """What `committed` holds that `written`, Nimble's own lock, does not allow."""
    if committed == written:
        return []
    ours = dict(REQUIRE.findall(nimble_text))
    old, new = json.loads(committed), json.loads(written)
    out = []
    for name in sorted(set(old["packages"]) | set(new["packages"])):
        have, want = old["packages"].get(name), new["packages"].get(name)
        if have == want:
            continue
        if have is None or want is None:
            out.append(f"{name}: {'missing from' if have is None else 'no requirement brings it into'} nimble.lock")
            continue
        url = have.get("url", "")
        if url in ours:
            version, revision = have.get("version", ""), have.get("vcsRevision", "")
            if revision == want.get("vcsRevision") and have | {"url": ""} != want | {"url": ""}:
                out.append(f"{name}: at {revision}, not the entry Nimble writes for it")
            elif not in_range(version, ours[url]):
                out.append(f"{name}: {version} is outside `{ours[url]}`")
            elif not revision or tag_of(url, version) != revision:
                out.append(f"{name}: {revision or 'no revision'} is not the commit v{version} names at {url}")
            continue
        out.append(f"{name}: not what Nimble writes: {have.get('version')} {have.get('vcsRevision')}, Nimble has {want.get('version')} {want.get('vcsRevision')}")
    if {k: v for k, v in old.items() if k != "packages"} != {k: v for k, v in new.items() if k != "packages"}:
        out.append("the fields beside `packages` differ")
    if not out and set(old["packages"]) == set(new["packages"]) and old == new:
        out.append("the same entries, not the same bytes: the lock was edited by hand")
    return out


def check(root, nimble, tag_of=remote_tag):
    nimbles = sorted(f for f in os.listdir(root) if f.endswith(".nimble"))
    lock = os.path.join(root, "nimble.lock")
    if len(nimbles) != 1 or not os.path.isfile(lock):
        print(f"lock_check: {root}: {len(nimbles)} nimble files and {'a' if os.path.isfile(lock) else 'no'} lock", file=sys.stderr)
        return 2
    with open(os.path.join(root, nimbles[0]), encoding="utf-8") as f:
        nimble_text = f.read()
    with open(lock, encoding="utf-8") as f:
        committed = f.read()
    os.remove(lock)
    try:
        # Nimble exits 0 with no lock written when it fails in some ways, so the file is the result.
        ran = subprocess.run([nimble, "--useSystemNim", "-y", "lock"], cwd=root)
        written = ""
        if os.path.isfile(lock):
            with open(lock, encoding="utf-8") as f:
                written = f.read()
    finally:
        with open(lock, "w", encoding="utf-8") as f:
            f.write(committed)
    if ran.returncode != 0 or not written:
        print(f"lock_check: nimble lock exited {ran.returncode}, {'a' if written else 'no'} lock written", file=sys.stderr)
        return 2
    found = findings(nimble_text, committed, written, tag_of)
    if found:
        sys.stdout.writelines(difflib.unified_diff(committed.splitlines(True), written.splitlines(True), "nimble.lock", "nimble.lock as Nimble writes it"))
        for f in found:
            print(f"lock_check: {f}")
        return 1
    how = "byte for byte" if committed == written else "but for the tags or addresses of our own packages"
    print(f"lock_check: nimble.lock matches {nimbles[0]}, {how}")
    return 0


# The self-test: a stand-in Nimble that writes the lock beside it, and planted locks.
BASE = "https://github.com/logos-co/logos-sdk-common"
NIMBLE = f'requires "nim == 2.2.14"\nrequires "results == 0.5.1"\nrequires "{BASE} >= 0.1.3 & < 0.2.0"\n'
TAGS = {"0.1.2": "a" * 40, "0.1.6": "b" * 40, "0.1.7": "c" * 40}


def made(common="0.1.7", common_rev=None, common_url=BASE, common_sha=None, results_sha="1" * 40, drop=(), extra=(), **top):
    packages = {
        "results": {"version": "0.5.1", "vcsRevision": "d" * 40, "url": "https://github.com/arnetheduck/nim-results", "checksums": {"sha1": results_sha}},
        "logos_sdk_common": {"version": common, "vcsRevision": common_rev or TAGS.get(common, "e" * 40), "url": common_url, "checksums": {"sha1": common_sha or common * 8}},
    }
    for name in drop:
        del packages[name]
    for name in extra:
        packages[name] = dict(packages["results"])
    return json.dumps({"version": 2, "packages": packages, "tasks": {}} | top, indent=2) + "\n"


def self_test():
    failures = []
    cases = [
        ("the lock Nimble writes", made(), 0),
        ("ours at an older tag in range", made(common="0.1.6"), 0),
        ("ours at an older tag outside the range", made(common="0.1.2"), 1),
        ("ours at a commit its tag does not name", made(common="0.1.6", common_rev="f" * 40), 1),
        ("ours at a version with no tag", made(common="0.1.5"), 1),
        ("ours at an address this nimble file does not require", made(common_url=BASE.replace("logos-co", "someone")), 1),
        ("ours at Nimble's revision with another checksum", made(common_sha="3" * 40), 1),
        ("a checksum edited", made(results_sha="2" * 40), 1),
        ("ours at an older tag and a checksum edited", made(common="0.1.6", results_sha="2" * 40), 1),
        ("an entry dropped", made(drop=["results"]), 1),
        ("an entry no requirement brings", made(extra=["stew"]), 1),
        ("a field beside the packages", made(version=1), 1),
        ("the entries in another layout", json.dumps(json.loads(made())), 1),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        stand_in = os.path.join(tmp, "nimble")
        with open(stand_in, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\n[ "$*" = "--useSystemNim -y lock" ] || exit 3\n[ ! -e nimble.lock ] || exit 4\n[ ! -e fail ] || exit 1\n[ ! -e silent ] || exit 0\ncp written nimble.lock\n')
        os.chmod(stand_in, os.stat(stand_in).st_mode | stat.S_IXUSR)
        root = os.path.join(tmp, "repo")
        os.mkdir(root)

        def put(name, text):
            with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                f.write(text)

        def run():
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return check(root, stand_in, lambda url, version: TAGS.get(version, "") if url == BASE else "")

        put("x.nimble", NIMBLE)
        put("written", made())
        for what, lock, want in cases:
            put("nimble.lock", lock)
            got = run()
            with open(os.path.join(root, "nimble.lock"), encoding="utf-8") as f:
                kept = f.read() == lock
            if got != want or not kept:
                failures.append(f"{what}: exit {got}, want {want}; the committed lock {'kept' if kept else 'changed'}")
        put("written", made(common_url=BASE.replace("logos-co", "former-owner")))
        put("nimble.lock", made())
        if run() != 0:
            failures.append("Nimble's former address for a package of ours fails the required one")
        for flag in ("fail", "silent"):
            put(flag, "")
            put("nimble.lock", made())
            if run() != 2:
                failures.append(f"a Nimble that fails ({flag}) does not exit 2")
            os.remove(os.path.join(root, flag))
        os.remove(os.path.join(root, "nimble.lock"))
        if run() != 2:
            failures.append("a tree with no lock does not exit 2")
    for failure in failures:
        print("self-test:", failure)
    if failures:
        return 1
    print(f"lock_check self-test: {len(cases) + 4} cases")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=".")
    parser.add_argument("--nimble", default="nimble")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    return self_test() if args.self_test else check(args.root, args.nimble)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
