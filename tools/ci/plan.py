#!/usr/bin/env python3
"""Which jobs a CI run has (.github/workflows/ci.yml's `plan` job), from .github/ci-matrix.json.

Each row there is one kind of job, cut into `of` shards, in exactly one level: `push` runs for every
push and pull request, `nightly` at night on master's newest commit, and `full` is both. The workflow
takes its matrices from here, and its last job, `complete (<level>)`, asks here whether every kind of
job that was planned ended well: a job that GitHub skipped is no success.

A row's `first` names the steps that only its first shard runs, such as the lock check. ONCE below says in
which kind of job, on which systems and at which level each of them runs. The table is held to it, and the
self-test holds the workflow to it, so that no such step goes missing when the rows are cut anew.

    plan.py plan <push|nightly|full|none> [kind|all] [group]
                               `level=<level>` (`part` when a kind or group narrows it) and one line
                               per kind of job, `<kind>=<json>`
    plan.py choose             the same for the workflow's own run, from its environment, into GITHUB_OUTPUT;
                               says when the last nightly was red or is missing
    plan.py verdict <needs.json>               exit 1 unless all that was planned ended with success
    plan.py nightly <owner/repository>         the last finished nightly; exit 1 unless it was green
    plan.py --self-test
"""
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys

KINDS = ("nix", "nimble", "windows")
LEVELS = ("push", "nightly")
FIELDS = {"level", "os", "group", "of", "minutes"}
LINUX, ARM, MAC = "ubuntu-latest", "ubuntu-24.04-arm", "macos-latest"
ONCE = {
    "evaluate": ("nix", {LINUX: "push", MAC: "push", ARM: "nightly"}),  # every flake output
    "lock": ("nimble", {LINUX: "push", MAC: "nightly"}),  # nimble.lock against a fresh resolution
    "live": ("nimble", {LINUX: "push", MAC: "push"}),  # the sandbox's cases: macOS has none inside a Nix build
    "build": ("windows", {"windows-2025": "push"}),  # the programs, with nimble
}
# The groups that the jobs know; the Nix job compares its own with flake.nix.
GROUPS = {"nimble": ("live", "test", "test_refc"), "windows": ("test",)}


def load():
    root = pathlib.Path(__file__).resolve().parents[2]
    return json.loads((root / ".github" / "ci-matrix.json").read_text())


def faults(table):
    """What is wrong with the table, in words; empty for a good one."""
    out = [f"no kind of job is called {k}" for k in table if k not in KINDS]
    out += [f"{k} is missing" for k in KINDS if not table.get(k)]
    for kind in KINDS:
        seen = set()
        for row in table.get(kind, []):
            if set(row) - {"first"} != FIELDS:
                out.append(f"{kind}: a row has the fields {sorted(row)}")
                continue
            if row["level"] not in LEVELS:
                out.append(f"{kind}: no level is called {row['level']}")
            if row["group"] not in GROUPS.get(kind, (row["group"],)):
                out.append(f"{kind}: no group is called {row['group']}")
            if row["of"] < 1 or not 0 < row["minutes"] <= 360:
                out.append(f"{kind}: {row['os']} {row['group']}: {row['of']} shards, {row['minutes']} minutes")
            if (row["os"], row["group"]) in seen:
                out.append(f"{kind}: {row['os']} {row['group']} stands there twice")
            seen.add((row["os"], row["group"]))
    steps = sorted((step, kind, row.get("os"), row.get("level"))
                   for kind, rows in table.items() for row in rows for step in row.get("first", []))
    want = sorted((step, kind, system, level) for step, (kind, on) in ONCE.items() for system, level in on.items())
    if steps != want:
        out.append(f"the steps of first shards are {steps}, not {want}")
    return out


def plan(table, level, only="all", group=""):
    """The jobs of each kind: every shard of every row of the level, and of the kind and group if named."""
    if level == "none":
        return {kind: [] for kind in KINDS}
    if level not in (*LEVELS, "full") or only not in ("all", *KINDS):
        raise ValueError(f"no level is called {level}, or no kind of job {only}")
    jobs = {
        kind: [
            {"os": r["os"], "group": r["group"], "shard": i, "of": r["of"], "minutes": r["minutes"],
             "steps": r.get("first", []) if i == 1 else []}
            for r in table[kind]
            if level in ("full", r["level"]) and only in ("all", kind) and group in ("", r["group"])
            for i in range(1, r["of"] + 1)
        ]
        for kind in KINDS
    }
    if not any(jobs.values()):
        raise ValueError(f"no job of level {level} is of the kind {only} and in the group {group or 'any'}")
    return jobs


def verdict(needs):
    """What did not end well, from the workflow's `needs` as JSON: the plan, and each kind of job."""
    if needs.get("plan", {}).get("result") != "success":
        return ["the plan itself did not end well"]
    planned = needs["plan"]["outputs"]
    bad = []
    for kind in KINDS:
        jobs, result = json.loads(planned[kind]), needs[kind]["result"]
        want = "success" if jobs else "skipped"
        if result != want:
            bad.append(f"{kind}: {len(jobs)} jobs planned, the result is {result}")
    return bad


def jobs_of(get, repository, run):
    """A run's jobs, in small pages: for a run of 78 jobs GitHub answers one page of 100 with HTTP 502."""
    page, seen = 1, 0
    while True:
        answer = get(f"repos/{repository}/actions/runs/{run}/jobs?per_page=20&page={page}")
        yield from answer["jobs"]
        page, seen = page + 1, seen + len(answer["jobs"])
        if not answer["jobs"] or seen >= answer["total_count"]:
            return


def last_nightly(get, repository):
    """The newest finished nightly on master as (commit, green, url), or None. `get` asks GitHub's API.

    Finished is a run whose job `complete (nightly)` or `complete (full)` ran. The run's own result does not
    do: a night with nothing new ends green too, as `complete (none)`. A red job that is run again counts
    with its new result."""
    runs = [run for event in ("schedule", "workflow_dispatch") for run in get(
        f"repos/{repository}/actions/workflows/ci.yml/runs?branch=master&status=completed&event={event}&per_page=30"
    )["workflow_runs"]]
    for run in sorted(runs, key=lambda run: -run["id"]):
        for job in jobs_of(get, repository, run["id"]):
            if job["name"] in ("complete (nightly)", "complete (full)") and job["conclusion"] in ("success", "failure"):
                return run["head_sha"], job["conclusion"] == "success", run["html_url"]
    return None


def nightly_faults(get, repository, now, last):
    """What is wrong with the nightlies, in words: the last one was red, or a commit has waited too long.

    The wait counts from the push, by its run: a commit can be days old when it is pushed."""
    if not last:
        return ["no nightly has finished yet"]
    commit, green, url = last
    out = [] if green else [f"the last nightly was red, on {commit[:8]}: {url}"]
    before = (now - datetime.timedelta(hours=36)).strftime("%Y-%m-%dT%H:%M:%SZ")
    pushes = f"repos/{repository}/actions/workflows/ci.yml/runs?branch=master&event=push&created=%3C{before}&per_page=1"
    old = [run["head_sha"] for run in get(pushes)["workflow_runs"]]
    if old and get(f"repos/{repository}/compare/{commit}...{old[0]}")["status"] not in ("identical", "behind"):
        out.append(f"{old[0][:8]} was pushed more than a day and a half ago, and no nightly has finished on it")
    return out


def ask_github(path):
    for _ in range(3):  # its server errors pass
        done = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60)
        if not done.returncode:
            return json.loads(done.stdout)
    raise OSError(" ".join(done.stderr.split())[:200])


def choose(env, get, now):
    """The level of the workflow's own run, and what to warn of. When GitHub does not answer, the jobs run."""
    level = env.get("LEVEL") or ("nightly" if env["EVENT"] == "schedule" else "push")
    try:
        last = last_nightly(get, env["GITHUB_REPOSITORY"])
        warnings = nightly_faults(get, env["GITHUB_REPOSITORY"], now, last)
        if env["EVENT"] == "schedule" and last and last[0] == env["GITHUB_SHA"]:
            level = "none"
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as e:
        warnings = [f"the last nightly is not known: {e}"]
    return level, warnings


def lines(table, level, only="all", group=""):
    part = (only, group) != ("all", "")
    out = [f"level={'part' if part else level}"]
    return out + [f"{k}={json.dumps(j, separators=(',', ':'))}" for k, j in plan(table, level, only, group).items()]


def self_test_nightlies():
    """`choose` against a made-up GitHub: runs, the last job of each, and which commits the last nightly has."""
    now = datetime.datetime(2026, 1, 10, tzinfo=datetime.timezone.utc)
    def github(runs, status="behind"):
        def get(path):
            if "event=push" in path:
                assert "created=%3C2026-01-08T12:00:00Z" in path, path
                return {"workflow_runs": [{"head_sha": "old"}] if status else []}
            if "/workflows/" in path:
                return {"workflow_runs": [{"id": len(runs) - i, "head_sha": s, "html_url": "url"}
                                          for i, (e, s, _, _) in enumerate(runs) if f"event={e}&" in path]}
            if "/runs/" in path:
                _, _, name, conclusion = runs[len(runs) - int(path.split("/runs/")[1].split("/")[0])]
                jobs = [{"name": f"job {i}", "conclusion": "success"} for i in range(69)]
                jobs, page = [*jobs, {"name": name, "conclusion": conclusion}], int(path.split("&page=")[1])
                return {"total_count": 70, "jobs": jobs[20 * page - 20:20 * page]}
            assert path.endswith("/compare/a...old") or path.endswith("/compare/b...old"), path
            return {"status": status}
        return get
    def unreachable(path):
        raise OSError("no answer")
    push, green = ("push", "b", "complete (push)", "success"), ("schedule", "a", "complete (nightly)", "success")
    red, quiet = ("schedule", "a", "complete (nightly)", "failure"), ("schedule", "a", "complete (none)", "success")
    stopped = ("schedule", "b", "complete (nightly)", "cancelled")
    full = ("workflow_dispatch", "b", "complete (full)", "success")
    for runs, status, event, sha, level, count in (
        ([push, green], "behind", "push", "b", "push", 0),
        ([push, green], "behind", "schedule", "b", "nightly", 0),
        ([green], "behind", "schedule", "a", "none", 0),
        ([quiet, red], "behind", "push", "b", "push", 1),
        ([quiet, red], "behind", "schedule", "a", "none", 1),
        ([full, red], "behind", "schedule", "b", "none", 0),
        ([green], "ahead", "push", "b", "push", 1),
        ([red], "diverged", "push", "b", "push", 2),
        ([push], "behind", "schedule", "b", "nightly", 1),
        ([stopped, green], "ahead", "schedule", "b", "nightly", 1),
        ([green], None, "push", "b", "push", 0),
    ):
        env = {"EVENT": event, "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": sha}
        got = choose(env, github(runs, status), now)
        assert (got[0], len(got[1])) == (level, count), (runs, status, event, got)
    env = {"EVENT": "schedule", "LEVEL": "", "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "a"}
    assert choose(env, unreachable, now)[0] == "nightly" and choose({**env, "LEVEL": "full"}, unreachable, now)[0] == "full"


def self_test():
    table = load()
    assert not faults(table), faults(table)
    key = lambda kind, j: (kind, j["os"], j["group"], j["shard"])
    of = {lv: [key(k, j) for k, js in plan(table, lv).items() for j in js] for lv in (*LEVELS, "full")}
    assert sorted(of["push"] + of["nightly"]) == sorted(of["full"]) and len(set(of["full"])) == len(of["full"])
    assert {j["group"] for js in plan(table, "full", "all", "tsan").values() for j in js} == {"tsan"}
    assert plan(table, "full", "windows")["nix"] == [] and not any(plan(table, "none").values())
    for bad in (("weekly",), ("push", "all", "tsan"), ("full", "all", "none"), ("full", "macos")):
        try:
            plan(table, *bad)
        except ValueError:
            continue
        raise AssertionError(bad)
    row = dict(table["nix"][0])
    for change in ({"level": "later"}, {"of": 0}, {"minutes": 400}):
        assert faults({**table, "nix": [{**row, **change}]}), change
    assert faults({**table, "nix": [{**row, "first": []}, *table["nix"][1:]]})
    lock = table["nimble"][0]
    assert faults({**table, "nix": [{**row, "first": ["evaluate", "lock"]}, *table["nix"][1:]],
                   "nimble": [{**lock, "first": ["live"]}, *table["nimble"][1:]]}), "a step in another kind of job"
    assert faults({**table, "nix": [{**row, "level": "nightly"}, *table["nix"][1:]]}), "a step at another level"
    assert faults({**table, "windows": [{**table["windows"][0], "group": "tests"}, *table["windows"][1:]]})
    text = (pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml").read_text()
    for step, (kind, _) in ONCE.items():
        job = re.split(r"\n  [a-z]+:\n", text.split(f"\n  {kind}:\n")[1])[0]
        assert f"contains(matrix.steps, '{step}')" in job, f"the job {kind} does not run {step}"
    assert faults({**table, "nix": [row, row]}) and faults({**table, "nix": []}) and faults({**table, "mac": [row]})
    good = {"plan": {"result": "success", "outputs": {"nix": "[1]", "nimble": "[1]", "windows": "[]"}},
            "nix": {"result": "success"}, "nimble": {"result": "success"}, "windows": {"result": "skipped"}}
    assert verdict(good) == []
    for kind, result in (("nix", "skipped"), ("nix", "failure"), ("nimble", "cancelled"), ("windows", "success"),
                         ("plan", "failure"), ("plan", "skipped")):
        assert verdict({**good, kind: {**good[kind], "result": result}}), (kind, result)
    self_test_nightlies()
    print(f"plan.py: {len(of['push'])} jobs for a push, {len(of['nightly'])} at night")


def main(args):
    now = datetime.datetime.now(datetime.timezone.utc)
    if args == ["--self-test"]:
        self_test()
    elif args == ["choose"] or 2 <= len(args) <= 4 and args[0] == "plan":
        table = load()
        if faults(table):
            sys.exit("\n".join(faults(table)))
        if args[0] == "plan":
            print("\n".join(lines(table, *args[1:])))
            return
        level, warnings = choose(os.environ, ask_github, now)
        for w in warnings:
            print(f"::warning::{w}")
        out = lines(table, level, os.environ.get("KIND") or "all", os.environ.get("GROUP") or "")
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write("\n".join(out) + "\n")
        print("\n".join(out))
    elif len(args) == 2 and args[0] == "verdict":
        bad = verdict(json.loads(pathlib.Path(args[1]).read_text()))
        if bad:
            sys.exit("\n".join(bad))
        print("everything that was planned ended well")
    elif len(args) == 2 and args[0] == "nightly":
        bad = nightly_faults(ask_github, args[1], now, last_nightly(ask_github, args[1]))
        if bad:
            sys.exit("\n".join(bad))
        print("the last nightly was green, and no older commit waits for one")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
