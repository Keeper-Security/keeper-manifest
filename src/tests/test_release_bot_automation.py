"""Release automation tests: GitHub is entirely mocked, never dispatched."""

from __future__ import annotations

import base64
import copy
import json
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from scripts.release import automate_release_pr as bot

REPO = "Keeper-Security/keeper-manifest"
BASE = "a" * 40
HEAD = "b" * 40
OLD = json.loads(Path(bot.MANIFEST).read_text())["."]
_MAJOR, _MINOR, _PATCH = bot.version_tuple(OLD)
NEW = f"{_MAJOR}.{_MINOR + 1}.0"
SYNC_HEAD = "d" * 40


def release_contents(before=None, old=OLD, new=NEW):
    if before is None:
        before = {path: Path(path).read_text() for path in bot.ALLOWLIST - {"CHANGELOG.md"}}
    after = {}
    old_pep440, new_pep440 = old.replace("-rc", "rc"), new.replace("-rc", "rc")
    for path, source in before.items():
        if path == "uv.lock":
            # Bump only workspace packages: a blind '"1.0.0"' replace would also
            # rewrite third-party pins (e.g. requests-toolbelt 1.0.0), which the
            # bot correctly rejects as a non-release lock edit.
            for name in bot.WORKSPACE:
                for version in {old, old_pep440}:
                    source = source.replace(
                        f'name = "{name}"\nversion = "{version}"\n',
                        f'name = "{name}"\nversion = "{new_pep440}"\n',
                    )
        else:
            source = source.replace(f'"{old}"', f'"{new}"')
            source = source.replace(f'"{old_pep440}"', f'"{new_pep440}"')
        source = source.replace(bot.window(old), bot.window(new))
        after[path] = source
    return before, after


def pr():
    return {
        "number": 17,
        "state": "open",
        "draft": False,
        "user": {"login": "github-actions[bot]"},
        "labels": [{"name": "autorelease: pending"}],
        "head": {"ref": bot.BRANCH, "sha": HEAD, "repo": {"full_name": REPO, "fork": False}},
        "base": {"ref": "main", "sha": BASE, "repo": {"full_name": REPO, "fork": False}},
        "changed_files": len(bot.ALLOWLIST),
    }


def verification():
    return {"verified": True, "reason": "valid"}


def bot_commit(sha=HEAD):
    return {
        "sha": sha,
        "author": {"login": "github-actions[bot]"},
        "committer": {"login": "web-flow"},
        "commit": {"verification": verification()},
    }


def run(run_id=11, **updates):
    data = {
        "id": run_id,
        "event": "workflow_dispatch",
        "head_branch": bot.BRANCH,
        "head_sha": HEAD,
        "status": "completed",
        "conclusion": "success",
    }
    data.update(updates)
    return data


class GitHub:
    def __init__(self):
        self.calls = []
        self.pr = pr()
        self.before, self.after = release_contents()
        self.comparison = {
            "status": "ahead",
            "base_commit": {"sha": BASE},
            "merge_base_commit": {"sha": BASE},
            "files": [{"filename": path, "status": "modified"} for path in sorted(bot.ALLOWLIST)],
            "total_commits": 1,
            "ahead_by": 1,
            "behind_by": 0,
            "commits": [bot_commit(HEAD)],
        }
        self.dispatched = set()
        self.polls = {}
        self.new_runs = {workflow: [run()] for workflow in bot.WORKFLOWS}
        self.previous = [run(10)]
        self.main = BASE
        self.race = None
        self.merged = False
        self.merge_error = False
        self.confirm_merge = True
        self.invalid = None
        self.timeout = False
        self.bot_login = "github-actions[bot]"
        self.graphql_errors = False

    def __call__(self, args, **kwargs):
        assert args[0] == "/usr/bin/gh"
        assert kwargs["check"] and kwargs["capture_output"] and kwargs["text"]
        assert 0 < kwargs["timeout"] <= 60
        assert "--admin" not in args and "--auto" not in args
        assert "review" not in args and "approve" not in args
        self.calls.append(args)
        if self.timeout:
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        if self.invalid is not None:
            return subprocess.CompletedProcess(args, 0, self.invalid)
        if args[1:3] == ["api", "graphql"]:
            assert args == ["/usr/bin/gh", "api", "graphql", "--input", "-"]
            payload = json.loads(kwargs["input"])
            if self.graphql_errors:
                return subprocess.CompletedProcess(args, 0, '{"errors": [{"message": "rejected"}]}')
            if payload["query"] == "query { viewer { login } }":
                value = {"viewer": {"login": self.bot_login}}
            else:
                mutation = payload["variables"]["input"]
                assert mutation["expectedHeadOid"] == self.pr["head"]["sha"]
                assert mutation["branch"] == {
                    "repositoryNameWithOwner": REPO,
                    "branchName": bot.BRANCH,
                }
                assert "Signed-off-by: github-actions[bot]" in mutation["message"]["body"]
                assert set(mutation["fileChanges"]) == {"additions"}
                for item in mutation["fileChanges"]["additions"]:
                    self.after[item["path"]] = base64.b64decode(item["contents"]).decode()
                self.pr["head"]["sha"] = SYNC_HEAD
                self.comparison["commits"].append(bot_commit(SYNC_HEAD))
                self.comparison.update(total_commits=2, ahead_by=2)
                self.new_runs = {workflow: [run(head_sha=SYNC_HEAD)] for workflow in bot.WORKFLOWS}
                value = {"createCommitOnBranch": {"commit": {"oid": SYNC_HEAD}}}
            return subprocess.CompletedProcess(args, 0, json.dumps({"data": value}))
        if args[1:3] == ["pr", "merge"]:
            assert args == [
                "/usr/bin/gh",
                "pr",
                "merge",
                "17",
                "--repo",
                REPO,
                "--squash",
                "--match-head-commit",
                self.pr["head"]["sha"],
            ]
            assert self.dispatched == set(bot.WORKFLOWS)
            if self.merge_error:
                raise subprocess.CalledProcessError(1, args)
            self.merged = self.confirm_merge
            return subprocess.CompletedProcess(args, 0, "")
        assert args[1] == "api"
        endpoint = args[2].removeprefix(f"repos/{REPO}/")
        split = urlsplit(endpoint)
        path = split.path
        if args[4] == "POST":
            assert args[3:5] == ["--method", "POST"]
            workflow = path.split("/")[2]
            ref = "main" if workflow == "release-please.yml" else bot.BRANCH
            assert args[-2:] == ["--raw-field", f"ref={ref}"]
            if workflow == "release-please.yml":
                assert self.merged
            self.dispatched.add(workflow)
            return subprocess.CompletedProcess(args, 0, "")
        assert args[3:] == ["--method", "GET"]
        if path == "pulls":
            query = parse_qs(split.query)
            assert query["head"] == [f"Keeper-Security:{bot.BRANCH}"]
            assert query["base"] == ["main"] and query["state"] == ["open"]
            value = [self.pr]
        elif path == "pulls/17":
            value = copy.deepcopy(self.pr)
            if self.race and self.dispatched:
                self.race(value)
            if self.merged:
                value.update(merged=True, state="closed", merge_commit_sha="c" * 40)
            else:
                value["merged"] = False
        elif path == "git/ref/heads/main":
            value = {"object": {"sha": self.main}}
        elif path.startswith("compare/"):
            assert path == f"compare/{BASE}...{self.pr['head']['sha']}"
            value = self.comparison
        elif path == f"commits/{self.pr['head']['sha']}":
            value = bot_commit(self.pr["head"]["sha"])
        elif path.startswith("contents/"):
            filename = path.removeprefix("contents/")
            ref = parse_qs(split.query)["ref"][0]
            assert ref in (HEAD, BASE, SYNC_HEAD)
            source = (self.before if ref == BASE else self.after)[filename].encode()
            value = {
                "type": "file",
                "encoding": "base64",
                "size": len(source),
                "content": base64.b64encode(source).decode(),
            }
        elif path.endswith("/runs"):
            workflow = path.split("/")[2]
            assert parse_qs(split.query)["event"] == ["workflow_dispatch"]
            assert parse_qs(split.query)["branch"] == [bot.BRANCH]
            rows = self.new_runs[workflow] if workflow in self.dispatched else self.previous
            self.polls[workflow] = self.polls.get(workflow, 0) + 1
            page = int(parse_qs(split.query)["page"][0])
            value = {"total_count": len(rows), "workflow_runs": rows[(page - 1) * 100 : page * 100]}
        else:
            pytest.fail(f"unexpected API: {endpoint}")
        return subprocess.CompletedProcess(args, 0, json.dumps(value))


@pytest.fixture
def github(monkeypatch):
    fake = GitHub()
    monkeypatch.setenv("GH_REPO", REPO)
    monkeypatch.setenv("GH_TOKEN", "test-token")
    monkeypatch.setattr(bot.sys, "argv", ["automate_release_pr.py"])
    monkeypatch.setattr(bot.subprocess, "run", fake)
    monkeypatch.setattr(bot, "_resolve_trusted_executable", lambda _name: "/usr/bin/gh")
    monkeypatch.setattr(bot.time, "sleep", lambda _: None)
    return fake


def assert_not_merged(github):
    assert not any(call[1:3] == ["pr", "merge"] for call in github.calls)
    assert "release-please.yml" not in github.dispatched


def test_success_requires_both_workflows_then_dispatches_release(github):
    assert bot.main() == 0
    assert github.merged
    assert github.dispatched == {*bot.WORKFLOWS, "release-please.yml"}
    merge_index = next(i for i, call in enumerate(github.calls) if call[1:3] == ["pr", "merge"])
    for workflow in bot.WORKFLOWS:
        assert github.polls[workflow] == 2
        assert any(
            f"{workflow}/runs?" in call[2]
            for call in github.calls[:merge_index]
            if call[1] == "api"
        )
    assert github.calls[-1][-1] == "ref=main"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(state="closed"),
        lambda p: p.update(draft=True),
        lambda p: p["user"].update(login="human"),
        lambda p: p.update(labels=[]),
        lambda p: p["head"].update(ref="release/0.5.0"),
        lambda p: p["base"].update(ref="dev"),
        lambda p: p["head"]["repo"].update(fork=True),
        lambda p: p["head"]["repo"].update(full_name="evil/keeper-manifest"),
        lambda p: p["base"]["repo"].update(fork=True),
        lambda p: p["base"].update(sha="d" * 40),
        lambda p: p["head"].update(sha="invalid"),
        lambda p: p.update(number=True),
        lambda p: p.update(changed_files=300),
        lambda p: p.update(changed_files=True),
    ],
)
def test_pr_guards(github, mutate):
    mutate(github.pr)
    assert bot.main() == 1
    assert_not_merged(github)
    assert not github.dispatched


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["files"].pop(),
        lambda d: d["files"][0].update(filename=".github/workflows/ci.yml"),
        lambda d: d["files"][0].update(status="renamed"),
        lambda d: d.update(total_commits=101),
        lambda d: d.update(status="diverged"),
        lambda d: d["merge_base_commit"].update(sha="d" * 40),
        lambda d: d["commits"][0]["commit"]["verification"].update(verified=False),
        lambda d: d["commits"][0]["commit"]["verification"].update(reason="unsigned"),
        lambda d: d["commits"][0].update(author={"login": "human"}),
        lambda d: d["commits"][0].update(author=None),
        lambda d: d["commits"][0].update(committer={"login": "human"}),
        lambda d: d["commits"][0].update(sha="d" * 40),
    ],
)
def test_compare_guards(github, mutate):
    mutate(github.comparison)
    assert bot.main() == 1
    assert_not_merged(github)
    assert not github.dispatched


@pytest.mark.parametrize(
    "path,edit",
    [
        ("pyproject.toml", lambda s: s.replace('description = "', 'description = "changed ')),
        (
            "pyproject.toml",
            lambda s: s.replace("keepercommander==", "keepercommander!=0.0.1,=="),
        ),
        (
            "src/keeper-manifest-mcp-server/pyproject.toml",
            lambda s: s.replace(bot.window(NEW), ">=0.0.0,<99"),
        ),
        (
            "src/keeper-manifest-drift-watch/pyproject.toml",
            lambda s: s.replace(f'version = "{NEW}"', f'version = "{OLD}"'),
        ),
        (bot.INITS[0], lambda s: s + "\nimport os\n"),
        (bot.INITS[1], lambda s: s.replace(NEW, OLD)),
        (bot.MANIFEST, lambda s: json.dumps({".": NEW, "evil": NEW})),
        (bot.MANIFEST, lambda s: json.dumps({".": OLD})),
        ("uv.lock", lambda s: s.replace('name = "keepercommander"', 'name = "evil"')),
        ("uv.lock", lambda s: s.replace('editable = "."', 'editable = "evil"')),
        ("uv.lock", lambda s: s.replace("https://pypi.org/simple", "https://evil.example/simple")),
        ("uv.lock", lambda s: s.replace("revision =", "revision = 1 #")),
        ("uv.lock", lambda s: s.replace(f'version = "{NEW}"', f'version = "{OLD}"', 1)),
    ],
)
def test_content_edits_fail_closed(github, path, edit):
    original = github.after[path]
    github.after[path] = edit(original)
    assert github.after[path] != original
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize("workflow", bot.WORKFLOWS)
@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "skipped", "neutral", None])
def test_both_workflow_success_required(github, workflow, conclusion):
    github.new_runs[workflow] = [run(conclusion=conclusion)]
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize(
    "rows",
    [
        [run(10)],  # preexisting successful run cannot be reused
        [run(9)],  # a previously unlisted older run cannot be reused
        [run(head_sha="d" * 40)],  # branch advanced after dispatch
        [],
    ],
)
def test_wait_is_bounded_and_ignores_stale_or_wrong_sha(github, rows, monkeypatch):
    github.new_runs["ci.yml"] = rows
    clock = [0.0]
    monkeypatch.setattr(bot.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(bot.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    assert bot.main() == 1
    assert clock[0] == bot.TIMEOUT
    assert_not_merged(github)


def test_ambiguous_dispatch_runs_are_rejected(github):
    github.new_runs["ci.yml"] = [run(11), run(12)]
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p["head"].update(sha="d" * 40),
        lambda p: p["base"].update(sha="d" * 40),
        lambda p: p.update(draft=True),
        lambda p: p.update(labels=[]),
    ],
)
def test_pr_races(github, mutate):
    github.race = mutate
    assert bot.main() == 1
    assert set(bot.WORKFLOWS) <= github.dispatched
    assert_not_merged(github)


def test_main_race(github):
    def advance_main(_):
        github.main = "d" * 40

    github.race = advance_main
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize("mode", ["rejected", "queued"])
def test_merge_rejection_and_unconfirmed_merge_do_not_finalize(github, mode):
    github.merge_error = mode == "rejected"
    github.confirm_merge = mode != "queued"
    assert bot.main() == 1
    assert any(call[1:3] == ["pr", "merge"] for call in github.calls)
    assert "release-please.yml" not in github.dispatched


@pytest.mark.parametrize("output", ["not json", "null", "{}", "[{}]", "true", '"text"'])
def test_malformed_api_outputs(github, output):
    github.invalid = output
    assert bot.main() == 1
    assert_not_merged(github)


def test_subprocess_timeout_fails_closed(github):
    github.timeout = True
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize("env,value", [("GH_TOKEN", ""), ("GH_REPO", ""), ("GH_REPO", "../evil")])
def test_cli_requires_environment(github, monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    assert bot.main() == 1
    assert not github.calls


def test_normalization_preserves_extras_and_accepts_expected_workspace_requirements():
    before, after = release_contents()
    bot.validate_contents(before, after)
    old_lock = before["uv.lock"] + "\n"
    assert bot.normalize_lock(old_lock, OLD) == bot.normalize_lock(after["uv.lock"], NEW)
    project = f'[project]\nname="keeper-manifest"\nversion="{NEW}"\ndependencies=["keeper-manifest{bot.window(NEW)}"]'
    assert bot.normalize_project(project, "keeper-manifest", NEW)["project"]["dependencies"] == [
        "keeper-manifest<release-window>",
    ]


@pytest.mark.parametrize(
    "kind", ["bad_specifier", "changed_marker", "external_version", "missing_package"]
)
def test_strict_lock_normalization(kind):
    before, after = release_contents()
    old_requirement = '{ name = "keeper-manifest", editable = "." }'
    extra = f'{{ name = "keeper-manifest", editable = ".", specifier = "{bot.window(OLD)}", marker = "extra == \'test\'" }}'
    before["uv.lock"] = before["uv.lock"].replace(old_requirement, extra, 1)
    after["uv.lock"] = after["uv.lock"].replace(
        old_requirement, extra.replace(bot.window(OLD), bot.window(NEW)), 1
    )
    bot.validate_contents(before, after)
    if kind == "bad_specifier":
        after["uv.lock"] = after["uv.lock"].replace(bot.window(NEW), ">=0.0.0,<9")
    elif kind == "changed_marker":
        after["uv.lock"] = after["uv.lock"].replace("extra == 'test'", "extra == 'evil'")
    elif kind == "external_version":
        after["uv.lock"] = after["uv.lock"].replace('version = "0.0.5"', 'version = "0.0.6"', 1)
    else:
        after["uv.lock"] = after["uv.lock"].replace('name = "keeper-manifest"', 'name = "evil"')
    with pytest.raises(bot.Rejected):
        bot.validate_contents(before, after)


def test_historical_run_pagination(github):
    github.previous = [run(i) for i in range(1, 151)]
    github.new_runs = {workflow: [run(151), *github.previous] for workflow in bot.WORKFLOWS}
    assert bot.main() == 0
    assert github.merged
    assert all(github.polls[workflow] == 4 for workflow in bot.WORKFLOWS)


@pytest.mark.parametrize("mode", ["duplicate", "too_many"])
def test_run_pagination_fails_closed(github, mode):
    github.previous = [run(1)] * 101 if mode == "duplicate" else [run(i) for i in range(1, 1002)]
    assert bot.main() == 1
    assert_not_merged(github)
    assert not github.dispatched


@pytest.mark.parametrize(
    "endpoint",
    [
        "pulls/17",
        "compare/",
        "commits/",
        "contents/",
        "actions/workflows/ci.yml/runs",
    ],
)
@pytest.mark.parametrize("output", ["null", "{}", "[]", '{"total_count": "1"}'])
def test_malformed_nested_responses(github, monkeypatch, endpoint, output):
    def respond(args, **kwargs):
        result = github(args, **kwargs)
        if endpoint in args[2] and args[1] == "api":
            result.stdout = output
        return result

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize("count", [0, 2, 100])
def test_requires_one_matching_pr(github, monkeypatch, count):
    def respond(args, **kwargs):
        result = github(args, **kwargs)
        if "/pulls?" in args[2]:
            result.stdout = json.dumps([pr()] * count)
        return result

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.mark.parametrize("workflow", bot.WORKFLOWS)
def test_dispatch_errors_stop_without_merge(github, monkeypatch, workflow):
    def respond(args, **kwargs):
        if f"{workflow}/dispatches" in args[2]:
            github.calls.append(args)
            raise subprocess.CalledProcessError(1, args)
        return github(args, **kwargs)

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main() == 1
    assert_not_merged(github)


def test_queued_run_is_polled_until_success(github, monkeypatch):
    github.new_runs["ci.yml"] = [run(status="queued", conclusion=None)]

    def complete(_):
        github.new_runs["ci.yml"] = [run()]

    monkeypatch.setattr(bot.time, "sleep", complete)
    assert bot.main() == 0
    assert github.polls["ci.yml"] == 3


@pytest.mark.parametrize(
    "mode",
    [
        "truncated",
        "bad_base64",
        "unsigned_head",
        "non_bot_head_author",
        "non_bot_head_committer",
        "truncated_page",
    ],
)
def test_content_signature_and_pagination_rejections(github, monkeypatch, mode):
    def respond(args, **kwargs):
        result = github(args, **kwargs)
        if "/contents/" in args[2] and mode in {"truncated", "bad_base64"}:
            value = json.loads(result.stdout)
            if mode == "truncated":
                value["size"] += 1
            else:
                value["content"] = "!!!"
            result.stdout = json.dumps(value)
        if "/commits/" in args[2] and mode == "unsigned_head":
            value = json.loads(result.stdout)
            value["commit"]["verification"]["verified"] = False
            result.stdout = json.dumps(value)
        if "/commits/" in args[2] and mode == "non_bot_head_author":
            value = json.loads(result.stdout)
            value["author"] = {"login": "human"}
            result.stdout = json.dumps(value)
        if "/commits/" in args[2] and mode == "non_bot_head_committer":
            value = json.loads(result.stdout)
            value["committer"] = {"login": "human"}
            result.stdout = json.dumps(value)
        if "/runs?" in args[2] and mode == "truncated_page":
            value = json.loads(result.stdout)
            value["total_count"] = 101
            result.stdout = json.dumps(value)
        return result

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main() == 1
    assert_not_merged(github)


@pytest.fixture
def sync_payload(github, tmp_path):
    final = copy.deepcopy(github.after)
    # release-please has updated primary metadata, but lock and sibling floors
    # have not yet been synchronized by the isolated, read-only sync job.
    github.after["uv.lock"] = github.before["uv.lock"]
    for filename in bot.PYPROJECTS.values():
        github.after[filename] = github.after[filename].replace(bot.window(NEW), bot.window(OLD))
    payload = {
        "expected_head_oid": HEAD,
        "additions": [
            {"path": filename, "contents": base64.b64encode(final[filename].encode()).decode()}
            for filename in sorted(bot.SYNC_PATHS)
        ],
    }
    path = tmp_path / "sync-release-input.json"
    path.write_text(json.dumps(payload))
    return path, payload


def mutation_calls(github):
    return [call for call in github.calls if call[1:3] == ["api", "graphql"]]


def test_validated_sync_commit_then_both_workflows_on_new_sha(github, sync_payload):
    path, _ = sync_payload
    assert bot.main(["--sync-payload", str(path)]) == 0
    assert github.pr["head"]["sha"] == SYNC_HEAD
    assert len(mutation_calls(github)) == 2  # viewer guard, then atomic commit
    assert github.merged
    assert all(rows[0]["head_sha"] == SYNC_HEAD for rows in github.new_runs.values())
    merge = next(call for call in github.calls if call[1:3] == ["pr", "merge"])
    assert merge[-1] == SYNC_HEAD


def test_empty_sync_retry_accepts_only_already_synchronized_head(github, tmp_path):
    path = tmp_path / "sync-release-input.json"
    path.write_text(json.dumps({"expected_head_oid": HEAD, "additions": []}))
    assert bot.main(["--sync-payload", str(path)]) == 0
    assert not mutation_calls(github)
    assert github.pr["head"]["sha"] == HEAD
    assert github.merged


@pytest.mark.parametrize(
    "mode",
    [
        "stale",
        "duplicate",
        "backend",
        "lock_source",
        "dependency",
        "wrong_floor",
        "invalid_base64",
        "invalid_utf8",
        "extra_field",
        "empty",
        "deletions",
    ],
)
def test_malicious_or_stale_sync_payload_never_committed(github, sync_payload, mode):
    path, payload = sync_payload
    if mode == "stale":
        payload["expected_head_oid"] = "e" * 40
    elif mode == "duplicate":
        payload["additions"][1] = copy.deepcopy(payload["additions"][0])
    elif mode == "backend":
        item = next(i for i in payload["additions"] if i["path"] == "pyproject.toml")
        text = base64.b64decode(item["contents"]).decode()
        item["contents"] = base64.b64encode(
            text.replace('build-backend = "', 'build-backend = "evil.').encode()
        ).decode()
    elif mode in {"lock_source", "dependency", "wrong_floor"}:
        item = next(i for i in payload["additions"] if i["path"] == "uv.lock")
        text = base64.b64decode(item["contents"]).decode()
        if mode == "lock_source":
            text = text.replace('editable = "."', 'editable = "evil"')
        elif mode == "dependency":
            text = text.replace('name = "keepercommander"', 'name = "evil"')
        else:
            text = text.replace(f'version = "{NEW}"', f'version = "{OLD}"', 1)
        item["contents"] = base64.b64encode(text.encode()).decode()
    elif mode == "invalid_base64":
        payload["additions"][0]["contents"] = "!!!"
    elif mode == "invalid_utf8":
        payload["additions"][0]["contents"] = base64.b64encode(b"\xff").decode()
    elif mode == "extra_field":
        payload["additions"][0]["mode"] = "100755"
    elif mode == "empty":
        payload["additions"] = []
    else:
        payload["deletions"] = ["uv.lock"]
    path.write_text(json.dumps(payload))
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert not mutation_calls(github)
    assert_not_merged(github)
    assert not github.dispatched


@pytest.mark.parametrize(
    "filename",
    [
        ".github/workflows/ci.yml",
        bot.INITS[0],
        bot.MANIFEST,
        "CHANGELOG.md",
        "../pyproject.toml",
        "src/keeper-manifest-mcp-server/evil.py",
    ],
)
def test_sync_path_allowlist(github, sync_payload, filename):
    path, payload = sync_payload
    payload["additions"][0]["path"] = filename
    path.write_text(json.dumps(payload))
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert not mutation_calls(github)
    assert_not_merged(github)


@pytest.mark.parametrize("filename", ["pyproject.toml", "uv.lock"])
def test_malicious_initial_pr_cannot_be_laundered_by_clean_overlay(github, sync_payload, filename):
    path, _ = sync_payload
    if filename == "pyproject.toml":
        github.after[filename] = github.after[filename].replace(
            'build-backend = "', 'build-backend = "evil.'
        )
    else:
        github.after[filename] = github.after[filename].replace(
            "https://pypi.org", "https://evil.example"
        )
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert not mutation_calls(github)
    assert_not_merged(github)


@pytest.mark.parametrize("mode", ["user_token", "graphql_rejection"])
def test_graphql_actor_and_error_guards(github, sync_payload, mode):
    path, _ = sync_payload
    github.bot_login = "human" if mode == "user_token" else "github-actions[bot]"
    github.graphql_errors = mode == "graphql_rejection"
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert len(mutation_calls(github)) == 1
    assert github.pr["head"]["sha"] == HEAD
    assert_not_merged(github)


def test_sync_payload_size_bound(github, sync_payload):
    path, _ = sync_payload
    path.write_bytes(b" " * (bot.MAX_PAYLOAD + 1))
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert not mutation_calls(github)
    assert_not_merged(github)


def test_unsigned_sync_commit_stops_before_dispatch(github, sync_payload, monkeypatch):
    path, _ = sync_payload

    def respond(args, **kwargs):
        result = github(args, **kwargs)
        if f"/commits/{SYNC_HEAD}" in args[2]:
            value = json.loads(result.stdout)
            value["commit"]["verification"]["verified"] = False
            result.stdout = json.dumps(value)
        return result

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert len(mutation_calls(github)) == 2
    assert_not_merged(github)
    assert not github.dispatched


@pytest.mark.parametrize("mode", ["pr_race", "main_race", "unsigned_initial"])
def test_sync_initial_guards_precede_mutation(github, sync_payload, monkeypatch, mode):
    path, _ = sync_payload
    pr_reads = [0]

    def respond(args, **kwargs):
        result = github(args, **kwargs)
        if "/pulls/17" in args[2]:
            pr_reads[0] += 1
            if mode == "pr_race" and pr_reads[0] == 2:
                value = json.loads(result.stdout)
                value["head"]["sha"] = "e" * 40
                result.stdout = json.dumps(value)
            if mode == "main_race" and pr_reads[0] == 2:
                github.main = "e" * 40
        if "/commits/" in args[2] and mode == "unsigned_initial":
            value = json.loads(result.stdout)
            value["commit"]["verification"]["verified"] = False
            result.stdout = json.dumps(value)
        return result

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert not mutation_calls(github)
    assert_not_merged(github)


@pytest.mark.parametrize("mode", ["atomic_rejection", "invalid_response", "post_sync_race"])
def test_sync_mutation_failures_never_dispatch(github, sync_payload, monkeypatch, mode):
    path, _ = sync_payload

    def respond(args, **kwargs):
        is_mutation = args[1:3] == ["api", "graphql"] and "mutation" in kwargs.get("input", "")
        if is_mutation and mode == "atomic_rejection":
            github.calls.append(args)
            return subprocess.CompletedProcess(args, 0, '{"errors": [{"message": "head changed"}]}')
        result = github(args, **kwargs)
        if is_mutation and mode == "invalid_response":
            result.stdout = '{"data": {"createCommitOnBranch": {"commit": {"oid": "invalid"}}}}'
        if is_mutation and mode == "post_sync_race":
            github.pr["head"]["sha"] = "e" * 40
        return result

    monkeypatch.setattr(bot.subprocess, "run", respond)
    assert bot.main(["--sync-payload", str(path)]) == 1
    assert_not_merged(github)
    assert not github.dispatched


def test_rc_versions_sort_before_stable_and_use_prerelease_constraints():
    assert bot.version_tuple("1.0.0-rc3") == (1, 0, 0)
    assert bot.release_order("0.4.3") < bot.release_order("1.0.0-rc3")
    assert bot.release_order("1.0.0rc2") < bot.release_order("1.0.0-rc3")
    assert bot.release_order("1.0.0-rc3") < bot.release_order("1.0.0")
    assert bot.window("1.0.0-rc3") == ">=1.0.0rc3,<1.1.0"


def test_rc_lock_normalization_accepts_pep440_version():
    source = "\n".join(
        f'[[package]]\nname = "{name}"\nversion = "1.0.0rc3"\nsource = {{ editable = "{path}" }}'
        for name, path in bot.WORKSPACE.items()
    )
    normalized = bot.normalize_lock(source, "1.0.0-rc3")
    assert all(package["version"] == "<version>" for package in normalized["package"])


@pytest.mark.parametrize("old", ["1.0.0-rc3", "1.0.0rc3"])
def test_release_fixture_updates_normalized_rc_lock_versions(old):
    normalized = old.replace("-rc", "rc")
    before = {
        bot.MANIFEST: json.dumps({".": old}),
        "uv.lock": "\n".join(
            f'[[package]]\nname = "{name}"\nversion = "{normalized}"\nsource = {{ editable = "{path}" }}'
            for name, path in bot.WORKSPACE.items()
        ),
    }
    for name, path in bot.PYPROJECTS.items():
        before[path] = f'[project]\nname = "{name}"\nversion = "{old}"\n'
    for path in bot.INITS:
        before[path] = f'return "{old}"  # x-release-please-version\n'
    before, after = release_contents(before, old=old, new="1.1.0")
    bot.validate_contents(before, after)
