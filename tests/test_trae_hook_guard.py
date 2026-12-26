"""Contract tests for the shared Trae hook guard engine and repo policy JSON."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import trae_hook_guard as guard  # noqa: E402

BJ = timezone(timedelta(hours=8))


class TraeHookContractTests(unittest.TestCase):
    def test_hooks_config_registers_all_events(self) -> None:
        cfg = json.loads((ROOT / ".trae" / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg.get("version"), 1)
        hooks = cfg.get("hooks", {})
        for event in ("SessionStart", "PreToolUse", "Stop"):
            self.assertIn(event, hooks)
            self.assertTrue(hooks[event])
        self.assertGreater(hooks["Stop"][0]["loop_limit"], 0)

    def test_policy_loads_with_expected_repo_contract(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        self.assertEqual(policy.repo, "fermix-lang/fermix-os")
        self.assertEqual(policy.in_progress_label, "status:in-progress")
        self.assertEqual(policy.protected_branches, frozenset({"main", "master"}))
        self.assertEqual(
            tuple(g.label for g in policy.local_gate_commands),
            (
                "verify_governance",
                "unittest",
            ),
        )

    def test_session_start_injects_repo_context(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        out = guard.handle_session_start(policy=policy)
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["hookEventName"], "SessionStart")
        self.assertEqual(hso["additionalContext"], policy.session_start_context)
        self.assertIn("agent:ready", hso["additionalContext"])

    def test_pre_tool_use_blocks_dangerous_commands(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        dangerous = (
            "rm -rf /",
            "rm -rf ~",
            "git push --force origin feat/demo",
            "git push origin main",
            "git push origin HEAD:master",
            "git reset --hard HEAD~1",
            "gh pr merge 1 --squash",
        )
        for cmd in dangerous:
            with self.subTest(cmd=cmd):
                res = guard.handle_pre_tool_use(
                    {"tool_name": "Bash", "tool_input": {"command": cmd}},
                    repo_root=ROOT,
                    policy=policy,
                )
                self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_pre_tool_use_allows_safe_commands(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        for cmd in ("git status -s", "git push origin feat/demo", "gh pr view 1"):
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    guard.handle_pre_tool_use(
                        {"tool_name": "Bash", "tool_input": {"command": cmd}},
                        repo_root=ROOT,
                        policy=policy,
                    ),
                    {},
                )

    def test_pre_tool_use_protects_policy_paths_and_allows_normal_paths(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        protected = (
            "TODO.md",
            "todo.md",
            "TOOLCHAIN.toml",
            ".trae/hooks.json",
            ".github/workflows/ci.yml",
            "scripts/verify_governance.py",
            "scripts/build_and_boot_qemu.py",
            "scripts/trae_hook_guard.py",
            "scripts/trae_hook_policy.json",
        )
        for rel in protected:
            with self.subTest(protected=rel):
                res = guard.handle_pre_tool_use(
                    {"tool_name": "Write", "tool_input": {"file_path": rel}},
                    repo_root=ROOT,
                    policy=policy,
                )
                self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

        allowed = (
            "kernel/src/kmain.fmx",
            "docs/ARCHITECTURE.md",
        )
        for rel in allowed:
            with self.subTest(allowed=rel):
                self.assertEqual(
                    guard.handle_pre_tool_use(
                        {"tool_name": "Write", "tool_input": {"file_path": rel}},
                        repo_root=ROOT,
                        policy=policy,
                    ),
                    {},
                )

        self.assertEqual(
            guard.handle_pre_tool_use(
                {"tool_name": "Read", "tool_input": {"file_path": "scripts/verify_governance.py"}},
                repo_root=ROOT,
                policy=policy,
            ),
            {},
        )

    def test_stop_hook_respects_peak_and_off_peak_windows(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        peak = datetime(2026, 12, 21, 10, 0, tzinfo=BJ)
        self.assertEqual(guard.handle_stop(ROOT, now=peak, policy=policy), {})

        off_peak = datetime(2026, 12, 20, 21, 0, tzinfo=BJ)
        blocked = guard.handle_stop(
            ROOT,
            now=off_peak,
            policy=policy,
            git_checker=lambda _r: ["dirty"],
            github_checker=lambda _r: [],
            local_gate_runner=lambda _r: [],
            ci_checker=lambda _r, _b: [],
        )
        self.assertEqual(blocked.get("decision"), "block")

    def test_local_gate_sets_skip_env_and_honors_skip_flag(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        seen_envs: list[dict[str, str] | None] = []

        def fake_run(
            cmd: list[str],
            cwd: Path,
            timeout: int = 60,
            *,
            env: dict[str, str] | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            seen_envs.append(env)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRAE_HOOK_SKIP_LOCAL_GATE", None)
            with mock.patch.object(guard, "_run_cmd", side_effect=fake_run):
                self.assertEqual(guard.run_local_gate(ROOT, policy=policy), [])
        self.assertEqual(len(seen_envs), len(policy.local_gate_commands))
        for env in seen_envs:
            self.assertIsNotNone(env)
            assert env is not None
            self.assertEqual(env.get("TRAE_HOOK_SKIP_LOCAL_GATE"), "1")

        with mock.patch.dict(os.environ, {"TRAE_HOOK_SKIP_LOCAL_GATE": "1"}, clear=False):
            self.assertEqual(guard.run_local_gate(ROOT, policy=policy), [])



class TraeNightRelayRedPrPreemptionTests(unittest.TestCase):
    def _make_failing_pr(
        self,
        number: int,
        *,
        head_ref: str = "fix/demo",
        labels: list[dict[str, str]] | None = None,
        is_draft: bool = False,
        is_cross_repo: bool = False,
        conclusion: str = "FAILURE",
    ) -> dict[str, object]:
        return {
            "number": number,
            "state": "OPEN",
            "isDraft": is_draft,
            "isCrossRepository": is_cross_repo,
            "headRefName": head_ref,
            "title": f"fix: demo PR #{number}",
            "body": f"Closes #{number}",
            "labels": labels if labels is not None else [{"name": "lane:agent-1"}],
            "statusCheckRollup": [
                {
                    "__typename": "CheckRun",
                    "name": "Verify CI",
                    "status": "COMPLETED",
                    "conclusion": conclusion,
                }
            ],
        }

    def test_red_pr_preempts_new_ready_issue_and_picks_oldest(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_CHAIN": "5",
                "FERMIX_HOOK_MAX_PR_RETRIES": "2",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("FERMIX_HOOK_LANE", None)
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: {
                        "number": 200,
                        "state": "OPEN",
                        "labels": [{"name": "lane:agent-1"}],
                        "statusCheckRollup": [],
                    },
                    open_prs_fetcher=lambda _r: [
                        self._make_failing_pr(160, head_ref="fix/pr-160"),
                        self._make_failing_pr(142, head_ref="fix/pr-142"),
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 300, "title": "new issue", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-current",
                )
            self.assertEqual(res.get("decision"), "block")
            relay = res.get("relay") or {}
            self.assertEqual(relay.get("slot_action"), "fix-failing-pr")
            self.assertEqual(relay.get("failing_pr"), 142)
            self.assertEqual(relay.get("head_ref"), "fix/pr-142")
            self.assertEqual(relay.get("attempt"), 1)
            self.assertIn("fix/pr-142", str(res.get("reason")))

    def test_red_pr_preempts_even_when_ready_issues_empty(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("FERMIX_HOOK_LANE", None)
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    open_prs_fetcher=lambda _r: [self._make_failing_pr(142, head_ref="fix/pr-142")],
                    ready_issues_fetcher=lambda _r: [],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-1",
                )
            self.assertEqual(res.get("decision"), "block")
            self.assertEqual((res.get("relay") or {}).get("failing_pr"), 142)

    def test_red_pr_lane_isolation_and_skip_labels(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_LANE": "lane:agent-1",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    open_prs_fetcher=lambda _r: [
                        self._make_failing_pr(
                            140, head_ref="fix/other-lane", labels=[{"name": "lane:agent-2"}]
                        ),
                        self._make_failing_pr(
                            141,
                            head_ref="fix/blocked",
                            labels=[{"name": "lane:agent-1"}, {"name": "status:blocked"}],
                        ),
                        self._make_failing_pr(142, head_ref="fix/draft", is_draft=True),
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 300, "title": "new issue", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-2",
                )
            self.assertEqual(res.get("decision"), "block")
            self.assertEqual((res.get("relay") or {}).get("slot_action"), "next-ready")
            self.assertEqual((res.get("relay") or {}).get("next_issue"), 300)

    def test_red_pr_retry_cap_falls_through_to_next_issue(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_CHAIN": "5",
                "FERMIX_HOOK_MAX_PR_RETRIES": "2",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("FERMIX_HOOK_LANE", None)
                for idx, sha in enumerate(("sha-a", "sha-b"), start=1):
                    def _head_getter(_r: Path, current_sha: str = sha) -> str:
                        return current_sha

                    res = guard.handle_night_relay(
                        ROOT,
                        current_pr_fetcher=lambda _r: None,
                        open_prs_fetcher=lambda _r: [
                            self._make_failing_pr(142, head_ref="fix/pr-142")
                        ],
                        ready_issues_fetcher=lambda _r: [
                            {"number": 301, "title": "fallback issue", "body": "", "labels": []}
                        ],
                        git_clean_checker=lambda _r: True,
                        git_head_getter=_head_getter,
                    )
                    self.assertEqual((res.get("relay") or {}).get("slot_action"), "fix-failing-pr")
                    self.assertEqual((res.get("relay") or {}).get("attempt"), idx)

                # 3rd turn: retry cap reached for PR #142 -> fall through to issue #301
                res3 = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    open_prs_fetcher=lambda _r: [
                        self._make_failing_pr(142, head_ref="fix/pr-142")
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 301, "title": "fallback issue", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-c",
                )
            self.assertEqual((res3.get("relay") or {}).get("slot_action"), "next-ready")
            self.assertEqual((res3.get("relay") or {}).get("next_issue"), 301)

    def test_session_start_includes_red_pr_preemption_step0(self) -> None:
        policy = guard.load_policy(repo_root=ROOT)
        self.assertIn("Step 0 (Red-PR Preemption)", policy.session_start_context)


class TraeAdaptiveCircuitBreakerTests(unittest.TestCase):
    def _make_open_pr(
        self,
        number: int,
        *,
        head_ref: str = "feat/demo",
        labels: list[dict[str, str]] | None = None,
        conclusion: str = "",
        status: str = "IN_PROGRESS",
    ) -> dict[str, object]:
        return {
            "number": number,
            "state": "OPEN",
            "isDraft": False,
            "isCrossRepository": False,
            "headRefName": head_ref,
            "title": f"feat: PR #{number}",
            "body": f"Closes #{number}",
            "labels": labels if labels is not None else [{"name": "lane:agent-1"}],
            "statusCheckRollup": [
                {
                    "__typename": "CheckRun",
                    "name": "Verify CI",
                    "status": status,
                    "conclusion": conclusion,
                }
            ],
        }

    def test_adaptive_auto_chain_continues_past_default_3_when_healthy(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            state_file.write_text(
                json.dumps(
                    {
                        "completed_count": 10,
                        "completed_issues": [],
                        "attempted_issues": {},
                        "attempted_prs": {},
                        "last_head_sha": "sha-prev",
                        "last_relayed_issue": None,
                        "last_relayed_pr": None,
                        "consecutive_no_progress": 0,
                        "consecutive_red_dispatches": 0,
                    }
                ),
                encoding="utf-8",
            )
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_CHAIN": "auto",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("FERMIX_HOOK_LANE", None)
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    open_prs_fetcher=lambda _r: [],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 400, "title": "issue 400", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-new",
                )
            self.assertEqual(res.get("decision"), "block")
            self.assertEqual((res.get("relay") or {}).get("next_issue"), 400)

    def test_wip_backpressure_waits_zero_token_and_proceeds_on_merge(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_INFLIGHT_PRS": "2",
                "FERMIX_HOOK_WAIT_TIMEOUT": "30",
                "FERMIX_HOOK_POLL_INTERVAL": "1",
                "FERMIX_HOOK_LANE": "lane:agent-1",
            }
            polls: list[int] = []

            def fake_pr_by_num(_r: Path, pr_num: int) -> dict[str, object]:
                polls.append(pr_num)
                if len(polls) == 1:
                    return self._make_open_pr(pr_num)
                return {
                    "number": pr_num,
                    "state": "MERGED",
                    "mergeCommit": {"oid": "deadbeef1234"},
                }

            clock = [0.0]

            def fake_sleep(sec: float) -> None:
                clock[0] += sec

            with mock.patch.dict(os.environ, env, clear=False):
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    pr_by_number_fetcher=fake_pr_by_num,
                    open_prs_fetcher=lambda _r: [
                        self._make_open_pr(101, head_ref="feat/pr-101"),
                        self._make_open_pr(102, head_ref="feat/pr-102"),
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 401, "title": "next after merge", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-wip-1",
                    git_fetch_verifier=lambda _r, _sha: True,
                    sleep_fn=fake_sleep,
                    monotonic_fn=lambda: clock[0],
                )
            self.assertEqual(polls, [101, 101])
            self.assertEqual((res.get("relay") or {}).get("slot_action"), "next-ready")
            self.assertEqual((res.get("relay") or {}).get("next_issue"), 401)

    def test_wip_backpressure_preempts_immediately_if_inflight_pr_turns_red(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_INFLIGHT_PRS": "2",
                "FERMIX_HOOK_WAIT_TIMEOUT": "30",
                "FERMIX_HOOK_POLL_INTERVAL": "1",
                "FERMIX_HOOK_LANE": "lane:agent-1",
            }

            def fake_pr_turns_red(_r: Path, pr_num: int) -> dict[str, object]:
                return self._make_open_pr(
                    pr_num,
                    head_ref=f"feat/pr-{pr_num}",
                    status="COMPLETED",
                    conclusion="FAILURE",
                )

            with mock.patch.dict(os.environ, env, clear=False):
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    pr_by_number_fetcher=fake_pr_turns_red,
                    open_prs_fetcher=lambda _r: [
                        self._make_open_pr(101, head_ref="feat/pr-101"),
                        self._make_open_pr(102, head_ref="feat/pr-102"),
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 402, "title": "should wait", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-wip-2",
                    sleep_fn=lambda _s: None,
                    monotonic_fn=lambda: 0.0,
                )
            self.assertEqual((res.get("relay") or {}).get("slot_action"), "fix-failing-pr")
            self.assertEqual((res.get("relay") or {}).get("failing_pr"), 101)

    def test_consecutive_failure_circuit_breaker_trips_and_stops(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            state_file.write_text(
                json.dumps(
                    {
                        "completed_count": 4,
                        "completed_issues": [],
                        "attempted_issues": {},
                        "attempted_prs": {"140": 2, "141": 2},
                        "last_head_sha": "sha-prev",
                        "last_relayed_issue": None,
                        "last_relayed_pr": 141,
                        "consecutive_no_progress": 0,
                        "consecutive_red_dispatches": 4,
                    }
                ),
                encoding="utf-8",
            )
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_CONSECUTIVE_FAILURES": "2",
                "FERMIX_HOOK_MAX_PR_RETRIES": "2",
                "FERMIX_HOOK_LANE": "lane:agent-1",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    open_prs_fetcher=lambda _r: [
                        self._make_open_pr(
                            140, head_ref="fix/140", status="COMPLETED", conclusion="FAILURE"
                        ),
                        self._make_open_pr(
                            141, head_ref="fix/141", status="COMPLETED", conclusion="FAILURE"
                        ),
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 403, "title": "do not burn tokens", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-new",
                )
            self.assertEqual(res, {})

    def test_blocked_pr_does_not_stall_wip_backpressure_and_wait_cap_is_short(self) -> None:
        import tempfile

        self.assertLessEqual(guard.DEFAULT_HOOK_WIP_WAIT_TIMEOUT, 15.0)
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "relay.json"
            env = {
                "FERMIX_NIGHT_RELAY": "1",
                "FERMIX_HOOK_STATE_FILE": str(state_file),
                "FERMIX_HOOK_MAX_INFLIGHT_PRS": "2",
                "FERMIX_HOOK_LANE": "lane:agent-1",
            }
            blocked_pr = self._make_open_pr(170, head_ref="feat/blocked-170")
            blocked_pr["mergeStateStatus"] = "BLOCKED"
            with mock.patch.dict(os.environ, env, clear=False):
                res = guard.handle_night_relay(
                    ROOT,
                    current_pr_fetcher=lambda _r: None,
                    open_prs_fetcher=lambda _r: [
                        blocked_pr,
                        self._make_open_pr(188, head_ref="feat/pr-188"),
                    ],
                    ready_issues_fetcher=lambda _r: [
                        {"number": 404, "title": "must not stall", "body": "", "labels": []}
                    ],
                    git_clean_checker=lambda _r: True,
                    git_head_getter=lambda _r: "sha-wip-blocked",
                )
            self.assertEqual((res.get("relay") or {}).get("slot_action"), "next-ready")
            self.assertEqual((res.get("relay") or {}).get("next_issue"), 404)

if __name__ == "__main__":
    unittest.main()
