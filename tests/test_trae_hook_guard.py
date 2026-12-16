"""Unit tests for .trae/hooks.json schema and scripts/trae_hook_guard.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import trae_hook_guard as guard  # noqa: E402


class TraeHooksSchemaTests(unittest.TestCase):
    def _assert_valid_trae_v1_schema(self, data: dict[str, Any]) -> None:
        self.assertEqual(data["version"], 1)

        hooks = data["hooks"]
        self.assertIn("SessionStart", hooks)
        self.assertIn("PreToolUse", hooks)
        self.assertIn("Stop", hooks)

        session_entry = hooks["SessionStart"][0]
        self.assertEqual(
            session_entry["hooks"][0]["command"],
            "python3 scripts/trae_hook_guard.py --event SessionStart",
        )
        self.assertEqual(session_entry["hooks"][0]["type"], "command")

        pre_entry = hooks["PreToolUse"][0]
        self.assertEqual(pre_entry["matcher"], ".*")
        self.assertEqual(pre_entry["hooks"][0]["timeout"], 10)
        self.assertEqual(
            pre_entry["hooks"][0]["command"],
            "python3 scripts/trae_hook_guard.py --event PreToolUse",
        )

        stop_entry = hooks["Stop"][0]
        self.assertEqual(stop_entry["loop_limit"], 20)
        self.assertEqual(stop_entry["hooks"][0]["timeout"], 120)
        self.assertEqual(
            stop_entry["hooks"][0]["command"],
            "python3 scripts/trae_hook_guard.py --event Stop",
        )

    def test_hooks_json_matches_official_trae_v1_spec(self) -> None:
        hooks_path = ROOT / ".trae" / "hooks.json"
        if hooks_path.is_file():
            data = json.loads(hooks_path.read_text(encoding="utf-8"))
        else:
            data = guard.build_hooks_config()
        self._assert_valid_trae_v1_schema(data)


class SessionStartTests(unittest.TestCase):
    def test_session_start_injects_fermix_os_redlines(self) -> None:
        output = guard.format_session_start_output()
        hook_out = output["hookSpecificOutput"]
        self.assertEqual(hook_out["hookEventName"], "SessionStart")
        ctx = hook_out["additionalContext"]
        self.assertIn("kernel/src/*.fmx", ctx)
        self.assertIn("build_and_boot_qemu.py", ctx)
        self.assertIn("TOOLCHAIN.toml", ctx)
        self.assertIn("human:architecture", ctx)
        self.assertIn("agent:ready", ctx)
        self.assertIn("lane:agent-N", ctx)
        self.assertIn("status:in-progress", ctx)

    def test_cli_session_start_emits_valid_json(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "trae_hook_guard.py"),
                "--event",
                "SessionStart",
            ],
            input="",
            capture_output=True,
            text=True,
            check=True,
        )
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["hookSpecificOutput"]["hookEventName"], "SessionStart")


class PreToolUseTests(unittest.TestCase):
    def test_blocks_dangerous_shell_commands(self) -> None:
        dangerous = [
            "rm -rf /",
            "rm -rf ~",
            "rm -rf $HOME/projects",
            "git push --force origin feat/x",
            "git push -f origin feat/x",
            "git push --force-with-lease origin feat/x",
            "git push origin main",
            "git push origin HEAD:master",
            "git reset --hard HEAD~1",
            "gh pr merge 12 --squash",
        ]
        for cmd in dangerous:
            verdict = guard.evaluate_pre_tool_use({"tool_input": {"command": cmd}})
            self.assertEqual(verdict["decision"], "block", msg=f"expected block for: {cmd}")
            formatted = guard.format_pre_tool_use_output(verdict)
            self.assertEqual(formatted["hookSpecificOutput"]["hookEventName"], "PreToolUse")
            self.assertEqual(formatted["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_blocks_protected_paths(self) -> None:
        protected = [
            "TODO.md",
            "./todo.md",
            ".trae/hooks.json",
            ".trae/rules/custom.md",
            ".github/workflows/ci.yml",
            "TOOLCHAIN.toml",
            "scripts/verify_governance.py",
            "scripts/build_and_boot_qemu.py",
            "scripts/trae_hook_guard.py",
        ]
        for path in protected:
            verdict = guard.evaluate_pre_tool_use({"tool_input": {"file_path": path}})
            self.assertEqual(verdict["decision"], "block", msg=f"expected block for: {path}")
            formatted = guard.format_pre_tool_use_output(verdict)
            self.assertEqual(formatted["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_allows_safe_commands_and_kernel_paths(self) -> None:
        safe_payloads: list[dict[str, Any]] = [
            {"tool_input": {"command": "python3 scripts/verify_governance.py"}},
            {"tool_input": {"command": "git push -u origin feat/kernel-sched"}},
            {"tool_input": {"file_path": "kernel/src/sched.fmx"}},
            {"tool_input": {"file_path": "tests/test_os_harness.py"}},
            {"tool_input": {"file_path": "docs/TODO.md"}},
        ]
        for payload in safe_payloads:
            verdict = guard.evaluate_pre_tool_use(payload)
            self.assertEqual(verdict["decision"], "allow", msg=f"expected allow for: {payload}")
            self.assertEqual(guard.format_pre_tool_use_output(verdict), {})


class StopHookTests(unittest.TestCase):
    def test_schedule_windows_beijing_time(self) -> None:
        # Monday 2026-12-14 09:30+08:00 -> peak
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T09:30:00+08:00"))[
                "mode"
            ],
            "peak",
        )
        # Monday 2026-12-14 14:15+08:00 -> peak
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T14:15:00+08:00"))[
                "mode"
            ],
            "peak",
        )
        # Monday 2026-12-14 08:45+08:00 -> wrap_up
        wrap_am = guard.get_trae_schedule_window(
            guard.resolve_hook_now("2026-12-14T08:45:00+08:00")
        )
        self.assertEqual(wrap_am["mode"], "wrap_up")
        self.assertEqual(wrap_am["next_peak"], "09:00")
        # Monday 2026-12-14 13:45+08:00 -> wrap_up
        wrap_pm = guard.get_trae_schedule_window(
            guard.resolve_hook_now("2026-12-14T13:45:00+08:00")
        )
        self.assertEqual(wrap_pm["mode"], "wrap_up")
        self.assertEqual(wrap_pm["next_peak"], "14:00")
        # Monday 2026-12-14 12:30+08:00 -> off_peak
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T12:30:00+08:00"))[
                "mode"
            ],
            "off_peak",
        )
        # Monday 2026-12-14 21:00+08:00 -> off_peak
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T21:00:00+08:00"))[
                "mode"
            ],
            "off_peak",
        )
        # Saturday 2026-12-19 10:00+08:00 -> off_peak
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-19T10:00:00+08:00"))[
                "mode"
            ],
            "off_peak",
        )

    def test_peak_always_allows(self) -> None:
        verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] pending item\n",
            now="2026-12-14T10:00:00+08:00",
            git_state={"dirty": True, "unpushed": True},
            gate_result={"ok": False, "summary": "failed"},
        )
        self.assertEqual(verdict["decision"], "allow")
        self.assertEqual(guard.format_stop_output(verdict), {})

    def test_wrap_up_blocks_only_when_dirty_or_unpushed(self) -> None:
        blocked = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] pending item\n",
            now="2026-12-14T08:40:00+08:00",
            git_state={"dirty": True, "unpushed": False},
        )
        self.assertEqual(blocked["decision"], "block")
        self.assertEqual(guard.format_stop_output(blocked)["decision"], "block")

        allowed = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] pending item\n",
            now="2026-12-14T08:40:00+08:00",
            git_state={"dirty": False, "unpushed": False},
        )
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(guard.format_stop_output(allowed), {})

    def test_off_peak_enforces_tasks_gate_and_git_sync(self) -> None:
        off_peak_time = "2026-12-14T22:00:00+08:00"
        # Pending issue task blocks
        v_task = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] wire timer IRQ\n",
            now=off_peak_time,
            source="Issue #42",
            tracker_kind="issue",
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": True},
        )
        self.assertEqual(v_task["decision"], "block")
        self.assertIn("Issue #42", v_task["reason"])

        # PR metadata checkboxes do not block; only progress/tasks headings block
        v_pr_meta = guard.evaluate_stop_hook(
            "## Verification\n- [ ] manual check\n",
            now=off_peak_time,
            source="PR #77",
            tracker_kind="pr",
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": True},
        )
        self.assertEqual(v_pr_meta["decision"], "allow")

        # Failing local gate blocks
        v_gate = guard.evaluate_stop_hook(
            "",
            now=off_peak_time,
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": False, "summary": "unittest 退出码 1"},
        )
        self.assertEqual(v_gate["decision"], "block")
        self.assertIn("unittest", v_gate["reason"])

        # Dirty git state blocks
        v_dirty = guard.evaluate_stop_hook(
            "",
            now=off_peak_time,
            git_state={"dirty": False, "unpushed": True},
            gate_result={"ok": True},
        )
        self.assertEqual(v_dirty["decision"], "block")

        # Clean off-peak allows
        v_ok = guard.evaluate_stop_hook(
            "## Tasks\n- [x] done\n",
            now=off_peak_time,
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": True},
        )
        self.assertEqual(v_ok["decision"], "allow")
        self.assertEqual(guard.format_stop_output(v_ok), {})

    def test_github_api_fallback_parses_pr_and_issue(self) -> None:
        self.assertEqual(
            guard.parse_github_repo_from_remote("https://github.com/fermix-lang/fermix-os.git"),
            ("fermix-lang", "fermix-os"),
        )
        self.assertEqual(
            guard.parse_github_repo_from_remote("git@github.com:fermix-lang/fermix-os.git"),
            ("fermix-lang", "fermix-os"),
        )

        def fake_fetch(url: str, _headers: dict[str, str], _timeout: float) -> Any:
            if "/pulls?" in url:
                return [{"number": 88, "body": "## Tasks\n- [ ] pending pr task\n"}]
            return None

        tracker = guard.fetch_github_tracker_via_api(
            owner="fermix-lang",
            repo="fermix-os",
            branch="feat/demo",
            fetch_json=fake_fetch,
        )
        self.assertIsNotNone(tracker)
        assert tracker is not None
        self.assertEqual(tracker["source"], "PR #88")
        self.assertEqual(tracker["tracker_kind"], "pr")

    def test_cli_stop_peak_exits_cleanly_with_empty_json(self) -> None:
        env = dict(os.environ)
        env["TRAE_HOOK_NOW"] = "2026-12-14T10:30:00+08:00"
        env["TRAE_HOOK_SKIP_LOCAL_GATE"] = "1"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "trae_hook_guard.py"), "--event", "Stop"],
            input="{}",
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        self.assertEqual(json.loads(proc.stdout), {})


    def test_ci_watchman_blocks_failing_ci_and_classifies_rollup(self) -> None:
        failed, pending = guard.classify_ci_rollup(
            [
                {"name": "CI Build", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"name": "Lint", "status": "IN_PROGRESS", "conclusion": ""},
                {"name": "Docs", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ]
        )
        self.assertEqual(failed, ["CI Build"])
        self.assertEqual(pending, ["Lint"])

        verdict = guard.evaluate_stop_hook(
            "- [x] done",
            now="2026-12-16T22:00:00+08:00",
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": True},
            ci_state={"ok": False, "summary": "PR #1 有 1 项 CI 检查失败：CI Build"},
        )
        self.assertEqual(verdict["decision"], "block")
        self.assertIn("CI Build", verdict["reason"])

if __name__ == "__main__":
    unittest.main()
