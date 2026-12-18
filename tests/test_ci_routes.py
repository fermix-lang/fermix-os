"""Unit tests for .github/ci-routes.json and .github/workflows/ci.yml router wiring."""

from __future__ import annotations

import importlib
import json
import re
import subprocess
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / ".github" / "ci-routes.json"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
ROUTER_ACTION_RE = re.compile(
    r"^fermix-lang/\.github/\.github/actions/ci-route@(?:[0-9a-f]{40}|[0-9a-f]{64})$"
)
EXPECTED_JOB_NAMES = {
    "route": "CI Manifest Route",
    "governance-and-harness": "Governance, Lint & Harness Tests",
    "qemu-boot": "Build & Boot Kernel in QEMU (x86_64)",
    "uefi-iso-boot": "Build & Boot UEFI Live ISO in QEMU OVMF (x86_64)",
}


def _load_yaml_unique_keys(path: Path) -> dict[Any, Any]:
    try:
        yaml_mod: Any = importlib.import_module("yaml")
    except ImportError:  # pragma: no cover - optional fallback for stdlib-only environments
        raise unittest.SkipTest("PyYAML is not installed") from None

    class UniqueKeySafeLoader(yaml_mod.SafeLoader):  # type: ignore[misc]
        pass

    def _construct_mapping(
        loader: Any,
        node: Any,
        deep: bool = False,
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ValueError(f"Duplicate YAML key {key!r} at line {key_node.start_mark.line}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeySafeLoader.add_constructor(
        yaml_mod.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping,
    )
    data = yaml_mod.load(path.read_text(encoding="utf-8"), Loader=UniqueKeySafeLoader)
    if not isinstance(data, dict):
        raise ValueError(f"{path} did not parse to a YAML mapping")
    return data


def _tracked_top_level_paths() -> set[str]:
    proc = subprocess.run(
        ["git", "ls-tree", "--name-only", "HEAD"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _is_concrete_path(pattern: str) -> bool:
    return not any(ch in pattern for ch in "*?[")


class TestCiRoutesManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_schema_and_required_fields(self) -> None:
        self.assertEqual(self.manifest.get("schema"), "fermix-ci-routes-v1")
        always_full_events = set(self.manifest.get("always_full_events", []))
        self.assertTrue({"push", "merge_group", "workflow_dispatch"}.issubset(always_full_events))

        always_full_paths = set(self.manifest.get("always_full_paths", []))
        self.assertIn(".github/ci-routes.json", always_full_paths)
        self.assertIn(".github/workflows/ci.yml", always_full_paths)

        lanes = self.manifest.get("lanes")
        self.assertIsInstance(lanes, dict)
        assert isinstance(lanes, dict)
        self.assertTrue(lanes["governance"].get("always_run"))
        self.assertIn("qemu_boot", lanes)
        self.assertIn("uefi_iso_boot", lanes)

    def test_known_top_level_paths_match_repo(self) -> None:
        manifest_paths = self.manifest.get("known_top_level_paths", [])
        self.assertEqual(len(manifest_paths), len(set(manifest_paths)))
        tracked = _tracked_top_level_paths()
        self.assertEqual(set(manifest_paths), tracked)

    def test_concrete_referenced_paths_exist(self) -> None:
        candidates: list[str] = list(self.manifest.get("always_full_paths", []))
        lanes: dict[str, dict[str, Any]] = self.manifest["lanes"]
        for lane_cfg in lanes.values():
            candidates.extend(lane_cfg.get("patterns", []))
        for raw_path in candidates:
            if _is_concrete_path(raw_path):
                self.assertTrue(
                    (REPO_ROOT / raw_path).exists(),
                    f"Concrete path in .github/ci-routes.json does not exist: {raw_path}",
                )


class TestCiWorkflowWiring(unittest.TestCase):
    def test_workflow_unique_keys_and_router_wiring(self) -> None:
        doc = _load_yaml_unique_keys(CI_WORKFLOW_PATH)
        triggers = doc.get("on")
        if triggers is None:
            # PyYAML 1.1 parses bare `on:` as boolean True.
            triggers = doc.get(True)
        self.assertIsInstance(triggers, dict)
        assert isinstance(triggers, dict)
        self.assertNotIn("merge_group", triggers)

        jobs: dict[str, dict[str, Any]] = doc["jobs"]
        for job_id, display_name in EXPECTED_JOB_NAMES.items():
            self.assertIn(job_id, jobs)
            self.assertEqual(jobs[job_id].get("name"), display_name)
            self.assertNotIn("if", jobs[job_id], f"Job {job_id!r} must not use job-level if:")

        route_job = jobs["route"]
        self.assertEqual(route_job.get("runs-on"), "ubuntu-latest")
        self.assertEqual(route_job.get("timeout-minutes"), 5)
        route_steps: list[dict[str, Any]] = route_job["steps"]
        checkout_step = route_steps[0]
        self.assertTrue(str(checkout_step.get("uses", "")).startswith("actions/checkout@"))
        checkout_with = checkout_step.get("with", {})
        self.assertEqual(checkout_with.get("fetch-depth"), 0)
        self.assertIs(checkout_with.get("persist-credentials"), False)

        router_uses = [str(step.get("uses", "")) for step in route_steps]
        self.assertTrue(
            any(ROUTER_ACTION_RE.match(u) for u in router_uses),
            f"No pinned ci-route SHA in {router_uses!r}",
        )

        outputs = route_job.get("outputs", {})
        self.assertIn("mode", outputs)
        self.assertIn("reason", outputs)
        self.assertIn("lanes_json", outputs)

        for job_id, lane_key in (("qemu-boot", "qemu_boot"), ("uefi-iso-boot", "uefi_iso_boot")):
            job = jobs[job_id]
            self.assertIn("route", job.get("needs", []))
            self.assertIn("governance-and-harness", job.get("needs", []))
            step_ifs = [str(step.get("if", "")) for step in job["steps"]]
            expected_expr = f"fromJSON(needs.route.outputs.lanes_json).{lane_key} == true"
            self.assertTrue(
                any(expr == expected_expr for expr in step_ifs),
                f"Job {job_id!r} missing step-level gating expression {expected_expr!r}",
            )


if __name__ == "__main__":
    unittest.main()
