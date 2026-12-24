"""Unit tests for .github/ci-routes.json and .github/workflows/ci.yml router wiring."""

from __future__ import annotations

import fnmatch
import importlib
import json
import re
import subprocess
import unittest
from functools import cache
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


def _normalize_repo_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _match_pattern(path: str, pattern: str) -> bool:
    p_parts = tuple(_normalize_repo_path(path).split("/"))
    g_parts = tuple(_normalize_repo_path(pattern).split("/"))

    @cache
    def _match(p_idx: int, g_idx: int) -> bool:
        if g_idx == len(g_parts):
            return p_idx == len(p_parts)
        token = g_parts[g_idx]
        if token == "**":
            return _match(p_idx, g_idx + 1) or (
                p_idx < len(p_parts) and _match(p_idx + 1, g_idx)
            )
        if p_idx == len(p_parts):
            return False
        return fnmatch.fnmatchcase(p_parts[p_idx], token) and _match(p_idx + 1, g_idx + 1)

    return _match(0, 0)


def _evaluate_org_ci_route_contract(
    manifest: dict[str, Any],
    *,
    event: str,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Mirror of `fermix-lang/.github/.github/actions/ci-route` fail-closed contract."""
    lanes_cfg: dict[str, dict[str, Any]] = manifest["lanes"]
    all_true = {lane: True for lane in lanes_cfg}
    always_full_events = set(manifest.get("always_full_events", []))
    always_full_paths = list(manifest.get("always_full_paths", []))
    known_top = set(manifest.get("known_top_level_paths", []))
    docs_events = set(manifest.get("docs_only_routable_events", []))
    docs_patterns = list(manifest.get("docs_only_patterns", []))
    is_docs_candidate = bool(event and event in docs_events and docs_patterns)

    if not event or (event in always_full_events and not is_docs_candidate):
        return {"mode": "full", "lanes": all_true}

    changed = [_normalize_repo_path(f) for f in (files or []) if _normalize_repo_path(f)]
    if not changed:
        return {"mode": "full", "lanes": all_true}

    for path in changed:
        if any(_match_pattern(path, pat) for pat in always_full_paths):
            return {"mode": "full", "lanes": all_true}

    if known_top:
        for path in changed:
            if path.split("/", 1)[0] not in known_top:
                return {"mode": "full", "lanes": all_true}

    if is_docs_candidate:
        non_doc = next(
            (p for p in changed if not any(_match_pattern(p, pat) for pat in docs_patterns)),
            None,
        )
        if non_doc is None:
            return {
                "mode": "merge-group-docs-only",
                "lanes": {
                    k: bool(cfg.get("always_run", False)) or bool(cfg.get("always", False))
                    for k, cfg in lanes_cfg.items()
                },
            }
        if event in always_full_events:
            return {"mode": "full", "lanes": all_true}

    return {
        "mode": "pr-routed",
        "lanes": {
            k: (
                True
                if bool(cfg.get("always_run", False)) or bool(cfg.get("always", False))
                else any(
                    _match_pattern(p, pat) for p in changed for pat in cfg.get("patterns", [])
                )
            )
            for k, cfg in lanes_cfg.items()
        },
    }


class TestCiRoutesManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_schema_and_required_fields(self) -> None:
        self.assertEqual(self.manifest.get("schema"), "fermix-ci-routes-v1")
        always_full_events = set(self.manifest.get("always_full_events", []))
        self.assertTrue({"push", "merge_group", "workflow_dispatch"}.issubset(always_full_events))
        self.assertEqual(
            self.manifest.get("docs_only_routable_events"),
            ["pull_request", "merge_group"],
        )
        self.assertTrue(self.manifest.get("docs_only_patterns"))

        always_full_paths = set(self.manifest.get("always_full_paths", []))
        self.assertIn(".github/ci-routes.json", always_full_paths)
        self.assertIn(".github/workflows/ci.yml", always_full_paths)

        lanes = self.manifest.get("lanes")
        self.assertIsInstance(lanes, dict)
        assert isinstance(lanes, dict)
        self.assertTrue(lanes["governance"].get("always_run"))
        self.assertIn("qemu_boot", lanes)
        self.assertIn("uefi_iso_boot", lanes)

    def test_docs_only_pr_fast_path_and_fail_closed_routing(self) -> None:
        docs_res = _evaluate_org_ci_route_contract(
            self.manifest,
            event="pull_request",
            files=["README.md", "docs/design.md", "CITATION.cff"],
        )
        self.assertEqual(docs_res["mode"], "merge-group-docs-only")
        self.assertEqual(
            docs_res["lanes"],
            {
                "governance": True,
                "qemu_boot": False,
                "uefi_iso_boot": False,
            },
        )

        merge_docs_res = _evaluate_org_ci_route_contract(
            self.manifest,
            event="merge_group",
            files=["README.md", "docs/design.md"],
        )
        self.assertEqual(merge_docs_res["mode"], "merge-group-docs-only")
        self.assertEqual(
            merge_docs_res["lanes"],
            {
                "governance": True,
                "qemu_boot": False,
                "uefi_iso_boot": False,
            },
        )

        kernel_res = _evaluate_org_ci_route_contract(
            self.manifest,
            event="pull_request",
            files=["kernel/src/main.fmx"],
        )
        self.assertEqual(kernel_res["mode"], "pr-routed")
        self.assertEqual(
            kernel_res["lanes"],
            {
                "governance": True,
                "qemu_boot": True,
                "uefi_iso_boot": True,
            },
        )

        for full_path in (
            ".github/ci-routes.json",
            ".github/workflows/ci.yml",
            "TOOLCHAIN.toml",
        ):
            full_res = _evaluate_org_ci_route_contract(
                self.manifest,
                event="pull_request",
                files=[full_path],
            )
            self.assertEqual(full_res["mode"], "full", full_path)
            self.assertTrue(all(full_res["lanes"].values()), full_path)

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
