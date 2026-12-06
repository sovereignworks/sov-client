import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sov_client.step_runner as step_runner
from sov_client.cli import main
from sov_client.step_runner import load_pack
PACK_IDS = ("product.analyst", "ux.designer", "architect", "delivery.lead")
PACK_NEEDLES = {"product.analyst": ("EARS", "living"), "ux.designer": ("HTML5", "2%"), "architect": ("vendor neutrality", "Gate B"), "delivery.lead": ("500000 tokens", "one PR")}
SHA_A = "a" * 40
SHA_B = "b" * 40
FORBIDDEN_SANDBOX = ("oracle_rebaseline", "scope_relaxation", "modify_releasability_checklist", "production_deploy")
class PoTestCase(unittest.TestCase):
    def tmp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        return Path(handle.name)
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        self.assertIsInstance(code, int)
        return code, json.loads(out.getvalue())
    def run_po(self, *argv):
        return self.run_cli(["po", *argv])
    def write(self, path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path
    def write_json(self, path, data):
        return self.write(path, json.dumps(data, indent=2, sort_keys=True) + "\n")
    def init_dir(self, root):
        code, data = self.run_po("init", "--project", "Demo", "--dir", str(root))
        self.assertEqual(code, 0)
        self.assertIs(data["ok"], True)
        return data
class TestRolePacks(PoTestCase):
    def test_load_pack_contracts(self):
        for step_id in PACK_IDS:
            with self.subTest(step_id=step_id):
                pack = load_pack(step_id, pack_root=None)
                again = load_pack(step_id, pack_root=None)
                self.assertIs(pack["propose_only"], True)
                policy = pack["policy"]
                self.assertIsNotNone(policy)
                self.assertEqual(policy["default_effect"], "deny")
                self.assertIn("workflow_change", policy["mark_only_categories"])
                self.assertIn("hold_lift", policy["mark_only_categories"])
                self.assertIn("execute_shell", policy["forbidden_action_types"])
                self.assertIn("modify_workflow", policy["forbidden_action_types"])
                runbook = pack["runbook"]
                self.assertIsInstance(runbook, str)
                self.assertIn("Response contract", runbook)
                for needle in PACK_NEEDLES[step_id]: self.assertIn(needle, runbook)
                self.assertLessEqual(pack["runbook_bytes"], 8192)
                digest = pack["pack_digest"]
                self.assertIsInstance(digest, str)
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertEqual(digest, again["pack_digest"])
                version = pack["pack_version"]
                self.assertIsInstance(version, str)
                self.assertNotEqual(version.strip(), "")
    def test_cli_packs(self):
        code, data = self.run_po("packs", "--json")
        self.assertEqual(code, 0)
        self.assertIs(data["ok"], True)
        packs = data["packs"]
        self.assertEqual(len(packs), 4)
        self.assertEqual({item["step_id"] for item in packs}, set(PACK_IDS))
        for item in packs:
            with self.subTest(step_id=item["step_id"]):
                pack = load_pack(item["step_id"])
                self.assertIs(item["propose_only"], True)
                self.assertRegex(item["pack_digest"], r"^[0-9a-f]{64}$")
                self.assertIsInstance(item["pack_version"], str)
                self.assertNotEqual(item["pack_version"].strip(), "")
                self.assertEqual(item["pack_digest"], pack["pack_digest"])
                self.assertEqual(item["pack_version"], pack["pack_version"])
    def test_pack_digest_binds_runbook_contents(self):
        tmp_packs = self.tmp() / "packs"
        pkg_dir = Path(step_runner.__file__).resolve().parent
        bases = (Path.cwd(), pkg_dir.parent, pkg_dir, *pkg_dir.parents)
        source = next((base / "packs" / "product.analyst" for base in bases if (base / "packs" / "product.analyst").is_dir()), pkg_dir.parent / "packs" / "product.analyst")
        shutil.copytree(source, tmp_packs / "product.analyst")
        before = load_pack('product.analyst', pack_root=tmp_packs)['pack_digest']
        runbook = tmp_packs / 'product.analyst' / 'runbook.md'
        self.write(runbook, runbook.read_text(encoding="utf-8") + "\nDigest binding probe.\n")
        after = load_pack('product.analyst', pack_root=tmp_packs)['pack_digest']
        self.assertNotEqual(before, after)
class TestInitAndSpec(PoTestCase):
    def test_init_creates_files(self):
        root = self.tmp()
        self.init_dir(root)
        for name in ("constitution.md", "spec.md", "plan.md", "tasks.md", "po_state.json"):
            with self.subTest(name=name): self.assertTrue((root / name).is_file())
    def test_init_refuses_overwrite_without_force(self):
        root = self.tmp()
        self.init_dir(root)
        code, data = self.run_po("init", "--project", "Demo", "--dir", str(root))
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["reason"], "already_initialized")
        code, data = self.run_po("init", "--project", "Demo", "--dir", str(root), "--force")
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
    def test_init_rejects_escaping_symlink(self):
        root, outside = self.tmp(), self.tmp()
        target = outside / "evil.md"
        target.write_bytes(b"keep-original")
        (root / "spec.md").symlink_to(target)
        code, data = self.run_po("init", "--project", "Demo", "--dir", str(root))
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["reason"], "path_escapes_root")
        self.assertEqual(target.read_bytes(), b"keep-original")
    def test_spec_validate_passes_on_fresh_init(self):
        root = self.tmp()
        self.init_dir(root)
        code, data = self.run_po("spec", "validate", "--spec-dir", str(root))
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
    def test_spec_validate_missing_file_isolation(self):
        root = self.tmp()
        self.init_dir(root)
        saved = {name: (root / name).read_bytes() for name in ("constitution.md", "spec.md", "plan.md", "tasks.md")}
        for name, content in saved.items():
            with self.subTest(missing=name):
                try:
                    (root / name).unlink()
                    code, data = self.run_po("spec", "validate", "--spec-dir", str(root))
                    self.assertEqual(code, 1); self.assertIs(data["ok"], False)
                    missing = data.get("missing_files") or data.get("missing_paths")
                    self.assertEqual(missing, [name])
                finally:
                    (root / name).write_bytes(content)
        code, data = self.run_po("spec", "validate", "--spec-dir", str(root))
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
    def test_spec_validate_fails_without_ears_statement(self):
        root = self.tmp()
        self.init_dir(root)
        self.write(root / "spec.md", "# Specification\n\nNo requirement.\n")
        code, data = self.run_po("spec", "validate", "--spec-dir", str(root))
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
class TestGate(PoTestCase):
    def approve(self, root, approval, extra=None):
        argv = ["gate", "approve", "--gate", "A", "--repo", "sovereignworks/test-repo", "--head-sha", SHA_A, "--repo-root", str(root), "--actor", "Mark", "--quote", "Approved in chat", "--out", str(approval), "spec.md", "plan.md"]
        return self.run_po(*(argv + list(extra or [])))
    def verify(self, root, approval, extra=None, head_sha=SHA_A):
        argv = ["gate", "verify", "--gate", "A", "--repo", "sovereignworks/test-repo", "--head-sha", head_sha, "--repo-root", str(root), "--approval-file", str(approval)]
        return self.run_po(*(argv + list(extra or [])))
    def setup_gate(self, extra=None):
        root = self.tmp()
        self.init_dir(root)
        approval = root / "gate_a.json"
        code, data = self.approve(root, approval, extra)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True); self.assertTrue(approval.is_file())
        return root, approval
    def test_gate_approve_and_verify_unchanged(self):
        root, approval = self.setup_gate()
        code, data = self.verify(root, approval)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        self.assertIs(data["gate_reopened"], False); self.assertIs(data["reapproval_required"], False)
    def test_living_spec_edit_does_not_reopen_gate(self):
        root, approval = self.setup_gate()
        edited = root / "spec.md"
        self.write(edited, edited.read_text(encoding="utf-8") + "\nLiving note.\n")
        code, data = self.verify(root, approval)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True); self.assertEqual(data["reason"], "living_spec_updated")
        self.assertIs(data["gate_reopened"], False); self.assertIs(data["reapproval_required"], False)
        self.assertIn("spec.md", data["what_changed"]["changed_paths"])
    def test_architecture_change_requires_reapproval(self):
        root, approval = self.setup_gate()
        code, data = self.verify(root, approval, ["--arch-change", "new_database"])
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["reason"], "architecture_change_requires_reapproval")
        self.assertIs(data["gate_reopened"], True); self.assertIs(data["reapproval_required"], True)
    def test_unknown_architecture_change_rejected(self):
        root, approval = self.setup_gate()
        code, data = self.verify(root, approval, ["--arch-change", "ui_color"])
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["reason"], "invalid_architecture_change")
    def test_verify_rejects_out_of_root_symlink_with_same_bytes(self):
        root, approval = self.setup_gate()
        outside = self.tmp()
        original = (root / "spec.md").read_bytes()
        target = outside / "spec_copy.md"
        target.write_bytes(original)
        (root / "spec.md").unlink()
        (root / "spec.md").symlink_to(target)
        code, data = self.verify(root, approval)
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["reason"], "path_escapes_root")
    def test_head_sha_mismatch_fails_closed(self):
        root, approval = self.setup_gate()
        code, data = self.verify(root, approval, head_sha=SHA_B)
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
    def test_simulated_owner_sandbox_enforcement(self):
        root = self.tmp()
        self.init_dir(root)
        approval = root / "gate_a.json"
        sandbox = ["--authority", "simulated_owner_sandbox"]
        code, data = self.approve(root, approval, sandbox)
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
        code, data = self.approve(root, approval, sandbox + ["--sandbox", "--action", "gate_approve"])
        self.assertEqual(code, 0); self.assertIs(data["ok"], True); self.assertTrue(approval.is_file())
        code, data = self.verify(root, approval, ["--sandbox", "--action", "gate_approve"])
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        actions = FORBIDDEN_SANDBOX + ("Production_Deploy",)
        for index, action in enumerate(actions):
            with self.subTest(action=action, phase="approve"):
                denied = root / f"denied_{index}.json"
                code, data = self.approve(root, denied, sandbox + ["--sandbox", "--action", action])
                self.assertEqual(code, 1); self.assertIs(data["ok"], False)
                self.assertEqual(data["reason"], "simulated_owner_action_forbidden"); self.assertFalse(denied.exists())
            with self.subTest(action=action, phase="verify"):
                code, data = self.verify(root, approval, ["--sandbox", "--action", action])
                self.assertEqual(code, 1); self.assertIs(data["ok"], False)
                self.assertEqual(data["reason"], "simulated_owner_action_forbidden")
class TestOracle(PoTestCase):
    def setup_oracle_files(self, root):
        self.write(root / "journey.txt", "user completes checkout\n")
        self.write(root / "contract.txt", "response schema v1\n")
        self.write(root / "visual.txt", "checkout screenshot\n")
        self.write(root / "config.txt", "visual threshold 0.02\n")
    def lock(self, root, out, extra=None):
        argv = ["oracle", "lock", "--repo-root", str(root), "--head-sha", SHA_A, "--approved-by", "Mark", "--journey", "journey.txt", "--contract", "contract.txt", "--visual", "visual.txt", "--config", "config.txt", "--out", str(out)]
        return self.run_po(*(argv + list(extra or [])))
    def verify_oracle(self, root, out):
        return self.run_po("oracle", "verify", "--repo-root", str(root), "--lock-file", str(out))
    def test_oracle_lock_and_verify(self):
        root = self.tmp()
        self.setup_oracle_files(root)
        out = root / "oracle_lock.json"
        code, data = self.lock(root, out)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True); self.assertTrue(out.is_file())
        code, data = self.verify_oracle(root, out)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        edited = root / "journey.txt"
        self.write(edited, "changed journey\n")
        code, data = self.verify_oracle(root, out)
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
    def test_oracle_lock_rejects_snapshot_updates(self):
        root = self.tmp()
        self.setup_oracle_files(root)
        originals = {name: (root / name).read_text(encoding="utf-8") for name in ("journey.txt", "config.txt")}
        tokens = ("--update-snapshots", "--updateSnapshot", "-u")
        for index, name in enumerate(originals):
            for offset, token in enumerate(tokens):
                with self.subTest(file=name, token=token):
                    try:
                        self.write(root / name, f"jest {token}\n")
                        out = root / f"bad_lock_{index}_{offset}.json"
                        code, data = self.lock(root, out)
                        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
                        self.assertIn("snapshot", data["reason"]); self.assertFalse(out.exists())
                    finally:
                        self.write(root / name, originals[name])
    def test_oracle_lock_rejects_excess_pixel_ratio(self):
        root = self.tmp()
        self.setup_oracle_files(root)
        out = root / "oracle_lock.json"
        code, data = self.lock(root, out, ["--max-diff-pixel-ratio", "0.04"])
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertFalse(out.exists())
    def test_oracle_verify_detects_each_layer_drift(self):
        root = self.tmp()
        self.setup_oracle_files(root)
        out = root / "oracle_lock.json"
        code, data = self.lock(root, out)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        for name in ("journey.txt", "contract.txt", "visual.txt"):
            with self.subTest(layer=name):
                path = root / name
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b"drift\n")
                    code, data = self.verify_oracle(root, out)
                    self.assertEqual(code, 1); self.assertIs(data["ok"], False)
                finally:
                    path.write_bytes(original)
        code, data = self.verify_oracle(root, out)
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
class TestPrCheck(PoTestCase):
    def check_pr(self, data):
        root = self.tmp()
        pr_file = self.write_json(root / "pr.json", data)
        return self.run_po("pr", "check", "--pr-file", str(pr_file))
    def test_impl_only_pr_passes(self):
        code, data = self.check_pr({"changed_paths": ["src/app.py"], "oracle_paths": ["tests/test_app.py"], "author_family": "openai", "reviewer_family": "openai"})
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
    def test_mixed_pr_without_cross_family_approval_fails(self):
        base = {"changed_paths": ["src/app.py", "tests/test_app.py"], "oracle_paths": ["tests/test_app.py"], "author_family": "openai", "reviewer_family": "meta"}
        code, data = self.check_pr(base)
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
        code, data = self.check_pr(dict(base, cross_family_approved=True, reviewer_family="openai"))
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
        code, data = self.check_pr(dict(base, cross_family_approved="false"))
        self.assertEqual(code, 1); self.assertIs(data["ok"], False)
    def test_mixed_pr_with_distinct_family_approval_passes(self):
        code, data = self.check_pr({"changed_paths": ["src/app.py", "tests/test_app.py"], "oracle_paths": ["tests/test_app.py"], "author_family": "openai", "reviewer_family": "meta", "cross_family_approved": True})
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
    def test_pr_alias_unknown_and_omitted_oracle_rejected(self):
        mixed = {"changed_paths": ["src/app.py", "tests/test_app.py"], "oracle_paths": ["tests/test_app.py"], "cross_family_approved": True}
        cases = (dict(mixed, author_family="OpenAI", reviewer_family="GPT"), dict(mixed, author_family="family-a", reviewer_family="family-b"), {"changed_paths": ["src/app.py", "e2e/checkout.journey.ts"], "author_family": "openai", "reviewer_family": "meta"})
        for case in cases:
            with self.subTest(case=str(sorted(case.items()))):
                code, data = self.check_pr(case)
                self.assertEqual(code, 1); self.assertIs(data["ok"], False)
class TestCanaryAndStatus(PoTestCase):
    def canary_state(self, **overrides):
        state = {"status": "running", "interview_rounds": 1, "elapsed_s": 60, "tokens_used": 1000, "attempts_per_story": {"story-1": 1}, "no_progress_cycles": 0}
        state.update(overrides)
        return state
    def eval_canary(self, state):
        root = self.tmp()
        state_file = self.write_json(root / "canary_state.json", state)
        code, data = self.run_po("canary", "eval", "--state-file", str(state_file))
        return code, data, state_file
    def test_canary_within_caps_runs(self):
        code, data, _ = self.eval_canary(self.canary_state())
        self.assertEqual(code, 0); self.assertIs(data["ok"], True); self.assertEqual(data["status"], "running")
    def test_canary_caps_and_self_dealing_blocked(self):
        cases = (({"interview_rounds": 9}, ("interview_rounds", "interview")), ({"elapsed_s": 7201}, ("elapsed_s", "elapsed")), ({"tokens_used": 500001}, ("tokens_used", "token")), ({"attempts_per_story": {"s1": 4}}, ("attempts_per_story", "attempt")), ({"no_progress_cycles": 3}, ("no_progress_cycles", "no_progress", "progress")), ({"checklist_modified_by_simulated_owner": True}, ("self_dealing", "modified", "checklist")), ({"oracle_modified_by_simulated_owner": True}, ("self_dealing", "modified", "oracle")))
        for overrides, needles in cases:
            with self.subTest(overrides=str(overrides)):
                code, data, _ = self.eval_canary(self.canary_state(**overrides))
                self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["status"], "blocked")
                reason = data["reason"]
                self.assertNotEqual(reason.strip(), ""); self.assertTrue(any(needle in reason for needle in needles))
                if overrides.get("checklist_modified_by_simulated_owner") is True:
                    self.assertTrue(data['reason'] in ('checklist_modified_by_simulated_owner', 'simulated_owner_self_dealing_blocked'))
                if overrides.get("oracle_modified_by_simulated_owner") is True:
                    self.assertTrue(data['reason'] in ('oracle_modified_by_simulated_owner', 'simulated_owner_self_dealing_blocked'))
    def test_canary_stop_updates_state_and_blocks_eval(self):
        code, data, state_file = self.eval_canary(self.canary_state())
        self.assertEqual(code, 0)
        code, data = self.run_po("canary", "stop", "--state-file", str(state_file), "--reason", "operator_stop", "--actor", "mark")
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        saved = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertIs(saved["stopped"], True); self.assertEqual(saved["status"], "blocked"); self.assertIs(saved["preserve_evidence"], True)
        code, data = self.run_po("canary", "eval", "--state-file", str(state_file))
        self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["status"], "blocked")
        self.assertTrue(data['reason'] in ('canary_blocked', 'canary_stopped'))
    def test_malformed_json_fails_closed(self):
        root = self.tmp()
        bad = self.write(root / "bad.json", "{not json\n")
        for argv in (["canary", "eval", "--state-file", str(bad)], ["pr", "check", "--pr-file", str(bad)]):
            with self.subTest(command=argv[0]):
                code, data = self.run_po(*argv)
                self.assertEqual(code, 1); self.assertIs(data["ok"], False); self.assertEqual(data["reason"], "invalid_json_file")
    def test_status_reports_all_artifacts_and_packs(self):
        root = self.tmp()
        self.init_dir(root)
        gate = TestGate(methodName="test_gate_approve_and_verify_unchanged")
        code, data = gate.approve(root, root / "gate_a.json")
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        oracle = TestOracle(methodName="test_oracle_lock_and_verify")
        oracle.setup_oracle_files(root)
        code, data = oracle.lock(root, root / "oracle_lock.json")
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        self.write_json(root / "canary_state.json", self.canary_state())
        code, data = self.run_po("status", "--dir", str(root))
        self.assertEqual(code, 0); self.assertIs(data["ok"], True)
        self.assertIs(data["spec_valid"], True); self.assertIs(data["gate_a"], True)
        self.assertIs(data["oracle_lock"], True); self.assertIs(data["canary_state"], True)
        self.assertEqual(len(data["packs"]), 4)
        self.assertEqual({item["step_id"] for item in data["packs"]}, set(PACK_IDS))
if __name__ == "__main__":
    unittest.main()
