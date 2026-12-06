from __future__ import annotations

import argparse, hashlib, json, math, os, re, tempfile
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath

from sov_client.redaction import redact_obj
from sov_client.step_runner import load_pack

try:
    from sov_qa import po_gates as _PO_GATES
except ImportError:
    _PO_GATES = None

PO_ROLE_PACKS = ("product.analyst", "ux.designer", "architect", "delivery.lead")
ARCHITECTURE_CHANGE_CLASSES = frozenset({"new_database", "new_external_service", "new_cost_class"})
SANDBOX_FORBIDDEN_ACTIONS = frozenset({
    "oracle_rebaseline", "scope_relaxation", "modify_releasability_checklist", "production_deploy",
})
_CAPS = dict(max_interview_rounds=8, max_elapsed_s=7200, max_tokens=500000,
             max_attempts_per_story=3, max_no_progress_cycles=2)
_FILES = {
    "spec.md": "# Specification\n\nWhen a user submits a valid request, the system shall confirm receipt.\n",
    "plan.md": "# Plan\n\nDescribe the architecture, dependencies, and delivery sequence.\n",
    "tasks.md": "# Tasks\n\n- [ ] Confirm the first user journey.\n",
    "po_state.json": "{}\n",
}
_SPEC_FILES = ("constitution.md", "spec.md", "plan.md", "tasks.md")
_FAMILY_ALIASES = {
    "openai": "openai", "gpt": "openai", "codex": "openai",
    "anthropic": "anthropic", "claude": "anthropic",
    "google": "google", "gemini": "google", "agy": "google",
    "meta": "meta", "llama": "meta", "muse": "meta", "xai": "xai", "grok": "xai",
}
_SHA = re.compile(r"[0-9a-fA-F]{40}")
_SNAPSHOT_UPDATE = re.compile(
    r"--update-snapshots\b|--updateSnapshot\b|(?:^|[\s\"'`])-u(?=[\s\"'`,;\]\}]|$)"
    r"|\bupdateSnapshots?\b[\"'`]?\s*\]?\s*[:=]"
    r"(?!\s*([\"'`]?)(?:none|false)\1[^\S\r\n]*(?:[,;}\]\r\n]|\Z))",
    re.IGNORECASE,
)


class _Invalid(ValueError):
    pass


def _path(root, name):
    name = os.fspath(name)
    path, windows = Path(name), PureWindowsPath(name)
    if (not name or "\0" in name or path == Path(".") or path.is_absolute() or windows.anchor
            or ".." in path.parts or ".." in windows.parts):
        raise _Invalid("path_escapes_root")
    root = Path(root).resolve()
    target = root / path
    try:
        if not target.resolve().is_relative_to(root):
            raise _Invalid("path_escapes_root")
    except (OSError, RuntimeError) as exc:
        raise _Invalid("path_escapes_root") from exc
    return target


def _read(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError
        return data
    except (OSError, ValueError) as exc:
        raise _Invalid("invalid_json_file") from exc


def _write(path, content):
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _save(path, data):
    _write(path, json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n")


def _constitution_template(project):
    return (
        f"# {project} constitution\n\n"
        "The product map and Spec Kit are living documents. Mark's sign-off in chat "
        "sets direction. The system records the commit SHA and artifact fingerprint.\n"
        "A new database, external service, or cost class requires reapproval.\n"
        "Keep test or oracle changes separate from implementation unless independently "
        "reviewed by an AI from a different model family.\n"
    )


def _validate_spec_kit_dir(spec_dir):
    paths = {name: _path(spec_dir, name) for name in _SPEC_FILES}
    missing = [name for name, path in paths.items() if not path.is_file()]
    if missing:
        return dict(ok=False, missing_paths=missing)
    spec = paths["spec.md"].read_text(encoding="utf-8")
    tasks = paths["tasks.md"].read_text(encoding="utf-8")
    ears = re.search(r"\bTHE SYSTEM SHALL[ \t]+\S", spec, re.IGNORECASE)
    task = re.search(r"^[ \t]*-[ \t]+\S", tasks, re.MULTILINE)
    return dict(ok=bool(ears and task), missing_paths=[])


def _sha(value):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise _Invalid("invalid_head_sha")
    return value.lower()


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _fingerprint(files):
    return _hash(json.dumps(files, sort_keys=True, separators=(",", ":")).encode())


def _entries(root, paths):
    return [{"path": name, "sha256": _hash(_path(root, name).read_bytes())}
            for name in sorted(set(paths))]


def _diff(root, files):
    changed, missing = [], []
    for entry in files:
        name = entry["path"]
        path = _path(root, name)
        if not path.is_file():
            missing.append(name)
        elif _hash(path.read_bytes()) != entry["sha256"]:
            changed.append(name)
    return dict(changed_paths=sorted(changed), missing_paths=sorted(missing))


def _expires(value):
    if value is None:
        return
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None or timestamp.utcoffset().total_seconds() != 0:
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise _Invalid("invalid_expires_at") from exc
    if timestamp <= datetime.now(UTC):
        raise _Invalid("approval_expired")


def _authority(authority, sandbox, actor, quote, action):
    act = action.strip().casefold() if isinstance(action, str) else ""
    if authority == "simulated_owner_sandbox":
        if sandbox is not True:
            raise _Invalid("sandbox_required_for_simulated_owner")
        if act != "gate_approve":
            raise _Invalid("simulated_owner_action_forbidden")
    elif authority != "human_owner":
        raise _Invalid("invalid_authority")
    if not actor.strip() or not quote.strip():
        raise _Invalid("missing_signoff")


def _build_gate_approval(*, gate, repo, head_sha, repo_root, rel_paths, actor, quote,
                         authority, sandbox, action, expires_at):
    _authority(authority, sandbox, actor, quote, action)
    _expires(expires_at)
    if _PO_GATES is not None:
        for name in rel_paths:
            _path(repo_root, name)
        return dict(ok=True, **_PO_GATES.build_gate_approval(
            gate=gate, repo=repo, head_sha=head_sha, repo_root=repo_root, rel_paths=rel_paths,
            actor=actor, quote=quote, authority=authority, sandbox=sandbox, action=action,
            expires_at=expires_at,
        ))
    files = _entries(repo_root, rel_paths)
    return dict(ok=True, gate=gate, repo=repo, head_sha=head_sha, actor=actor, quote=quote,
                authority=authority, sandbox=sandbox, action=action, expires_at=expires_at,
                files=files, manifest_sha256=_fingerprint(files))


def _verify_gate_approval(approval, *, gate, repo, head_sha, repo_root, sandbox,
                          action, architecture_changes):
    if any(change not in ARCHITECTURE_CHANGE_CLASSES for change in architecture_changes):
        raise _Invalid("invalid_architecture_change")
    _authority(approval["authority"], sandbox, approval["actor"], approval["quote"], action)
    if approval.get("head_sha") != head_sha:
        raise _Invalid("head_sha_mismatch")
    files = approval["files"]
    try:
        for entry in files:
            _path(repo_root, entry["path"])
    except _Invalid as exc:
        return dict(ok=False, reason=str(exc), gate_reopened=True, reapproval_required=True)
    if _PO_GATES is not None:
        return _PO_GATES.verify_gate_approval(
            approval, expected_gate=gate, expected_repo=repo, expected_head_sha=head_sha,
            repo_root=repo_root, sandbox=sandbox, action=action,
            architecture_changes=architecture_changes,
        )
    if not files or approval.get("manifest_sha256") != _fingerprint(files):
        raise _Invalid("invalid_approval_fingerprint")
    if (approval.get("gate") != gate or approval.get("repo") != repo
            or approval.get("action") != action):
        raise _Invalid("approval_context_mismatch")
    _expires(approval.get("expires_at"))
    changes = _diff(repo_root, files)
    reopened = bool(architecture_changes)
    reason = "architecture_change_requires_reapproval" if reopened else (
        "living_spec_updated" if any(changes.values()) else "verified"
    )
    return dict(ok=not reopened, reason=reason, gate_reopened=reopened,
                reapproval_required=reopened, what_changed=changes)


def _oracle_policy(root, names, ratio):
    if isinstance(ratio, bool) or not isinstance(ratio, (float, int)) or not 0 <= ratio <= 0.02:
        raise _Invalid("invalid_max_diff_pixel_ratio")
    for name in names:
        content = _path(root, name).read_text(encoding="utf-8", errors="replace")
        if _SNAPSHOT_UPDATE.search(content):
            raise _Invalid("snapshot_updates_forbidden")


def _lock_oracle_bundle(*, repo_root, head_sha, approved_by, journeys, contracts,
                        visuals, configs, max_diff_pixel_ratio):
    if not journeys:
        raise _Invalid("journeys_required")
    if not approved_by.strip():
        raise _Invalid("missing_signoff")
    paths = [*journeys, *contracts, *visuals, *configs]
    _oracle_policy(repo_root, paths, max_diff_pixel_ratio)
    if _PO_GATES is not None:
        return dict(ok=True, **_PO_GATES.lock_oracle_bundle(
            repo_root, journey_paths=journeys, contract_paths=contracts, visual_paths=visuals,
            config_paths=configs, max_diff_pixel_ratio=max_diff_pixel_ratio,
            approved_by=approved_by, head_sha=head_sha,
        ))
    files = _entries(repo_root, paths)
    return dict(ok=True, head_sha=head_sha, approved_by=approved_by,
                journey_paths=journeys, contract_paths=contracts, visual_paths=visuals,
                config_paths=configs, max_diff_pixel_ratio=max_diff_pixel_ratio,
                files=files, manifest_sha256=_fingerprint(files))


def _verify_oracle_bundle(lock, *, repo_root):
    ratio = lock.get("max_diff_pixel_ratio")
    _oracle_policy(repo_root, (), ratio)
    files = lock["files"]
    names = [entry["path"] for entry in files]
    for name in names:
        _path(repo_root, name)
    if _PO_GATES is not None:
        result = _PO_GATES.verify_oracle_bundle(repo_root, lock)
    else:
        _sha(lock["head_sha"])
        if (not files or lock.get("manifest_sha256") != _fingerprint(files)
                or not lock["approved_by"].strip()):
            raise _Invalid("invalid_oracle_lock")
        changes = _diff(repo_root, files)
        ok = not any(changes.values())
        result = dict(ok=ok, reason="verified" if ok else "oracle_bundle_changed", **changes)
    if result.get("ok"):
        _oracle_policy(repo_root, names, ratio)
    return result


def _check_pr_oracle_separation(pr):
    changed_paths = pr.get("changed_paths", pr.get("changed_files", []))
    oracle_paths = pr.get("oracle_paths", [])
    for paths in (changed_paths, oracle_paths):
        if not isinstance(paths, list) or any(not isinstance(name, str) for name in paths):
            raise _Invalid("invalid_pr_paths")
        for name in paths:
            _path(".", name)
    if "oracle_paths" not in pr:
        oracle_paths, implementation_paths = [], []
        for name in changed_paths:
            relative = PureWindowsPath(name.lower())
            is_test = (
                set(relative.parts) & {
                    "test", "tests", "__tests__", "oracle", "oracles", "snapshots",
                    "__snapshots__", "e2e", "playwright", "cypress", "fixtures", "spec",
                    "specs", "mockups",
                }
                or relative.name.startswith(("test_", "playwright.config", "jest.config", "vitest.config"))
                or relative.stem.endswith(("_test", ".test", ".spec"))
                or "journey" in relative.name
                or relative.suffix in {".test", ".spec", ".snap"}
            )
            if is_test:
                oracle_paths.append(name)
            elif relative.suffix not in {".md", ".rst", ".txt"}:
                implementation_paths.append(name)
        oracle_paths = sorted(set(oracle_paths))
        changed_paths = sorted(set(oracle_paths + implementation_paths))
    author, reviewer = (
        _FAMILY_ALIASES.get(value.strip().lower()) if isinstance(value, str) else None
        for value in (pr.get("author_family"), pr.get("reviewer_family"))
    )
    approved = pr.get("cross_family_approved") is True
    changed, oracles = set(changed_paths), set(oracle_paths)
    if changed & oracles and changed - oracles:
        if not (approved and author and reviewer and author != reviewer):
            return dict(ok=False, reason="cross_family_review_required")
    if _PO_GATES is not None:
        return _PO_GATES.check_pr_oracle_separation(
            changed_paths, oracle_paths, author_family=author or "",
            reviewer_family=reviewer, cross_family_approved=approved,
        )
    return dict(ok=True, reason="verified")


def _evaluate_canary_state(state):
    if _PO_GATES is not None:
        if isinstance(state.get("attempts_per_story"), dict) and "max_story_attempts" not in state and all(isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 for value in state["attempts_per_story"].values()):
            state = dict(state, max_story_attempts=max(state["attempts_per_story"].values(), default=0))
        return _PO_GATES.evaluate_canary_state(state)
    counters = dict(max_interview_rounds="interview_rounds", max_elapsed_s="elapsed_s",
                    max_tokens="tokens_used", max_attempts_per_story="attempts_per_story",
                    max_no_progress_cycles="no_progress_cycles")
    blocked = dict(ok=False, status="blocked", preserve_evidence=True)
    for reason in ("checklist_modified_by_simulated_owner", "oracle_modified_by_simulated_owner"):
        if state.get(reason):
            return dict(blocked, reason=reason)
    status = state.get("status", "running")
    if state.get("stopped") or status == "blocked":
        return dict(blocked, reason="canary_blocked")
    for cap, counter in counters.items():
        value = state.get(counter, state.get("tokens", 0) if counter == "tokens_used" else 0)
        values = value.values() if counter == "attempts_per_story" and isinstance(value, dict) else [value]
        for count in values:
            if type(count) not in (int, float) or count < 0 or (
                isinstance(count, float) and not math.isfinite(count)
            ):
                return dict(blocked, reason="invalid_canary_counter")
            if count > _CAPS[cap]:
                return dict(blocked, reason=cap)
    if state.get("owner_accepted") is True or status == "releasable":
        build = state.get("build_sha")
        if (state.get("owner_accepted") is True and state.get("frozen_checklist_passed") is True
                and isinstance(build, str) and _SHA.fullmatch(build)
                and build == state.get("accepted_build_sha") and state.get("oracle_verified") is True):
            return dict(ok=True, status="releasable", preserve_evidence=True)
        return dict(blocked, reason="releasability_check_failed")
    return dict(ok=True, status=status, preserve_evidence=True)


def _stop_canary(state, *, reason, actor):
    stopped = dict(state)
    if _PO_GATES is not None:
        stopped.update(_PO_GATES.stop_canary(stopped.copy(), reason=reason, actor=actor))
    else:
        stopped.update(stop_reason=reason, stopped_by=actor)
    return dict(stopped, stopped=True, status="blocked", preserve_evidence=True)


def _packs(pack_root):
    packs = []
    for step_id in PO_ROLE_PACKS:
        pack = load_pack(step_id, pack_root=pack_root)
        fields = ("capability_tier", "propose_only", "pack_digest", "pack_version")
        packs.append(dict(step_id=step_id, **{
            key: pack[key] if isinstance(pack, dict) else getattr(pack, key) for key in fields
        }))
    return packs


def _spec(root):
    missing = [name for name in _SPEC_FILES if not _path(root, name).is_file()]
    return dict(getattr(_PO_GATES, "validate_spec_kit_dir", _validate_spec_kit_dir)(root), missing_files=missing)


def _dispatch(args):
    command = args._po_command
    if command == "init":
        root = Path(args.dir)
        names = ("constitution.md", *_FILES)
        targets = {name: _path(root, name) for name in names}
        if not args.force and any(path.exists() or path.is_symlink() for path in targets.values()):
            raise _Invalid("already_initialized")
        template = getattr(_PO_GATES, "constitution_template", _constitution_template)
        root.mkdir(parents=True, exist_ok=True)
        for name, content in dict(_FILES, **{"constitution.md": template(args.project)}).items():
            _write(targets[name], content)
        return dict(ok=True, files=list(names))
    if command == "packs":
        return dict(ok=True, packs=_packs(pack_root=args.pack_root))
    if command == "spec validate":
        return _spec(root=args.spec_dir)
    if command == "status":
        files = dict(gate_a="gate_a.json", gate_b="gate_b.json",
                     oracle_lock="oracle_lock.json", canary_state="canary_state.json")
        return dict(ok=True, spec_valid=_spec(root=args.dir)["ok"], packs=_packs(pack_root=args.pack_root),
                    **{key: _path(args.dir, name).is_file() for key, name in files.items()})
    if command == "gate verify":
        return _verify_gate_approval(
            _read(args.approval_file), gate=args.gate, repo=args.repo, head_sha=_sha(args.head_sha),
            repo_root=args.repo_root, sandbox=args.sandbox, action=args.action,
            architecture_changes=args.architecture_changes,
        )
    if command == "oracle verify":
        return _verify_oracle_bundle(_read(args.lock_file), repo_root=args.repo_root)
    if command == "pr check":
        return _check_pr_oracle_separation(pr=_read(args.pr_file))
    if command == "canary eval":
        return _evaluate_canary_state(state=_read(args.state_file))
    if command == "canary stop":
        stopped = _stop_canary(state=_read(args.state_file), reason=args.reason, actor=args.actor)
        _save(args.state_file, stopped)
        return dict(ok=True, state=stopped)
    if command == "gate approve":
        result = _build_gate_approval(
            gate=args.gate, repo=args.repo, head_sha=_sha(args.head_sha), repo_root=args.repo_root,
            rel_paths=args.paths, actor=args.actor, quote=args.quote, authority=args.authority,
            sandbox=args.sandbox, action=args.action, expires_at=args.expires_at,
        )
    elif command == "oracle lock":
        result = _lock_oracle_bundle(
            repo_root=args.repo_root, head_sha=_sha(args.head_sha), approved_by=args.approved_by,
            journeys=args.journeys, contracts=args.contracts, visuals=args.visuals,
            configs=args.configs, max_diff_pixel_ratio=args.max_diff_pixel_ratio,
        )
    else:
        raise _Invalid("unknown_po_command")
    if args.out is not None and result.get("ok", True):
        _save(args.out, result)
    return result


def run_po_command(args: argparse.Namespace) -> int:
    try:
        result = _dispatch(args)
        output = json.dumps(redact_obj(result), indent=2, sort_keys=True)
    except Exception as exc:
        reason = "missing_file" if isinstance(exc, FileNotFoundError) else "invalid_po_input"
        result = dict(ok=False, reason=str(exc) if isinstance(exc, _Invalid) else reason)
        output = json.dumps(redact_obj(result), indent=2, sort_keys=True)
    print(output)
    return 0 if result.get("ok", True) is True else 1


def add_po_args(sub: argparse._SubParsersAction) -> None:
    commands = sub.add_parser("po", help="Vision-to-MVP product pipeline").add_subparsers(required=True)

    def leaf(parent, name, *required, group=""):
        parser = parent.add_parser(name)
        parser.set_defaults(_po_command=f"{group} {name}".strip(), func=run_po_command)
        parser.add_argument("--json", action="store_true")
        for option in required:
            parser.add_argument(f"--{option}", required=True)
        return parser

    def branch(name):
        return commands.add_parser(name).add_subparsers(required=True)

    init = leaf(commands, "init", "project")
    init.add_argument("--dir", default=".")
    init.add_argument("--force", action="store_true")
    leaf(commands, "packs").add_argument("--pack-root")
    leaf(commands, "status", "dir").add_argument("--pack-root")
    leaf(branch("spec"), "validate", "spec-dir", group="spec")
    gates = branch("gate")
    approve = leaf(gates, "approve", "repo", "head-sha", "repo-root", "actor", "quote", group="gate")
    verify = leaf(gates, "verify", "repo", "head-sha", "repo-root", "approval-file", group="gate")
    for parser in (approve, verify):
        parser.add_argument("--gate", choices=("A", "B"), required=True)
        parser.add_argument("--sandbox", action="store_true")
        parser.add_argument("--action", default="gate_approve")
    approve.add_argument("--authority", choices=("human_owner", "simulated_owner_sandbox"),
                         default="human_owner")
    approve.add_argument("--expires-at")
    approve.add_argument("--out")
    approve.add_argument("paths", nargs="+")
    verify.add_argument("--arch-change", dest="architecture_changes", action="append", default=[])
    oracles = branch("oracle")
    lock = leaf(oracles, "lock", "repo-root", "head-sha", "approved-by", group="oracle")
    for layer in ("journey", "contract", "visual", "config"):
        lock.add_argument(f"--{layer}", dest=f"{layer}s", action="append", default=[],
                          required=layer == "journey")
    lock.add_argument("--max-diff-pixel-ratio", type=float, default=0.02)
    lock.add_argument("--out")
    leaf(oracles, "verify", "repo-root", "lock-file", group="oracle")
    leaf(branch("pr"), "check", "pr-file", group="pr")
    canaries = branch("canary")
    leaf(canaries, "eval", "state-file", group="canary")
    stop = leaf(canaries, "stop", "state-file", group="canary")
    stop.add_argument("--reason", default="operator_stop")
    stop.add_argument("--actor", default="mark")
