"""Self-contained CI quality & capability-budget gate reading sov_budget.toml."""

from __future__ import annotations

import ast
import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any

RECURSIVE_SKIP = frozenset({".git", "__pycache__", ".mypy_cache", ".ruff_cache"})
ROOT_SKIP = frozenset({".venv", "venv", "node_modules", "build", "dist", "scripts"})


def _owned_stmt_count(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    total = 0
    stack: list[ast.AST] = list(func.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            total += 1
            continue
        if isinstance(node, ast.stmt):
            total += 1
        stack.extend(ast.iter_child_nodes(node))
    return total


def _docstring_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
        ):
            val = node.body[0].value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                ids.add(id(val))
    return ids


def _analyze(path: Path, rel: str, max_blob: int) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=rel)
    nbnc = sum(1 for ln in text.splitlines() if (s := ln.strip()) and not s.startswith("#"))
    doc_ids = _docstring_ids(tree)
    line_counts: dict[int, int] = {}
    funcs: list[tuple[str, int, int]] = []
    blobs: list[tuple[int, int]] = []
    stmts = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            stmts += 1
            ln = getattr(node, "lineno", 0)
            if ln:
                line_counts[ln] = line_counts.get(ln, 0) + 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.append((node.name, _owned_stmt_count(node), int(node.lineno)))
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in doc_ids
            and node.value.count("\n") >= max_blob
        ):
            blobs.append((int(getattr(node, "lineno", 0)), node.value.count("\n") + 1))
    multi = sorted(ln for ln, c in line_counts.items() if c > 1)
    return {"nbnc": nbnc, "stmts": stmts, "funcs": funcs, "blobs": blobs, "multi": multi}


def check_repo(root: Path) -> dict[str, Any]:
    bp = root / "sov_budget.toml"
    if not bp.is_file():
        return {"ok": False, "violations": ["missing_sov_budget_toml"]}
    cfg = tomllib.loads(bp.read_text(encoding="utf-8"))
    caps = cfg.get("capabilities") or []
    stmt_cap = int(cfg.get("base_statements", 600)) + len(caps) * int(
        cfg.get("per_capability_statements", 220)
    )
    max_file = int(cfg.get("max_file_statements", 260))
    max_func = int(cfg.get("max_func_statements", 65))
    max_blob = int(cfg.get("max_inline_blob_lines", 35))
    max_tfile = int(cfg.get("max_test_file_lines", 500))
    max_tlines = int(cfg.get("max_test_lines", 5000))
    file_ovr = {str(k): int(v) for k, v in (cfg.get("file_statement_overrides") or {}).items()}
    func_ovr = {str(k): int(v) for k, v in (cfg.get("func_statement_overrides") or {}).items()}
    forbid_multi = bool(cfg.get("forbid_multi_stmt_lines", True))

    src_stmts, test_lines = 0, 0
    violations: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        at_root = cur == root
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in RECURSIVE_SKIP or (at_root and (d in ROOT_SKIP or d.endswith(".egg-info"))):
                continue
            if (cur / d).is_symlink():
                violations.append(f"symlinked_dir_forbidden: {(cur / d).relative_to(root)}")
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = cur / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                violations.append(f"symlinked_source_forbidden: {rel}")
                continue
            info = _analyze(full, rel, max_blob)
            if forbid_multi and info["multi"]:
                violations.append(f"multi_stmt_line_forbidden: {rel} lines {info['multi'][:5]}")
            if rel.startswith("tests/"):
                test_lines += info["nbnc"]
                if info["nbnc"] > max_tfile:
                    violations.append(
                        f"test_file_cap_exceeded: {rel} ({info['nbnc']} > {max_tfile})"
                    )
                continue
            src_stmts += info["stmts"]
            fcap = file_ovr.get(rel, max_file)
            if info["stmts"] > fcap:
                violations.append(f"file_stmt_cap_exceeded: {rel} ({info['stmts']} > {fcap})")
            for fname, fcnt, fln in info["funcs"]:
                cap = func_ovr.get(f"{rel}:{fname}", max_func)
                if fcnt > cap:
                    violations.append(
                        f"func_stmt_cap_exceeded: {rel}:{fname}:{fln} ({fcnt} > {cap})"
                    )
            for bln, bspan in info["blobs"]:
                violations.append(f"inline_blob_exceeded: {rel}:{bln} ({bspan} > {max_blob})")

    if cfg.get("mode", "capability_budget") == "capability_budget" and src_stmts > stmt_cap:
        violations.append(f"capability_budget_exceeded: {src_stmts} > {stmt_cap}")
    if max_tlines > 0 and test_lines > max_tlines:
        violations.append(f"test_cap_exceeded: {test_lines} > {max_tlines}")
    return {
        "ok": not violations,
        "src_statements": src_stmts,
        "statement_cap": stmt_cap,
        "test_lines": test_lines,
        "violations": violations,
    }


def main() -> int:
    rep = check_repo(Path(__file__).resolve().parent.parent)
    print(json.dumps(rep, indent=2))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
