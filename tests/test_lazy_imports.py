"""`import marshal_ai` loads modules on first use; nothing else may notice."""

import ast
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import marshal_ai
from marshal_ai.audit import _BUILTIN_KINDS

PACKAGE = Path(marshal_ai.__file__).parent
MODULES = [m.name for m in pkgutil.walk_packages([str(PACKAGE)], "marshal_ai.")]


def fresh(code: str) -> str:
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout


def test_every_public_name_resolves_and_the_two_lists_agree():
    typed = {
        alias.name: node.module.removeprefix("marshal_ai.")
        for node in ast.walk(ast.parse((PACKAGE / "__init__.py").read_text(encoding="utf-8")))
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("marshal_ai.")
        for alias in node.names
    }
    assert typed == marshal_ai._MODULE_OF
    assert set(marshal_ai.__all__) == set(typed)
    assert all(getattr(marshal_ai, name) is not None for name in marshal_ai.__all__)
    assert set(marshal_ai.__all__) <= set(dir(marshal_ai))
    assert not set(typed) & {name.split(".")[1] for name in MODULES}  # a submodule would replace the export
    with pytest.raises(AttributeError):
        marshal_ai.no_such_name


def test_importing_the_package_loads_nothing_else_of_it():
    assert fresh("import sys, marshal_ai; print([m for m in sys.modules if m.startswith('marshal_ai.')])").strip() == "[]"


def test_every_module_imports_on_its_own():
    # Import order used to be fixed by __init__; a cycle must not depend on it.
    code = (
        "import importlib, sys\n"
        "failed = []\n"
        "for name in sys.argv[1:] or " + repr(MODULES) + ":\n"
        "    for loaded in [m for m in sys.modules if m.startswith('marshal_ai')]: del sys.modules[loaded]\n"
        "    try: importlib.import_module(name)\n"
        "    except ImportError as exc:\n"
        "        if (exc.name or '').startswith('marshal_ai'): failed.append((name, str(exc)))\n"
        "print(failed)\n"
    )
    assert fresh(code).strip() == "[]"


def test_every_kind_of_record_is_read_back_without_importing_its_module_first():
    registered = {
        node.args[0].value
        for path in PACKAGE.rglob("*.py")
        if path != PACKAGE / "audit.py"  # what it registers itself is there as soon as a trail can be read
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "register_entry_type"
        and isinstance(node.args[0], ast.Constant)
    }
    assert registered == set(_BUILTIN_KINDS)
    code = (
        "from marshal_ai.audit import _BUILTIN_KINDS, _ENTRY_TYPES, decode_entry\n"
        "for kind in _BUILTIN_KINDS:\n"
        "    try: decode_entry({'kind': kind})\n"
        "    except TypeError: pass\n"  # the class was found; only its fields are missing
        "print(sorted(set(_ENTRY_TYPES) - {'retrieval', 'policy_change'}) == sorted(_BUILTIN_KINDS))\n"
    )
    assert fresh(code).strip() == "True"


def test_the_package_and_its_submodules_are_reachable_as_attributes():
    assert fresh("import marshal_ai; print(marshal_ai.config.load_policies.__name__)").strip() == "load_policies"
