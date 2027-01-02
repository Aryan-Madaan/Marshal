"""Act on a library when the application imports it, without importing it ourselves."""

from __future__ import annotations

import sys
from importlib.abc import MetaPathFinder
from typing import Any, Callable

_waiting: dict[str, list[Callable[[Any], None]]] = {}


class _Finder(MetaPathFinder):
    def find_spec(self, name: str, path: Any, target: Any = None) -> Any:
        if name not in _waiting:
            return None
        for finder in sys.meta_path[sys.meta_path.index(self) + 1:]:
            find = getattr(finder, "find_spec", None)
            spec = find(name, path, target) if find else None
            if spec is not None:
                break
        else:
            return None
        if spec.loader is not None:
            execute = spec.loader.exec_module

            def exec_module(module: Any) -> None:
                execute(module)
                # A failing callback fails the import: better than a library loaded ungoverned.
                if module.__name__ == name:
                    for callback in _waiting.get(name, ()):
                        callback(module)

            spec.loader.exec_module = exec_module
        return spec


_finder = _Finder()


def when_imported(name: str, callback: Callable[[Any], None]) -> None:
    """Call `callback(module)` now if `name` is imported, and on any later import of it."""
    if _finder not in sys.meta_path:
        sys.meta_path.insert(0, _finder)
    _waiting.setdefault(name, []).append(callback)
    if (module := sys.modules.get(name)) is not None:
        callback(module)


def forget_imports() -> None:
    _waiting.clear()
    if _finder in sys.meta_path:
        sys.meta_path.remove(_finder)
