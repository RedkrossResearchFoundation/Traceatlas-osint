"""Inert ``tkinter`` stand-in for headless planning runs.

Many supplied intelligence modules define a Tk panel class at import time but
expose pure planning helpers that the worker calls without building a window.
Servers, containers and minimal Python builds often ship without Tk, which made
those modules impossible to import at all. ``install()`` registers a stand-in
only when the real ``tkinter`` cannot be imported, so desktop panels keep the
real toolkit and pinned module bytes stay unchanged.

The stand-in never draws anything: constructing a widget or opening a dialog
raises ``RuntimeError`` so a headless run cannot pretend a panel was shown.
"""
from __future__ import annotations

import sys
import types

SUBMODULES = ("ttk", "filedialog", "messagebox", "scrolledtext", "simpledialog",
              "font", "constants")


class HeadlessTkUnavailable(RuntimeError):
    pass


class _Placeholder:
    """Base for every toolkit class; usable in class statements only."""

    def __init__(self, *args, **kwargs):
        raise HeadlessTkUnavailable("Tk is not installed; this panel needs a desktop Python with tkinter")


def _refuse(*args, **kwargs):
    raise HeadlessTkUnavailable("Tk is not installed; dialogs are unavailable in headless runs")


class _StubModule(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        if name.isupper():
            # Constants such as END, BOTH, W, NSEW.
            value = name.lower()
        elif name[:1].isupper():
            value = type(name, (_Placeholder,), {"__module__": self.__name__})
        else:
            value = _refuse
        setattr(self, name, value)
        return value


def tk_available() -> bool:
    module = sys.modules.get("tkinter")
    if module is not None:
        return not getattr(module, "__traceatlas_headless__", False)
    try:
        import tkinter  # noqa: F401
    except ImportError:
        return False
    return True


def install() -> bool:
    """Register the stand-in if real Tk is missing. Returns True if installed."""
    if tk_available():
        return False
    root = _StubModule("tkinter")
    root.__traceatlas_headless__ = True
    root.__path__ = []
    root.TclError = type("TclError", (Exception,), {})
    sys.modules["tkinter"] = root
    for name in SUBMODULES:
        child = _StubModule("tkinter." + name)
        child.__traceatlas_headless__ = True
        setattr(root, name, child)
        sys.modules["tkinter." + name] = child
    return True
