"""Plugin registration (settings and commands) and the command implementations.

``register`` is idempotent; the package entry point calls it once when Binary
Ninja loads the plugin. Every command picks its inputs on the UI thread (the
file dialogs must run there), then hands the load/analyze/render/write work to a
cancellable :class:`~binaryninja.BackgroundTaskThread` so the UI never freezes:
the analysis is bounded but a module at the ``max_sites`` cap is enough work to
stall an inline call, so it is kept off the UI thread.
"""

from __future__ import annotations

import functools
import json
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

import binaryninja

from . import bn_adapter as adapter
from .core import analyze_module
from .core.errors import ParseError
from .core.report import markdown_report, plaintext_report, report_to_dict

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "Options", "register"]

TITLE = "Server Identity Pin Gap"
MENU = "Server Identity Pin Gap\\"
SETTINGS_GROUP = "rpc_dcom_server_identity_pin_gap"

_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("rpc_dcom_server_identity_pin_gap.showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report window after an analysis command.",
    }),
    ("rpc_dcom_server_identity_pin_gap.includePinnedSites", {
        "title": "Include pinned and not-applicable sites",
        "type": "boolean",
        "default": False,
        "description": ("List every call site in the report, including correctly pinned sites and sites that are "
                        "not a client binding or unmarshal."),
    }),
)
_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}


@dataclass(frozen=True)
class Options:
    show_report: bool = True
    include_pinned: bool = False

    @classmethod
    def from_settings(cls) -> "Options":
        def read(key: str) -> bool:
            try:
                settings = binaryninja.Settings()
                if not settings.contains(key):
                    return bool(_DEFAULTS[key])
                return bool(settings.get_bool(key))
            except Exception:  # settings backend trouble: fall back to the default
                return bool(_DEFAULTS[key])

        return cls(
            show_report=read("rpc_dcom_server_identity_pin_gap.showReport"),
            include_pinned=read("rpc_dcom_server_identity_pin_gap.includePinnedSites"),
        )


def _register_settings() -> None:
    settings = binaryninja.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except ParseError as exc:
            adapter.log("error", f"{action.__name__}: {exc}")
            adapter.show_message(TITLE, str(exc), error=True)
            return None
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _title_for(bv: Any) -> str:
    name = ""
    try:
        name = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    except Exception:
        name = ""
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    return f"{TITLE}: {leaf}" if leaf else TITLE


class _ReportTask(binaryninja.BackgroundTaskThread):
    """Load, analyze and present one module's pin-gap report off the UI thread.

    The command picks the inputs on the UI thread (dialogs must run there) and
    hands the bounded-but-not-instant work to this cancellable task. ``loader``
    returns the analysis data (it may read a file); ``destination`` names a JSON
    file to write instead of showing a report window.
    """

    def __init__(self, bv: Any, loader: Callable[[], Any], options: Options,
                 *, destination: Optional[str] = None) -> None:
        super().__init__(f"{TITLE}: analyzing", True)
        self.bv = bv
        self._loader = loader
        self.options = options
        self.destination = destination
        self.result: Optional[dict] = None
        self.written: Optional[str] = None

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def _on_progress(self, done: int, total: int) -> None:
        self.progress = f"{TITLE}: analyzing call sites ({done} of {total})"

    def run(self) -> None:
        try:
            self._run()
        except ParseError as exc:
            adapter.log("error", f"{TITLE}: {exc}")
            adapter.show_message(TITLE, str(exc), error=True)
        except Exception:
            adapter.log("error", f"{TITLE} failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)

    def _run(self) -> None:
        self.progress = f"{TITLE}: loading the analysis"
        data = self._loader()
        if self._cancelled():
            adapter.log("warn", f"{TITLE}: cancelled before analysis")
            return
        self.progress = f"{TITLE}: analyzing call sites"
        report = analyze_module(data, should_cancel=self._cancelled, on_progress=self._on_progress)
        if self._cancelled():
            adapter.log("warn", f"{TITLE}: cancelled after analysis")
            return
        summary = (f"{len(report.gaps)} server-identity pin gap(s) in {len(report.rows)} call site(s) "
                   f"of {report.module or 'the module'}")
        adapter.log("info", summary)
        # Log every cap/truncation warning at warn level on every path (report, metadata and export),
        # so a dropped-sites warning is never buried only inside an exported file.
        for warning in report.warnings:
            adapter.log("warn", warning)
        self.result = report_to_dict(report)
        if self.destination is not None:
            self.progress = f"{TITLE}: writing the report"
            text = json.dumps(self.result, indent=2, ensure_ascii=False) + "\n"
            adapter.write_json(self.destination, text)
            self.written = self.destination
            adapter.log("info", f"wrote the pin-gap report ({len(report.gaps)} gaps) to {self.destination}")
            adapter.show_message(TITLE, f"Wrote {len(report.gaps)} server-identity pin gap(s) to {self.destination}.")
        elif self.options.show_report:
            title = _title_for(self.bv)
            self.progress = f"{TITLE}: rendering the report"
            markdown = markdown_report(report, title, include_pinned=self.options.include_pinned)
            if self._cancelled():
                adapter.log("warn", f"{TITLE}: cancelled while rendering the report")
                return
            plaintext = plaintext_report(report, title, include_pinned=self.options.include_pinned)
            if self._cancelled():
                adapter.log("warn", f"{TITLE}: cancelled while rendering the report")
                return
            adapter.show_report(self.bv, title, markdown, plaintext)
        else:
            adapter.show_message(TITLE, summary)


def cmd_analyze_file(bv: Any) -> Optional["_ReportTask"]:
    """Pick an exported module analysis JSON file and report its server-identity pin gaps."""
    path = binaryninja.get_open_filename_input("Exported client module analysis (JSON)", "*.json")
    if not path:
        return None
    source = _decode_path(path)
    task = _ReportTask(bv, lambda: adapter.load_analysis_file(source), Options.from_settings())
    task.start()
    return task


def cmd_analyze_metadata(bv: Any) -> Optional["_ReportTask"]:
    """Report the pin gaps of the analysis data stored in this view's metadata."""
    data = _metadata_or_warn(bv)
    if data is None:
        return None
    task = _ReportTask(bv, lambda: data, Options.from_settings())
    task.start()
    return task


def _metadata_or_warn(bv: Any) -> Optional[Any]:
    """The view's stored analysis data, or None after telling the user none is readable."""
    data = adapter.analysis_from_metadata(bv)
    if data is None:
        adapter.show_message(TITLE, f"This view stores no readable analysis data under {adapter.METADATA_KEY}.",
                             warning=True)
        adapter.log("warn", f"no readable analysis data under {adapter.METADATA_KEY}")
    return data


def cmd_export_metadata(bv: Any) -> Optional["_ReportTask"]:
    """Write the full pin-gap report for the analysis data stored in this view's metadata as JSON."""
    data = _metadata_or_warn(bv)
    if data is None:
        return None
    destination = binaryninja.get_save_filename_input("Write the pin-gap report to", "*.json",
                                                      "server-identity-pin-gaps.json")
    if not destination:
        return None
    task = _ReportTask(bv, lambda: data, Options.from_settings(), destination=_decode_path(destination))
    task.start()
    return task


def cmd_export_json(bv: Any) -> Optional["_ReportTask"]:
    """Pick an analysis JSON file and write the full server-identity pin-gap report as JSON."""
    source = binaryninja.get_open_filename_input("Exported client module analysis (JSON)", "*.json")
    if not source:
        return None
    destination = binaryninja.get_save_filename_input("Write the pin-gap report to", "*.json",
                                                      "server-identity-pin-gaps.json")
    if not destination:
        return None
    src = _decode_path(source)
    task = _ReportTask(bv, lambda: adapter.load_analysis_file(src), Options.from_settings(),
                       destination=_decode_path(destination))
    task.start()
    return task


def _decode_path(value: Any) -> str:
    """Binary Ninja returns a filename as str or bytes; normalize to str."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


#: ``(context, menu path, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Analyze Module for Server-Identity Pin Gaps...",
     "Load an exported client module analysis (JSON) and report its server-identity pin gaps",
     cmd_analyze_file, _valid_view),
    ("view", MENU + "Analyze Server-Identity Pin Gaps from View Metadata",
     "Report server-identity pin gaps for analysis data stored in this view's metadata",
     cmd_analyze_metadata, _valid_view),
    ("view", MENU + "Export Server-Identity Pin Gap Report...",
     "Write the full server-identity pin-gap report for an exported module as JSON",
     cmd_export_json, _valid_view),
    ("view", MENU + "Export Server-Identity Pin Gap Report from View Metadata...",
     "Write the full server-identity pin-gap report for the analysis data stored in this view's metadata as JSON",
     cmd_export_metadata, _valid_view),
)


def _register_commands() -> None:
    for _context, name, description, action, is_valid in COMMANDS:
        binaryninja.PluginCommand.register(name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    _register_commands()
    return True
