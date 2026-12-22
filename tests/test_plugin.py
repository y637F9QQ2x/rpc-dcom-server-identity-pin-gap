"""Tests for the plugin commands and option reading (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja

from rpc_dcom_server_identity_pin_gap import plugin

GAP = {
    "module": "appxdeploymentclient.dll",
    "sites": [{"site": "0x1200", "callee": "RpcBindingFromStringBinding", "function": "DeployPackage",
               "set_auth_info": False, "authn_level": "RPC_C_AUTHN_LEVEL_NONE",
               "privileged_sink": "NdrClientCall", "reaches_privileged": True}],
}


def _write(tmp_path, data):
    path = tmp_path / "mod.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_analyze_file_shows_report(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GAP))
    task = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert task.finished and task.result["gap_sites"] == [0]
    assert any("pin gap" in text for _lvl, text, _log in binaryninja.LOG)


def test_analyze_file_cancelled_returns_none():
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None


def test_analyze_file_runs_in_a_cancellable_background_task(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GAP))
    task = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert isinstance(task, binaryninja.BackgroundTaskThread) and task.can_cancel is True


def test_analyze_file_bad_json_is_handled(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    binaryninja.queue_response("open", str(path))
    task = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert task is not None and task.result is None
    assert any(level == "error" for level, _text, _log in binaryninja.LOG)


def test_analyze_metadata(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, GAP)
    task = plugin.cmd_analyze_metadata(bv)
    assert task.result["gap_sites"] == [0]


def test_analyze_metadata_missing():
    assert plugin.cmd_analyze_metadata(binaryninja.BinaryView()) is None
    assert any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_export_json_writes_file(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GAP))
    out = tmp_path / "report.json"
    binaryninja.queue_response("save", str(out))
    task = plugin.cmd_export_json(binaryninja.BinaryView())
    assert task.written == str(out)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["gap_sites"] == [0]


def test_export_json_logs_report_warnings(tmp_path, monkeypatch):
    from rpc_dcom_server_identity_pin_gap.core.model import Report

    warned = Report(module="m", rows=(), warnings=("input lists at least 70000 sites; only the first 65536 "
                                                   "were analyzed",), truncated=True, sites_seen=70000)
    monkeypatch.setattr(plugin, "analyze_module", lambda data, **_hooks: warned)
    binaryninja.queue_response("open", _write(tmp_path, {"sites": []}))
    out = tmp_path / "trunc.json"
    binaryninja.queue_response("save", str(out))
    task = plugin.cmd_export_json(binaryninja.BinaryView())
    assert task.written == str(out)
    # The dropped-sites warning is logged at warn level on the export path, not only in the file.
    assert any(level == "warn" and "at least" in text for level, text, _log in binaryninja.LOG)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["truncated"] is True and any("at least" in w for w in written["warnings"])


def test_export_json_cancel_source():
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_export_json_cancel_destination(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, GAP))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_report_shows_markdown_in_ui(tmp_path):
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView("target.dll")
    binaryninja.queue_response("open", _write(tmp_path, GAP))
    plugin.cmd_analyze_file(bv)
    assert bv.reports and "RpcBindingFromStringBinding" in bv.reports[0][1]
    assert bv.reports[0][0] == "Server Identity Pin Gap: target.dll"


def test_report_without_show_setting_uses_message(tmp_path):
    plugin.register()
    binaryninja.Settings().set_bool("rpc_dcom_server_identity_pin_gap.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, GAP))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert binaryninja.MESSAGES  # a summary message box, not a report window


def test_report_task_honors_cancellation():
    task = plugin._ReportTask(binaryninja.BinaryView(), lambda: {"sites": []}, plugin.Options())
    task.cancel()
    task.start()
    assert task.result is None
    assert any(level == "warn" and "cancelled" in text for level, text, _log in binaryninja.LOG)


def test_options_from_settings_defaults():
    options = plugin.Options.from_settings()
    assert options == plugin.Options(show_report=True, include_pinned=False)


def test_options_from_settings_reads_values():
    plugin.register()
    settings = binaryninja.Settings()
    settings.set_bool("rpc_dcom_server_identity_pin_gap.includePinnedSites", True)
    options = plugin.Options.from_settings()
    assert options.include_pinned


def test_options_from_settings_survives_backend_failure():
    binaryninja.Settings.fail_reads = True
    plugin.register()
    assert plugin.Options.from_settings() == plugin.Options()


def test_title_for_handles_missing_file():
    class Broken:
        @property
        def file(self):
            raise RuntimeError("no file")

    assert plugin._title_for(Broken()) == "Server Identity Pin Gap"
    assert plugin._title_for(binaryninja.BinaryView("a/b/c.bin")) == "Server Identity Pin Gap: c.bin"


def test_report_task_cancel_during_analysis_stops_without_result():
    sites = [{"callee": "RpcBindingFromStringBinding", "set_auth_info": False} for _ in range(1000)]
    task = plugin._ReportTask(binaryninja.BinaryView(), lambda: {"sites": sites}, plugin.Options())
    calls = []

    def progress(done, total):
        calls.append((done, total))
        if done >= 256:
            task.cancel()  # the user presses Cancel while the core loop runs

    task._on_progress = progress
    task.start()
    assert task.result is None
    assert calls and calls[-1][0] == 256
    assert any(level == "warn" and "cancelled" in text for level, text, _log in binaryninja.LOG)


def test_report_task_updates_progress_text_during_analysis():
    sites = [{"callee": "RpcBindingFromStringBinding", "set_auth_info": False} for _ in range(3)]
    task = plugin._ReportTask(binaryninja.BinaryView(), lambda: {"sites": sites}, plugin.Options(show_report=False))
    texts = []
    original = task._on_progress

    def spy(done, total):
        original(done, total)
        texts.append(task.progress)

    task._on_progress = spy
    task.start()
    assert task.result is not None
    assert "(3 of 3)" in texts[-1]


def test_report_task_cancel_while_rendering_shows_no_report(tmp_path, monkeypatch):
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView("target.dll")
    task = plugin._ReportTask(bv, lambda: GAP, plugin.Options())
    real_markdown = plugin.markdown_report

    def markdown_then_cancel(*args, **kwargs):
        text = real_markdown(*args, **kwargs)
        task.cancel()
        return text

    monkeypatch.setattr(plugin, "markdown_report", markdown_then_cancel)
    task.start()
    assert not bv.reports
    assert any(level == "warn" and "cancelled while rendering" in text for level, text, _log in binaryninja.LOG)


def test_analyze_metadata_missing_says_no_readable_data():
    assert plugin.cmd_analyze_metadata(binaryninja.BinaryView()) is None
    assert any(level == "warn" and "no readable analysis data" in text for level, text, _log in binaryninja.LOG)


def test_analyze_metadata_corrupt_is_reported_as_unreadable():
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, "{not json")
    assert plugin.cmd_analyze_metadata(bv) is None
    warns = [text for level, text, _log in binaryninja.LOG if level == "warn"]
    assert any("present but unreadable" in text for text in warns)
    assert any("no readable analysis data" in text for text in warns)


def test_export_metadata_writes_file(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, GAP)
    out = tmp_path / "meta-report.json"
    binaryninja.queue_response("save", str(out))
    task = plugin.cmd_export_metadata(bv)
    assert task is not None and task.written == str(out)
    assert json.loads(out.read_text(encoding="utf-8"))["gap_sites"] == [0]


def test_export_metadata_without_data_asks_for_no_destination():
    assert plugin.cmd_export_metadata(binaryninja.BinaryView()) is None
    assert not [prompt for prompt in binaryninja.PROMPTS if prompt[0] == "save"]


def test_export_metadata_cancel_destination():
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, GAP)
    assert plugin.cmd_export_metadata(bv) is None


def test_export_metadata_bytes_destination(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, json.dumps(GAP))
    out = tmp_path / "bytes.json"
    binaryninja.queue_response("save", str(out).encode("utf-8"))
    task = plugin.cmd_export_metadata(bv)
    assert task.written == str(out) and out.is_file()


def test_export_metadata_command_is_registered():
    names = [name for _context, name, *_rest in plugin.COMMANDS]
    assert plugin.MENU + "Export Server-Identity Pin Gap Report from View Metadata..." in names
    assert names[:3] == [plugin.MENU + "Analyze Module for Server-Identity Pin Gaps...",
                         plugin.MENU + "Analyze Server-Identity Pin Gaps from View Metadata",
                         plugin.MENU + "Export Server-Identity Pin Gap Report..."]
