"""Unit tests for totalityX core modules (no administrator rights required).

Run:
    .venv\\Scripts\\python.exe -m unittest discover -s tests -p "test_*.py" -v
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Isolate logs/config/journal from the real user profile before importing core modules.
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from totalityx.core import autorun, cleanup, config, dashboard, logger, mbr, network, paths, restrictions, tools, winapi  # noqa: E402


def tearDownModule():
    # Close the rotating log file first: Windows cannot delete an open file.
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


class IsolatedDataDir(unittest.TestCase):
    """Base class that gives every test its own data directory."""

    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_test_")
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.data_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# paths (portable / frozen layout)
# ---------------------------------------------------------------------------

class FrozenPathsTests(unittest.TestCase):
    def _app_root_with(self, exe_dir: Path) -> Path:
        fake_exe = str(exe_dir / "totalityX.exe")
        with mock.patch.object(sys, "frozen", True, create=True), mock.patch.object(sys, "executable", fake_exe):
            return paths.app_root()

    def test_portable_folders_next_to_exe_take_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe_dir = Path(tmp)
            (exe_dir / "restrictions").mkdir()
            (exe_dir / "_internal").mkdir()
            self.assertEqual(self._app_root_with(exe_dir), exe_dir)

    def test_othersoftware_next_to_exe_is_enough(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe_dir = Path(tmp)
            (exe_dir / "othersoftware").mkdir()
            (exe_dir / "_internal").mkdir()
            self.assertEqual(self._app_root_with(exe_dir), exe_dir)

    def test_falls_back_to_bundled_internal_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe_dir = Path(tmp)
            (exe_dir / "_internal").mkdir()
            self.assertEqual(self._app_root_with(exe_dir), exe_dir / "_internal")

    def test_no_extra_dirs_returns_exe_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe_dir = Path(tmp)
            self.assertEqual(self._app_root_with(exe_dir), exe_dir)

    def test_source_layout_points_to_repository_root(self):
        self.assertEqual(paths.app_root(), ROOT)


# ---------------------------------------------------------------------------
# Windows name / edition (dashboard)
# ---------------------------------------------------------------------------

class WindowsNameTests(unittest.TestCase):
    def test_windows_11_detected_by_build_number(self):
        # Windows 11 keeps ProductName = "Windows 10 ..." in the registry.
        self.assertEqual(dashboard.windows_product_name("Windows 10 Pro", "26200"), "Windows 11 Pro")
        self.assertEqual(dashboard.windows_product_name("Windows 10 Home", "22631"), "Windows 11 Home")
        self.assertEqual(dashboard.windows_product_name("Windows 10 Pro", "22000"), "Windows 11 Pro")

    def test_windows_10_is_kept(self):
        self.assertEqual(dashboard.windows_product_name("Windows 10 Pro", "19045"), "Windows 10 Pro")
        self.assertEqual(dashboard.windows_product_name("Windows 10 Pro", "19045.4046"), "Windows 10 Pro")

    def test_other_products_are_not_renamed(self):
        self.assertEqual(dashboard.windows_product_name("Windows 11 Pro", "26200"), "Windows 11 Pro")
        self.assertEqual(dashboard.windows_product_name("Windows Server 2025", "26100"), "Windows Server 2025")
        self.assertEqual(dashboard.windows_product_name("Windows 10 Pro", ""), "Windows 10 Pro")
        self.assertEqual(dashboard.windows_product_name("", "26200"), "")

    def test_edition_label_avoids_duplicates(self):
        self.assertEqual(dashboard.windows_edition_label("Windows 11 Pro", "Professional"), "")
        self.assertEqual(dashboard.windows_edition_label("Windows 11 Home", "Core"), "")
        self.assertEqual(dashboard.windows_edition_label("Windows 11 Home", "CoreSingleLanguage"), "")
        self.assertEqual(dashboard.windows_edition_label("Windows 11 Enterprise", "Enterprise"), "")
        self.assertEqual(dashboard.windows_edition_label("Windows 11 Pro", "ProfessionalWorkstation"), " (ProfessionalWorkstation)")
        self.assertEqual(dashboard.windows_edition_label("Windows Server 2025", "ServerStandard"), " (ServerStandard)")
        self.assertEqual(dashboard.windows_edition_label("Windows 11 Pro", ""), "")


class DiskCaptionTests(unittest.TestCase):
    def test_caption_with_label(self):
        self.assertEqual(dashboard.disk_caption("C:\\", "Windows 11", "NTFS"), "C: · Windows 11 · NTFS")
        self.assertEqual(dashboard.disk_caption("D:\\", "  Новый том  ", "NTFS"), "D: · Новый том · NTFS")

    def test_caption_without_label_or_fstype(self):
        self.assertEqual(dashboard.disk_caption("E:\\", "", "NTFS"), "E: · NTFS")
        self.assertEqual(dashboard.disk_caption("E:\\", "  ", ""), "E:")
        self.assertEqual(dashboard.disk_caption("C:\\Mount\\", "", "NTFS"), "C:\\Mount · NTFS")

    def test_volume_label_returns_string(self):
        label = winapi.volume_label("C:\\")
        self.assertIsInstance(label, str)
        self.assertEqual(label, label.strip())
        self.assertEqual(winapi.volume_label(""), "")

    def test_live_stats_disks_have_label_and_consistent_numbers(self):
        disks = dashboard.get_live_stats()["disks"]
        self.assertTrue(disks, "на машине должен быть хотя бы один логический диск")
        for disk in disks:
            self.assertIn("label", disk)
            self.assertIsInstance(disk["label"], str)
            self.assertAlmostEqual(disk["used"] + disk["free"], disk["total"], delta=disk["total"] * 0.01)
            self.assertAlmostEqual(disk["percent"], disk["used"] / disk["total"] * 100, delta=0.5)


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

class ConfigTests(IsolatedDataDir):
    def test_defaults_when_no_file(self):
        self.assertEqual(config.load_config(), config.DEFAULTS)

    def test_roundtrip_and_unknown_keys_ignored(self):
        cfg = config.load_config()
        cfg["accent"] = "cyan"
        cfg["confirm_actions"] = False
        cfg["unknown_future_key"] = 123
        config.save_config(cfg)

        loaded = config.load_config()
        self.assertEqual(loaded["accent"], "cyan")
        self.assertFalse(loaded["confirm_actions"])
        self.assertNotIn("unknown_future_key", loaded)
        self.assertEqual(set(loaded), set(config.DEFAULTS))

    def test_invalid_accent_falls_back_to_violet(self):
        cfg = dict(config.DEFAULTS, accent="neon-pink")
        config.save_config(cfg)
        self.assertEqual(config.load_config()["accent"], "violet")

    def test_corrupt_file_falls_back_to_defaults(self):
        paths.config_path().write_text("{not valid json", encoding="utf-8")
        self.assertEqual(config.load_config(), config.DEFAULTS)

    def test_font_defaults(self):
        cfg = config.load_config()
        self.assertEqual(cfg["font_family"], "Segoe UI")
        self.assertEqual(cfg["font_size"], 13)

    def test_font_settings_roundtrip(self):
        cfg = config.load_config()
        cfg["font_family"] = "  Consolas  "
        cfg["font_size"] = 16
        config.save_config(cfg)
        loaded = config.load_config()
        self.assertEqual(loaded["font_family"], "Consolas")
        self.assertEqual(loaded["font_size"], 16)

    def test_any_supported_font_size_roundtrips(self):
        for size in config.FONT_SIZES:
            cfg = dict(config.DEFAULTS, font_size=size)
            config.save_config(cfg)
            self.assertEqual(config.load_config()["font_size"], size)

    def test_invalid_font_family_falls_back_to_default(self):
        for bad in ("", "   ", 42, None, ["Arial"], "x" * 200, '"""', "\"'\\{};<>:"):
            cfg = dict(config.DEFAULTS, font_family=bad)
            config.save_config(cfg)
            self.assertEqual(config.load_config()["font_family"], "Segoe UI", repr(bad))

    def test_dangerous_characters_are_stripped_from_font_family(self):
        cfg = dict(config.DEFAULTS, font_family='Arial"; } QWidget { color: red')
        config.save_config(cfg)
        loaded = config.load_config()["font_family"]
        self.assertTrue(loaded.startswith("Arial"))
        for ch in "\"'\\{};<>:":
            self.assertNotIn(ch, loaded)

    def test_invalid_font_size_falls_back_to_default(self):
        for bad in (0, 9, 10, 19, 99, -13, "15", 13.5, True, None, [13]):
            cfg = dict(config.DEFAULTS, font_size=bad)
            config.save_config(cfg)
            self.assertEqual(config.load_config()["font_size"], 13, repr(bad))


# ---------------------------------------------------------------------------
# action journal
# ---------------------------------------------------------------------------

class JournalTests(IsolatedDataDir):
    def test_log_and_read_newest_first(self):
        logger.log_action("Первое", "детали 1")
        logger.log_action("Второе", "детали 2", ok=False)

        entries = logger.read_actions()
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["action"], "Второе")
        self.assertFalse(entries[0]["ok"])
        self.assertEqual(entries[1]["action"], "Первое")
        for entry in entries:
            self.assertEqual(set(entry), {"time", "action", "details", "ok", "admin"})
            self.assertIsInstance(entry["admin"], bool)

    def test_limit_and_clear(self):
        for i in range(5):
            logger.log_action(f"Действие {i}")
        self.assertEqual(len(logger.read_actions(limit=2)), 2)
        logger.clear_actions()
        self.assertEqual(logger.read_actions(), [])

    def test_corrupt_lines_are_skipped(self):
        logger.log_action("Норм")
        with open(logger.actions_log_path(), "a", encoding="utf-8") as fh:
            fh.write("не json\n\n")
        logger.log_action("Ещё")
        self.assertEqual([e["action"] for e in logger.read_actions()], ["Ещё", "Норм"])


# ---------------------------------------------------------------------------
# restrictions (.rsu rules, value semantics)
# ---------------------------------------------------------------------------

class RestrictionsTests(IsolatedDataDir):
    def setUp(self):
        super().setUp()
        self.rules_dir = Path(self.data_dir) / "rules"
        self.rules_dir.mkdir()
        patcher = mock.patch.object(paths, "restrictions_dir", return_value=self.rules_dir)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_parse_totalityx_format(self):
        text = json.dumps(
            {
                "format": "totalityX-rsu-1",
                "hives": ["HKLM", "hkcu"],
                "key": "\\Software\\Policies\\Test\\",
                "name": "NoRun",
                "description": "Запрет запуска",
                "disable_value": 0,
            },
            ensure_ascii=False,
        )
        parsed = restrictions.parse_rule_text(text)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["hives"], ["HKLM", "HKCU"])
        self.assertEqual(parsed["key"], "Software\\Policies\\Test")
        self.assertEqual(parsed["name"], "NoRun")
        self.assertEqual(parsed["description"], "Запрет запуска")
        self.assertEqual(parsed["disable_value"], 0)

    def test_parse_legacy_simpleunlocker_format(self):
        # Numeric hive constants from the original C# application.
        text = json.dumps(
            {
                "RestrictionKey": "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                "RestrictionName": "DisableTaskMgr",
                "RestrictionDescription": "Диспетчер задач отключён",
                "RestrictionHive": [0x80000001, 0x80000002, "HKLM", 12345],
                "DisableValue": "0x0",
            },
            ensure_ascii=False,
        )
        parsed = restrictions.parse_rule_text(text)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["hives"], ["HKCU", "HKLM"])
        self.assertEqual(parsed["key"], "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System")
        self.assertEqual(parsed["name"], "DisableTaskMgr")
        self.assertEqual(parsed["disable_value"], 0)

    def test_parse_invalid_returns_none(self):
        self.assertIsNone(restrictions.parse_rule_text("not json"))
        self.assertIsNone(restrictions.parse_rule_text("[]"))
        self.assertIsNone(restrictions.parse_rule_text(json.dumps({"hives": ["HKLM"], "key": "", "name": "X"})))
        self.assertIsNone(restrictions.parse_rule_text(json.dumps({"hives": [], "key": "Software\\X", "name": "X"})))
        self.assertIsNone(restrictions.parse_rule_text(json.dumps({"hives": ["HKLM"], "key": "Software\\X", "name": ""})))

    def test_normalize_hive(self):
        self.assertEqual(restrictions._normalize_hive(0x80000002), "HKLM")
        self.assertEqual(restrictions._normalize_hive("0x80000001"), "HKCU")
        self.assertEqual(restrictions._normalize_hive("hkey_classes_root"), "HKCR")
        self.assertIsNone(restrictions._normalize_hive("HKXX"))
        self.assertIsNone(restrictions._normalize_hive(True))

    def test_value_as_int_and_active(self):
        self.assertEqual(restrictions.value_as_int(True), 1)
        self.assertEqual(restrictions.value_as_int("0x10"), 16)
        self.assertEqual(restrictions.value_as_int(b"\x01\x00\x00\x00"), 1)
        self.assertIsNone(restrictions.value_as_int("abc"))
        self.assertIsNone(restrictions.value_as_int(None))

        self.assertFalse(restrictions.is_value_active(None, 0))
        self.assertTrue(restrictions.is_value_active(1, 0))
        self.assertFalse(restrictions.is_value_active(0, 0))
        self.assertFalse(restrictions.is_value_active("0", 0))
        self.assertTrue(restrictions.is_value_active("1", 0))
        self.assertTrue(restrictions.is_value_active("anything", None))
        self.assertFalse(restrictions.is_value_active(b"\x00\x00", 0))
        self.assertTrue(restrictions.is_value_active(b"\x01\x00", 0))

    def test_add_list_delete_custom_rule(self):
        file = restrictions.add_custom_restriction(["HKLM"], "\\Software\\Test\\", "NoFolder", "Скрыть папку", 1)
        self.assertTrue(file.exists())
        self.assertEqual(file.suffix, ".rsu")

        rules = restrictions.list_custom_rules()
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule.file, file.name)
        self.assertEqual(rule.hives, ["HKLM"])
        self.assertEqual(rule.key, "Software\\Test")
        self.assertEqual(rule.name, "NoFolder")
        self.assertEqual(rule.description, "Скрыть папку")
        self.assertEqual(rule.disable_value, 1)

        restrictions.delete_custom_rule(file.name)
        self.assertEqual(restrictions.list_custom_rules(), [])

    def test_invalid_custom_rule_raises(self):
        with self.assertRaises(ValueError):
            restrictions.add_custom_restriction([], "Software\\X", "Name", "", None)
        with self.assertRaises(ValueError):
            restrictions.add_custom_restriction(["HKLM"], "", "Name", "", None)
        with self.assertRaises(ValueError):
            restrictions.add_custom_restriction(["HKLM"], "Software\\X", "", "", None)
        with self.assertRaises(ValueError):
            restrictions.add_custom_restriction(["NOPE"], "Software\\X", "Name", "", None)

    def test_invalid_rsu_files_are_ignored(self):
        (self.rules_dir / "broken.rsu").write_text("{oops", encoding="utf-8")
        (self.rules_dir / "incomplete.rsu").write_text('{"name": "X"}', encoding="utf-8")
        (self.rules_dir / "notes.txt").write_text(
            json.dumps({"hives": ["HKLM"], "key": "Software\\X", "name": "Y"}), encoding="utf-8"
        )
        self.assertEqual(restrictions.list_custom_rules(), [])


# ---------------------------------------------------------------------------
# hosts file helpers
# ---------------------------------------------------------------------------

class HostsTests(unittest.TestCase):
    SAMPLE = "\n".join(
        [
            "# Copyright (c) 1993-2009 Microsoft Corp.",
            "127.0.0.1       localhost # main loopback",
            "# 127.0.0.1 ads.example.com",
            "0.0.0.0 windowsupdate.com # block updates",
            "0.0.0.0 windowsupdate.com",
            "::1 ip6-localhost ip6-loopback",
            "127.0.0.1 a b c",
            "not-an-ip host",
            "   ",
        ]
    )

    def test_parse_hosts(self):
        entries = network.parse_hosts(self.SAMPLE)
        self.assertEqual([e["line"] for e in entries], [1, 2, 3, 4, 5, 6])

        loopback = entries[0]
        self.assertEqual(loopback["ip"], "127.0.0.1")
        self.assertEqual(loopback["hostnames"], ["localhost"])
        self.assertTrue(loopback["enabled"])
        self.assertFalse(loopback["suspicious"])

        commented = entries[1]
        self.assertFalse(commented["enabled"])
        self.assertEqual(commented["hostnames"], ["ads.example.com"])
        self.assertFalse(commented["suspicious"])  # only active entries can be suspicious

        blocked = entries[2]
        self.assertTrue(blocked["enabled"])
        self.assertTrue(blocked["suspicious"])

        self.assertTrue(entries[3]["suspicious"])
        self.assertEqual(entries[4]["hostnames"], ["ip6-localhost", "ip6-loopback"])
        self.assertEqual(entries[5]["hostnames"], ["a", "b", "c"])

    def test_is_suspicious_mapping(self):
        self.assertTrue(network.is_suspicious_mapping("127.0.0.1", ["windowsupdate.com"]))
        self.assertTrue(network.is_suspicious_mapping("0.0.0.0", ["download.microsoft.com"]))
        self.assertTrue(network.is_suspicious_mapping("0.0.0.0", ["WINDOWSUPDATE.COM."]))
        self.assertFalse(network.is_suspicious_mapping("0.0.0.0", ["notwindowsupdate.com"]))
        self.assertFalse(network.is_suspicious_mapping("127.0.0.1", ["localhost"]))

    def test_toggle_line(self):
        lines = ["0.0.0.0 ads.com", "# 0.0.0.0 track.com", "#comment", "127.0.0.1 localhost"]
        network.toggle_line(lines, 0)
        self.assertEqual(lines[0], "#0.0.0.0 ads.com")
        network.toggle_line(lines, 1)
        self.assertEqual(lines[1], "0.0.0.0 track.com")
        network.toggle_line(lines, 2)
        self.assertEqual(lines[2], "comment")
        network.toggle_line(lines, 0)
        self.assertEqual(lines[0], "0.0.0.0 ads.com")
        network.toggle_line(lines, 99)  # out of range -> no-op
        network.toggle_line(lines, -1)
        self.assertEqual(len(lines), 4)

    def test_remove_line(self):
        lines = ["a", "b", "c"]
        network.remove_line(lines, 1)
        self.assertEqual(lines, ["a", "", "c"])
        network.remove_line(lines, 50)
        self.assertEqual(len(lines), 3)

    def test_add_entry(self):
        lines: list[str] = []
        network.add_entry(lines, " 0.0.0.0 ", " example.com ")
        self.assertEqual(lines, ["0.0.0.0 example.com"])
        with self.assertRaises(ValueError):
            network.add_entry(lines, "999.1.1.1", "example.com")
        with self.assertRaises(ValueError):
            network.add_entry(lines, "0.0.0.0", "bad host")
        with self.assertRaises(ValueError):
            network.add_entry(lines, "0.0.0.0", "")
        self.assertEqual(len(lines), 1)


# ---------------------------------------------------------------------------
# MBR parsing
# ---------------------------------------------------------------------------

class MbrTests(unittest.TestCase):
    @staticmethod
    def _sector(partitions: list[tuple[int, int, int, int]]) -> bytes:
        data = bytearray(512)
        data[510:512] = b"\x55\xaa"
        for i, (status, ptype, lba, sectors) in enumerate(partitions):
            struct.pack_into("<B3sB3sII", data, 446 + i * 16, status, b"\x00\x00\x00", ptype, b"\x00\x00\x00", lba, sectors)
        return bytes(data)

    def test_classic_mbr(self):
        data = self._sector([(0x80, 0x07, 2048, 204800)])
        info = mbr.parse_mbr(data)
        self.assertTrue(info["valid"])
        self.assertEqual(info["signature"], "55AA")
        self.assertFalse(info["is_gpt"])
        self.assertEqual(len(info["partitions"]), 1)
        part = info["partitions"][0]
        self.assertEqual(part["index"], 1)
        self.assertTrue(part["active"])
        self.assertEqual(part["type_id"], 0x07)
        self.assertEqual(part["type"], mbr.MBR_TYPES[0x07])
        self.assertEqual(part["lba"], 2048)
        self.assertEqual(part["sectors"], 204800)
        self.assertEqual(part["size"], 204800 * 512)
        self.assertFalse(part["gpt"])

    def test_empty_partition_slots_skipped(self):
        data = self._sector([(0x00, 0x00, 0, 0), (0x00, 0x0C, 63, 1000), (0x00, 0x00, 0, 0), (0x80, 0x83, 5000, 42)])
        info = mbr.parse_mbr(data)
        self.assertEqual([p["index"] for p in info["partitions"]], [2, 4])
        self.assertEqual(info["partitions"][0]["type"], mbr.MBR_TYPES[0x0C])
        self.assertEqual(info["partitions"][1]["type"], mbr.MBR_TYPES[0x83])
        self.assertFalse(info["partitions"][0]["active"])

    def test_gpt_protective_partition(self):
        info = mbr.parse_mbr(self._sector([(0x00, 0xEE, 1, 0xFFFFFFFF)]))
        self.assertTrue(info["valid"])
        self.assertTrue(info["is_gpt"])
        self.assertTrue(info["partitions"][0]["gpt"])

    def test_unknown_type_and_missing_signature(self):
        data = bytearray(self._sector([(0x00, 0xAB, 10, 20)]))
        data[510:512] = b"\x00\x00"
        info = mbr.parse_mbr(bytes(data))
        self.assertFalse(info["valid"])
        self.assertEqual(info["signature"], "0000")
        self.assertIn("0xAB", info["partitions"][0]["type"])

    def test_short_data(self):
        info = mbr.parse_mbr(b"\x00" * 100)
        self.assertEqual(info, {"valid": False, "signature": "", "partitions": [], "is_gpt": False})


# ---------------------------------------------------------------------------
# cleanup (must never follow junctions / reparse points)
# ---------------------------------------------------------------------------

class CleanupTests(IsolatedDataDir):
    def _write(self, path: Path, size: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * size)

    def test_scan_and_clean_directory_target(self):
        root = Path(self.data_dir) / "scratch"
        self._write(root / "a.tmp", 100)
        self._write(root / "nested" / "b.tmp", 250)
        self._write(root / "nested" / "deep" / "c.log", 50)
        (root / "empty_dir").mkdir()

        target = cleanup.CleanupTarget("test_dir", "Тестовая папка", "", "dir", [str(root)])
        scanned = cleanup.scan_target(target)
        self.assertEqual(scanned["count"], 3)
        self.assertEqual(scanned["size"], 400)

        result = cleanup.clean_target(target)
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["freed"], 400)
        self.assertEqual(result["errors"], 0)
        self.assertTrue(root.is_dir())  # the target folder itself is kept
        self.assertEqual(list(root.iterdir()), [])
        self.assertEqual(cleanup.scan_target(target)["count"], 0)

    def test_glob_target_only_removes_matching_files(self):
        root = Path(self.data_dir) / "logs"
        self._write(root / "old1.tmp", 10)
        self._write(root / "old2.tmp", 20)
        self._write(root / "keep.txt", 30)
        (root / "sub").mkdir()
        self._write(root / "sub" / "nested.tmp", 40)

        target = cleanup.CleanupTarget("test_glob", "Логи", "", "glob", [str(root)], patterns=["*.tmp"])
        scanned = cleanup.scan_target(target)
        self.assertEqual(scanned["count"], 2)
        self.assertEqual(scanned["size"], 30)

        result = cleanup.clean_target(target)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["freed"], 30)
        self.assertEqual(result["errors"], 0)
        self.assertFalse((root / "old1.tmp").exists())
        self.assertTrue((root / "keep.txt").exists())
        self.assertTrue((root / "sub" / "nested.tmp").exists())

    def test_missing_target_directory_is_harmless(self):
        target = cleanup.CleanupTarget("missing", "Нет папки", "", "dir", [str(Path(self.data_dir) / "does_not_exist")])
        self.assertEqual(cleanup.scan_target(target)["count"], 0)
        result = cleanup.clean_target(target)
        self.assertEqual(result["freed"], 0)
        self.assertEqual(result["errors"], 0)

    def test_junction_is_not_followed_or_deleted(self):
        try:
            import _winapi
        except ImportError:  # pragma: no cover
            self.skipTest("_winapi unavailable")

        base = Path(self.data_dir)
        outside = base / "outside"
        self._write(outside / "keep.txt", 777)
        root = base / "scratch"
        root.mkdir()
        self._write(root / "junk.tmp", 10)
        junction = root / "link_to_outside"
        try:
            _winapi.CreateJunction(str(outside), str(junction))
        except OSError as exc:  # pragma: no cover
            self.skipTest(f"cannot create junction: {exc}")

        target = cleanup.CleanupTarget("test_junction", "Тест", "", "dir", [str(root)])
        result = cleanup.clean_target(target)
        # Only the real file inside `root` is counted and removed.
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["freed"], 10)
        self.assertFalse((root / "junk.tmp").exists())
        self.assertTrue((outside / "keep.txt").exists())
        self.assertEqual((outside / "keep.txt").stat().st_size, 777)
        self.assertTrue(junction.exists())
        # Remove the junction itself (not its target) before temp cleanup.
        os.rmdir(junction)

    def test_remove_entry_missing_path_returns_false(self):
        self.assertFalse(cleanup._remove_entry(str(Path(self.data_dir) / "nope.tmp")))


# ---------------------------------------------------------------------------
# autorun risk heuristics
# ---------------------------------------------------------------------------

class AutorunRiskTests(unittest.TestCase):
    def _item(self, **kw) -> autorun.AutorunItem:
        base = dict(name="Test", command="", location="HKCU\\...\\Run", kind="registry", exists=True)
        base.update(kw)
        return autorun.AutorunItem(**base)

    def test_clean_registry_entry_has_no_risk(self):
        item = self._item(command='"C:\\Program Files\\Vendor\\App\\app.exe" --minimized',
                          executable="C:\\Program Files\\Vendor\\App\\app.exe")
        self.assertEqual(autorun.autorun_risk(item), (None, []))

    def test_default_winlogon_is_clean(self):
        item = self._item(kind="winlogon", command="explorer.exe", executable="C:\\Windows\\explorer.exe",
                          is_default=True, location="Winlogon")
        self.assertEqual(autorun.autorun_risk(item), (None, []))

    def test_non_default_winlogon_is_high(self):
        item = self._item(kind="winlogon", command="C:\\temp\\x.exe", executable="C:\\temp\\x.exe",
                          value_name="Userinit", is_default=False, location="Winlogon")
        severity, reasons = autorun.autorun_risk(item)
        self.assertEqual(severity, "high")
        self.assertTrue(any("Winlogon" in r for r in reasons))

    def test_appinit_is_high(self):
        item = self._item(kind="appinit", command="C:\\Windows\\System32\\foo.dll", executable=None)
        severity, reasons = autorun.autorun_risk(item)
        self.assertEqual(severity, "high")
        self.assertTrue(any("AppInit" in r for r in reasons))

    def test_encoded_powershell_is_high(self):
        item = self._item(command="powershell.exe -NoP -EncodedCommand SQBFAFgA", exists=True)
        severity, reasons = autorun.autorun_risk(item)
        self.assertEqual(severity, "high")
        self.assertTrue(any("PowerShell" in r for r in reasons))

    def test_script_in_registry_is_medium(self):
        item = self._item(command="C:\\scripts\\start.vbs", executable="C:\\scripts\\start.vbs")
        severity, reasons = autorun.autorun_risk(item)
        self.assertEqual(severity, "medium")
        self.assertTrue(any("сценария" in r for r in reasons))

    def test_missing_executable_is_medium(self):
        item = self._item(command="C:\\Vendor\\gone.exe", executable="C:\\Vendor\\gone.exe", exists=False)
        severity, reasons = autorun.autorun_risk(item)
        self.assertEqual(severity, "medium")
        self.assertTrue(any("не найден" in r for r in reasons))

    def test_policy_run_is_medium(self):
        item = self._item(command="C:\\Program Files\\Vendor\\app.exe", executable="C:\\Program Files\\Vendor\\app.exe",
                          policy=True)
        severity, reasons = autorun.autorun_risk(item)
        self.assertEqual(severity, "medium")
        self.assertTrue(any("политики" in r for r in reasons))

    def test_user_and_temp_folders_are_medium(self):
        for exe in (
            "C:\\Users\\Public\\tool.exe",
            "C:\\Users\\User\\Downloads\\setup.exe",
            "C:\\Windows\\Temp\\dropper.exe",
            "C:\\ProgramData\\Vendor\\agent.exe",
            "C:\\Users\\User\\AppData\\Local\\Temp\\x.exe",
        ):
            item = self._item(command=f'"{exe}" /silent', executable=exe)
            severity, reasons = autorun.autorun_risk(item)
            self.assertEqual(severity, "medium", exe)
            self.assertTrue(any("временной или пользовательской" in r for r in reasons), (exe, reasons))

    def test_program_files_is_not_a_user_folder(self):
        item = self._item(command='"C:\\Program Files\\Vendor\\app.exe"', executable="C:\\Program Files\\Vendor\\app.exe")
        self.assertEqual(autorun.autorun_risk(item), (None, []))


# ---------------------------------------------------------------------------
# autorun categories (Run / RunOnce / Winlogon / AppInit_DLLs / policies / startup)
# ---------------------------------------------------------------------------

class AutorunCategoryTests(unittest.TestCase):
    def _item(self, **kw) -> autorun.AutorunItem:
        base = dict(name="Test", command="", location="HKCU\\...\\Run", kind="registry", exists=True)
        base.update(kw)
        return autorun.AutorunItem(**base)

    def test_category_is_derived_from_kind_and_registry_path(self):
        cases = [
            (dict(reg_path=r"Software\Microsoft\Windows\CurrentVersion\Run"), "run"),
            (dict(reg_path=r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"), "run"),
            (dict(reg_path=r"Software\Microsoft\Windows\CurrentVersion\RunOnce"), "runonce"),
            (dict(reg_path=r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"), "runonce"),
            (dict(policy=True, reg_path=r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
             "policies"),
            (dict(kind="winlogon", reg_path=autorun.WINLOGON_PATH), "winlogon"),
            (dict(kind="appinit"), "appinit"),
            (dict(kind="startup"), "startup"),
        ]
        for kwargs, expected in cases:
            self.assertEqual(self._item(**kwargs).category, expected, kwargs)
        # Missing path on a registry item falls back to the regular Run category.
        self.assertEqual(autorun.AutorunItem(name="X", command="", location="", kind="registry").category, "run")

    def test_policy_flag_wins_over_registry_path(self):
        item = self._item(policy=True, reg_path=r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
        self.assertEqual(item.category, "policies")

    def test_categories_are_declared_in_display_order(self):
        self.assertEqual([key for key, _label in autorun.AUTORUN_CATEGORIES],
                         ["run", "runonce", "winlogon", "appinit", "policies", "startup"])
        self.assertEqual([label for _key, label in autorun.AUTORUN_CATEGORIES],
                         ["Run", "RunOnce", "Winlogon", "AppInit_DLLs", "Политики", "Папка автозагрузки"])

    def test_get_autoruns_by_category_splits_sources(self):
        run64 = self._item(name="Run64", location="HKLM\\...\\Run (64-бит)",
                           reg_path=r"Software\Microsoft\Windows\CurrentVersion\Run")
        run32 = self._item(name="Run32", location="HKCU\\...\\Run (32-бит)",
                           reg_path=r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        once64 = self._item(name="Once64", location="HKLM\\...\\RunOnce (64-бит)",
                            reg_path=r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
        once32 = self._item(name="Once32", location="HKCU\\...\\RunOnce (32-бит)",
                            reg_path=r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")
        policy = self._item(name="Pol", location="HKLM\\...\\Policies\\Explorer\\Run", policy=True,
                            reg_path=r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")
        shell = self._item(name="Shell", kind="winlogon", location="HKLM\\...\\Winlogon",
                           reg_path=autorun.WINLOGON_PATH, value_name="Shell")
        appinit = self._item(name="AppInit_DLLs", kind="appinit", location="HKLM\\...\\AppInit_DLLs (64-бит)")
        startup = self._item(name="Tool.lnk", kind="startup", location="Папка автозагрузки (пользователь)",
                             file_path=r"C:\Users\User\Startup\Tool.lnk")
        with mock.patch.object(autorun, "get_registry_autoruns",
                               return_value=[run64, once64, run32, policy, once32]), \
                mock.patch.object(autorun, "get_winlogon_autoruns", return_value=[shell]), \
                mock.patch.object(autorun, "get_appinit_autoruns", return_value=[appinit]), \
                mock.patch.object(autorun, "get_startup_autoruns", return_value=[startup]):
            groups = autorun.get_autoruns_by_category()
        self.assertEqual(list(groups), ["run", "runonce", "winlogon", "appinit", "policies", "startup"])
        self.assertEqual([i.name for i in groups["run"]], ["Run64", "Run32"])
        self.assertEqual([i.name for i in groups["runonce"]], ["Once64", "Once32"])
        self.assertEqual([i.name for i in groups["winlogon"]], ["Shell"])
        self.assertEqual([i.name for i in groups["appinit"]], ["AppInit_DLLs"])
        self.assertEqual([i.name for i in groups["policies"]], ["Pol"])
        self.assertEqual([i.name for i in groups["startup"]], ["Tool.lnk"])

    def test_get_autoruns_by_category_keeps_all_keys_when_sources_empty(self):
        with mock.patch.object(autorun, "get_registry_autoruns", return_value=[]), \
                mock.patch.object(autorun, "get_winlogon_autoruns", return_value=[]), \
                mock.patch.object(autorun, "get_appinit_autoruns", return_value=[]), \
                mock.patch.object(autorun, "get_startup_autoruns", return_value=[]):
            groups = autorun.get_autoruns_by_category()
        self.assertEqual({key: len(items) for key, items in groups.items()},
                         {"run": 0, "runonce": 0, "winlogon": 0, "appinit": 0, "policies": 0, "startup": 0})

    def test_existing_grouped_api_is_unchanged(self):
        # checkup.py and older callers rely on the registry/winlogon/startup grouping.
        reg = self._item(name="R")
        wl = self._item(name="W", kind="winlogon")
        ai = self._item(name="A", kind="appinit")
        st = self._item(name="S", kind="startup")
        with mock.patch.object(autorun, "get_registry_autoruns", return_value=[reg]), \
                mock.patch.object(autorun, "get_winlogon_autoruns", return_value=[wl]), \
                mock.patch.object(autorun, "get_appinit_autoruns", return_value=[ai]), \
                mock.patch.object(autorun, "get_startup_autoruns", return_value=[st]):
            groups = autorun.get_all_autoruns()
        self.assertEqual(list(groups), ["registry", "winlogon", "startup"])
        self.assertEqual([i.name for i in groups["registry"]], ["R"])
        self.assertEqual([i.name for i in groups["winlogon"]], ["W", "A"])
        self.assertEqual([i.name for i in groups["startup"]], ["S"])


# ---------------------------------------------------------------------------
# third-party utilities (othersoftware)
# ---------------------------------------------------------------------------

class OtherSoftwareTests(IsolatedDataDir):
    def setUp(self):
        super().setUp()
        self.root = Path(self.data_dir) / "othersoftware"
        patcher = mock.patch.object(paths, "othersoftware_dir", return_value=self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_empty_when_directory_missing(self):
        self.assertEqual(tools.list_other_software(), [])

    def test_add_list_update_remove(self):
        folder = tools.add_other_software(
            "Блокнот", "Стандартный редактор", r"C:\Windows\System32\notepad.exe", args="/A", run_as_admin=False
        )
        self.assertTrue((folder / "software.ini").is_file())

        items = tools.list_other_software()
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["name"], "Блокнот")
        self.assertEqual(item["description"], "Стандартный редактор")
        self.assertEqual(item["path"], r"C:\Windows\System32\notepad.exe")
        self.assertEqual(item["args"], "/A")
        self.assertFalse(item["run_as_admin"])
        self.assertTrue(item["exists"])

        tools.update_other_software(folder.name, "Новое имя", "Новое описание", r"C:\Windows\System32\calc.exe", "", True)
        item = tools.list_other_software()[0]
        self.assertEqual(item["name"], "Новое имя")
        self.assertEqual(item["description"], "Новое описание")
        self.assertEqual(item["path"], r"C:\Windows\System32\calc.exe")
        self.assertTrue(item["run_as_admin"])

        tools.remove_other_software(folder.name)
        self.assertEqual(tools.list_other_software(), [])

    def test_duplicate_names_get_unique_folders(self):
        a = tools.add_other_software("Tool", "", r"C:\a.exe")
        b = tools.add_other_software("Tool", "", r"C:\b.exe")
        self.assertNotEqual(a, b)
        self.assertEqual(len(tools.list_other_software()), 2)

    def test_validation(self):
        with self.assertRaises(ValueError):
            tools.add_other_software("", "", r"C:\a.exe")
        with self.assertRaises(ValueError):
            tools.add_other_software("Tool", "", "")

    def test_folders_without_ini_are_skipped_and_bad_ini_is_ignored(self):
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "empty_folder").mkdir()
        broken = self.root / "broken"
        broken.mkdir()
        (broken / "software.ini").write_bytes(b"\xff\xfe\x00garbage")
        self.assertEqual(tools.list_other_software(), [])

    def test_run_missing_binary_reports_error(self):
        ok, msg = tools.run_other_software({"name": "X", "path": r"C:\definitely\missing\tool.exe", "args": ""})
        self.assertFalse(ok)
        self.assertIn("не найден", msg.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
