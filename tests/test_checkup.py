"""Unit tests for the quick security check-up (totalityx.core.checkup), no admin rights needed.

Every stage is fed controlled inputs (suspicious and clean) to prove that the
quick check really analyses data instead of only showing a progress animation.

Run:
    .venv\\Scripts\\python.exe -m unittest discover -s tests -p "test_*.py" -v
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Isolate logs/journal from the real user profile before importing core modules.
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_checkup_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from totalityx.core import autorun, checkup, restrictions  # noqa: E402


def tearDownModule():
    # Close the rotating log file first: Windows cannot delete an open file.
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


def clean_security() -> dict:
    return {
        "uac_enabled": True,
        "uac_consent": 5,
        "defender": {
            "available": True,
            "antivirus": True,
            "realtime": True,
            "service": True,
            "signature_age": 0,
            "signature_version": "1.0.0",
        },
        "firewall": [
            {"name": "Domain", "enabled": True},
            {"name": "Private", "enabled": True},
            {"name": "Public", "enabled": True},
        ],
        "secure_boot": True,
    }


class _FakeKey:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class QuickCheckTests(unittest.TestCase):
    """run_quick_check() with isolated inputs: proves every stage really analyses data."""

    def run_check(self, *, found_restrictions=None, custom_rules=None, autoruns=None, hosts_text="",
                  security=None, services=None, tasks=None, registry=None, tasks_error=False):
        progress_events: list[tuple[int, int, str]] = []
        stats: dict = {}
        registry = registry or {}
        security = clean_security() if security is None else security
        autoruns = {"registry": [], "winlogon": []} if autoruns is None else autoruns
        services = [] if services is None else services
        tasks = [] if tasks is None else tasks

        def fake_list_tasks(timeout=45):
            if tasks_error:
                raise RuntimeError("schtasks failed")
            return tasks

        def fake_query(key, name):
            if name in registry:
                return registry[name]
            raise FileNotFoundError(name)

        with (
            mock.patch.object(restrictions, "scan_restrictions", return_value=list(found_restrictions or [])),
            mock.patch.object(restrictions, "list_custom_rules", return_value=list(custom_rules or [])),
            mock.patch.object(autorun, "get_all_autoruns", return_value=autoruns),
            mock.patch.object(checkup.network, "read_hosts", return_value=hosts_text),
            mock.patch.object(checkup.dashboard, "get_security_status", return_value=security),
            mock.patch.object(checkup.taskmanager, "list_services", return_value=services),
            mock.patch.object(checkup.scheduler, "list_tasks", side_effect=fake_list_tasks),
            mock.patch.object(checkup.winreg, "OpenKey", side_effect=lambda *a, **k: _FakeKey()),
            mock.patch.object(checkup.winreg, "QueryValueEx", side_effect=fake_query),
        ):
            findings = checkup.run_quick_check(
                progress=lambda i, total, label: progress_events.append((i, total, label)), stats=stats
            )
        return findings, stats, progress_events

    # --- clean system ---------------------------------------------------
    def test_clean_system_reports_nothing_and_full_scope(self):
        hosts = "# header\n127.0.0.1 localhost\n"
        autoruns = {
            "registry": [
                autorun.AutorunItem(
                    name="VendorAgent",
                    command=r'"C:\Program Files\Vendor\agent.exe" /background',
                    location=r"HKCU\...\Run", kind="registry", hive="HKCU",
                    executable=r"C:\Program Files\Vendor\agent.exe", exists=True,
                ),
            ],
            "winlogon": [],
        }
        services = [
            # Existing system binary, not an interpreter: must stay clean.
            {"name": "Spooler", "display_name": "Print Spooler", "binpath": r"C:\Windows\System32\spoolsv.exe"},
        ]
        tasks = [
            {
                "name": r"\Microsoft\Windows\Defrag\ScheduledDefrag", "path": r"\Microsoft\Windows\Defrag\\",
                "execute": r"C:\Windows\System32\defrag.exe", "arguments": "-c",
            },
        ]
        findings, stats, events = self.run_check(autoruns=autoruns, hosts_text=hosts, services=services, tasks=tasks)
        self.assertEqual(findings, [])
        self.assertEqual(stats["restriction_rules"], len(restrictions.BASIC_RESTRICTIONS))
        self.assertEqual(stats["restriction_checks"], sum(len(b.hives) for b in restrictions.BASIC_RESTRICTIONS))
        self.assertEqual(stats["custom_rules"], 0)
        self.assertEqual(stats["autoruns"], 1)
        self.assertEqual(stats["hosts"], 1)
        self.assertEqual(stats["services"], 1)
        self.assertEqual(stats["tasks"], 1)
        self.assertTrue(stats["security"])
        self.assertGreaterEqual(stats["duration"], 0.0)
        self.assertEqual(
            [e[2] for e in events],
            [
                "ограничения", "автозапуск", "hosts", "UAC", "Defender и брандмауэр",
                "SmartScreen", "службы", "планировщик",
            ],
        )
        self.assertEqual([e[0] for e in events], list(range(8)))
        self.assertTrue(all(e[1] == 8 for e in events))

    # --- restrictions ---------------------------------------------------
    def test_restriction_finding_has_fix(self):
        r = restrictions.Restriction(
            kind="basic", rid="disable_taskmgr", name="DisableTaskMgr",
            description="Блокировка диспетчера задач",
            key=restrictions.P + r"\System", hive="HKCU", disable_value=0, value_data=1,
        )
        findings, _, _ = self.run_check(found_restrictions=[r])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["category"], "Ограничения")
        self.assertIn("DisableTaskMgr", f["title"])
        self.assertIn("HKCU", f["detail"])
        self.assertEqual(f["fix"]["action"], "unlock_restriction")
        self.assertIs(f["fix"]["restriction"], r)

    def test_custom_restriction_is_medium_and_counted(self):
        r = restrictions.Restriction(
            kind="custom", name="NoAutoUpdate", description="Обновления отключены [Кастомное ограничение]",
            key=r"Software\Policies\Microsoft\Windows\WindowsUpdate\AU", hive="HKLM",
            disable_value=0, value_data=1, source_file="no_update.rsu",
        )
        rule = restrictions.CustomRule(
            file="no_update.rsu", hives=["HKLM"],
            key=r"Software\Policies\Microsoft\Windows\WindowsUpdate\AU",
            name="NoAutoUpdate", description="Обновления отключены", disable_value=0,
        )
        findings, stats, _ = self.run_check(found_restrictions=[r], custom_rules=[rule])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertEqual(findings[0]["fix"]["action"], "unlock_restriction")
        self.assertEqual(stats["custom_rules"], 1)

    # --- autoruns ---------------------------------------------------------
    def test_risky_autoruns_are_reported_with_remove_fix(self):
        winlogon = autorun.AutorunItem(
            name="Shell", command=r"C:\Users\Public\evil.exe",
            location=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            kind="winlogon", hive="HKLM", value_name="Shell",
            executable=r"C:\Users\Public\evil.exe", exists=True,
        )
        policy = autorun.AutorunItem(
            name="Updater", command=r"C:\Program Files\Vendor\updater.exe",
            location=r"HKLM\...\Policies\Explorer\Run", kind="registry", hive="HKLM",
            executable=r"C:\Program Files\Vendor\updater.exe", exists=True, policy=True,
        )
        findings, stats, _ = self.run_check(autoruns={"winlogon": [winlogon], "registry": [policy]})
        self.assertEqual(stats["autoruns"], 2)
        by_title = {f["title"]: f for f in findings}
        self.assertEqual(set(by_title), {"Shell", "Updater"})
        self.assertEqual(by_title["Shell"]["severity"], "high")
        self.assertEqual(by_title["Shell"]["category"], "Автозапуск")
        self.assertIn("Winlogon", by_title["Shell"]["detail"])
        self.assertEqual(by_title["Shell"]["fix"]["action"], "remove_autorun")
        self.assertEqual(by_title["Updater"]["severity"], "medium")
        self.assertIn("политики", by_title["Updater"]["detail"])
        self.assertEqual(by_title["Updater"]["fix"]["action"], "remove_autorun")

    # --- hosts ------------------------------------------------------------
    def test_suspicious_hosts_mapping_is_reported(self):
        hosts = "127.0.0.1 localhost\n127.0.0.1 update.microsoft.com\n"
        findings, stats, _ = self.run_check(hosts_text=hosts)
        self.assertEqual(stats["hosts"], 2)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["category"], "Сеть")
        self.assertIn("update.microsoft.com", f["detail"])
        self.assertEqual(f["fix"]["action"], "hosts_suspicious")

    # --- UAC / Defender / firewall / SmartScreen ---------------------------
    def test_uac_defender_firewall_problems_are_reported(self):
        sec = clean_security()
        sec["uac_enabled"] = False
        sec["defender"] = {"available": True, "antivirus": False, "realtime": False, "service": False, "signature_age": 0}
        sec["firewall"] = [{"name": "Domain", "enabled": True}, {"name": "Public", "enabled": False}]
        findings, _, _ = self.run_check(security=sec)
        actions = {f["fix"]["action"]: f for f in findings if f.get("fix")}
        self.assertIn("enable_uac", actions)
        self.assertEqual(actions["enable_uac"]["severity"], "high")
        self.assertIn("enable_firewall", actions)
        self.assertEqual(actions["enable_firewall"]["severity"], "medium")
        self.assertIn("Public", actions["enable_firewall"]["title"])
        self.assertTrue(any(f["category"] == "Антивирус" and f["severity"] == "high" for f in findings))

    def test_defender_realtime_off_and_old_signatures(self):
        sec = clean_security()
        sec["defender"].update(
            {"antivirus": True, "service": True, "realtime": False, "signature_age": 30, "signature_version": "1.0.0"}
        )
        findings, _, _ = self.run_check(security=sec)
        titles = {f["title"]: f for f in findings}
        self.assertIn("Защита в реальном времени отключена", titles)
        self.assertEqual(titles["Защита в реальном времени отключена"]["severity"], "high")
        self.assertIn("Устаревшие базы Microsoft Defender", titles)
        self.assertEqual(titles["Устаревшие базы Microsoft Defender"]["severity"], "medium")
        self.assertIn("30", titles["Устаревшие базы Microsoft Defender"]["detail"])

    def test_defender_policy_and_smartscreen_off(self):
        sec = clean_security()
        sec["defender"] = {"available": False}
        findings, _, _ = self.run_check(
            security=sec,
            registry={"DisableAntiSpyware": (1, 4), "SmartScreenEnabled": ("Off", 1)},
        )
        by_action = {f["fix"]["action"]: f for f in findings if f.get("fix")}
        self.assertIn("remove_defender_policy", by_action)
        self.assertEqual(by_action["remove_defender_policy"]["severity"], "high")
        self.assertIn("enable_smartscreen", by_action)
        self.assertEqual(by_action["enable_smartscreen"]["severity"], "medium")

    def test_disabled_defender_policy_zero_is_ignored(self):
        sec = clean_security()
        sec["defender"] = {"available": False}
        findings, _, _ = self.run_check(
            security=sec,
            registry={"DisableAntiSpyware": (0, 4), "SmartScreenEnabled": ("Warn", 1)},
        )
        self.assertEqual(findings, [])

    # --- services ---------------------------------------------------------
    def test_suspicious_services_are_reported(self):
        services = [
            {"name": "GoodSvc", "display_name": "Good", "binpath": r"C:\Windows\System32\spoolsv.exe"},
            {"name": "PubSvc", "display_name": "Public Helper", "binpath": r'"C:\Users\Public\helper.exe" -run'},
            {"name": "GoneSvc", "display_name": "Missing", "binpath": r'"C:\totalityX_missing\svc.exe" -k'},
            {"name": "InterpSvc", "display_name": "Script Svc",
             "binpath": r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -enc AAAA'},
            {"name": "CmdSvc", "display_name": "Cmd Svc", "binpath": r"C:\Windows\System32\cmd.exe /c C:\x.bat"},
            {"name": "EmptySvc", "display_name": "Empty", "binpath": ""},
        ]
        findings, stats, _ = self.run_check(services=services)
        self.assertEqual(stats["services"], 6)
        titles = {f["title"]: f for f in findings}
        self.assertEqual(len(findings), 4)
        self.assertTrue(all(f["severity"] == "medium" and f["category"] == "Службы" for f in findings))
        self.assertIn("Подозрительная служба: Public Helper", titles)
        self.assertIn("пользовательской или временной", titles["Подозрительная служба: Public Helper"]["detail"])
        self.assertIn("Подозрительная служба: Missing", titles)
        self.assertIn("не найден", titles["Подозрительная служба: Missing"]["detail"])
        self.assertIn("Подозрительная служба: Script Svc", titles)
        self.assertIn("интерпретатор", titles["Подозрительная служба: Script Svc"]["detail"])
        self.assertIn("Подозрительная служба: Cmd Svc", titles)
        self.assertIn("интерпретатор", titles["Подозрительная служба: Cmd Svc"]["detail"])

    # --- scheduled tasks ----------------------------------------------------
    def test_suspicious_tasks_are_reported(self):
        tasks = [
            {"name": r"\Vendor\Cleanup", "path": r"\Vendor\\",
             "execute": r"C:\Windows\System32\cleanmgr.exe", "arguments": "/sagerun:1"},
            {"name": r"\Updater\Task", "path": r"\Updater\\",
             "execute": "powershell.exe", "arguments": "-NoProfile -EncodedCommand SQBFAFgA"},
            {"name": r"\Dropper\Task", "path": r"\Dropper\\",
             "execute": "mshta.exe", "arguments": "http://example.invalid/x.hta"},
            {"name": r"\NoAction\Task", "path": r"\NoAction\\", "execute": "", "arguments": ""},
        ]
        findings, stats, _ = self.run_check(tasks=tasks)
        self.assertEqual(stats["tasks"], 4)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["severity"] == "high" and f["category"] == "Планировщик" for f in findings))
        titles = [f["title"] for f in findings]
        self.assertTrue(any("Updater\\Task" in t for t in titles))
        self.assertTrue(any("Dropper\\Task" in t for t in titles))

    # --- resilience ---------------------------------------------------------
    def test_scheduler_failure_keeps_other_results(self):
        r = restrictions.Restriction(
            kind="basic", rid="disable_regedit", name="DisableRegistryTools", description="Блокировка редактора реестра",
            key=restrictions.P + r"\System", hive="HKCU", disable_value=0, value_data=1,
        )
        findings, stats, _ = self.run_check(found_restrictions=[r], tasks_error=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "Ограничения")
        self.assertIsNone(stats["tasks"])

    def test_action_journal_records_scope(self):
        self.run_check(hosts_text="127.0.0.1 localhost\n", services=[], tasks=[])
        from totalityx.core import logger

        entries = logger.read_actions(limit=5)
        self.assertTrue(entries, "журнал действий должен содержать запись о проверке")
        self.assertEqual(entries[0]["action"], "Быстрая проверка")
        self.assertIn("найдено: 0", entries[0]["details"])
        self.assertIn("проверено:", entries[0]["details"])
        self.assertIn("hosts 1", entries[0]["details"])


if __name__ == "__main__":
    unittest.main()
