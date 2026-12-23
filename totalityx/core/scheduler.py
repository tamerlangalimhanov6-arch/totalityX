"""Windows Task Scheduler access through PowerShell ScheduledTasks module."""
from __future__ import annotations

from .logger import get_logger, log_action
from .ps import as_list, ps_json, ps_quote, run_powershell

log = get_logger("scheduler")

STATE_RU = {
    "Ready": "Готова",
    "Running": "Выполняется",
    "Disabled": "Отключена",
    "Queued": "В очереди",
    "Unknown": "Неизвестно",
}

_PS_LIST = r"""
Get-ScheduledTask | ForEach-Object {
  $t = $_
  [pscustomobject]@{
    Name = $t.TaskName
    Path = $t.TaskPath
    State = [string]$t.State
    Author = $t.Author
    Description = $t.Description
    Execute = (($t.Actions | ForEach-Object { $_.Execute }) -join ' ; ')
    Arguments = (($t.Actions | ForEach-Object { $_.Arguments }) -join ' ; ')
    Actions = (($t.Actions | ForEach-Object { (($_.Execute) + ' ' + ($_.Arguments)).Trim() }) -join ' ; ')
    Triggers = (($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace 'MSFT_Task','' -replace 'Trigger','' }) -join ', ')
  }
}
"""


def list_tasks(timeout: int = 60) -> list[dict]:
    raw = ps_json(_PS_LIST, timeout=timeout)
    tasks: list[dict] = []
    for item in as_list(raw):
        if not isinstance(item, dict):
            continue
        path = item.get("Path") or "\\"
        name = item.get("Name") or ""
        state = item.get("State") or "Unknown"
        full = path + name if path.endswith("\\") else path + "\\" + name
        tasks.append(
            {
                "name": name,
                "path": path,
                "full_name": full,
                "state": state,
                "state_ru": STATE_RU.get(state, state),
                "enabled": state != "Disabled",
                "author": (item.get("Author") or "").strip(),
                "description": (item.get("Description") or "").strip(),
                "execute": (item.get("Execute") or "").strip(),
                "arguments": (item.get("Arguments") or "").strip(),
                "actions": (item.get("Actions") or "").strip(),
                "triggers": (item.get("Triggers") or "").strip(),
            }
        )
    tasks.sort(key=lambda t: (t["path"].lower(), t["name"].lower()))
    return tasks


def task_action(task: dict, action: str, timeout: int = 30) -> tuple[bool, str]:
    name = task.get("name", "")
    path = task.get("path", "\\")
    if not name:
        return False, "Не указано имя задачи"
    name_q = ps_quote(name)
    path_q = ps_quote(path)
    if action == "run":
        script = f"Start-ScheduledTask -TaskName {name_q} -TaskPath {path_q}"
        label = "Запуск задачи"
    elif action == "stop":
        script = f"Stop-ScheduledTask -TaskName {name_q} -TaskPath {path_q}"
        label = "Остановка задачи"
    elif action == "enable":
        script = f"Enable-ScheduledTask -TaskName {name_q} -TaskPath {path_q} | Out-Null"
        label = "Включение задачи"
    elif action == "disable":
        script = f"Disable-ScheduledTask -TaskName {name_q} -TaskPath {path_q} | Out-Null"
        label = "Отключение задачи"
    elif action == "delete":
        script = f"Unregister-ScheduledTask -TaskName {name_q} -TaskPath {path_q} -Confirm:$false"
        label = "Удаление задачи"
    else:
        return False, f"Неизвестное действие: {action}"
    try:
        run_powershell(script, timeout=timeout)
        log_action(label, task.get("full_name") or name)
        return True, "Готово"
    except Exception as exc:
        log_action(label, f"{task.get('full_name') or name}: {exc}", ok=False)
        return False, str(exc)
