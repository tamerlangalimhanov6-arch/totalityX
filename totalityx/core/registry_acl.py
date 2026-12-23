"""Fallback: take ownership and remove Deny ACLs from a registry key (via PowerShell/.NET)."""
from __future__ import annotations

from .logger import get_logger
from .ps import ps_quote, run_powershell

log = get_logger("registry_acl")

_HIVE_TYPES = {
    "HKLM": "LocalMachine",
    "HKCU": "CurrentUser",
    "HKCR": "ClassesRoot",
    "HKU": "Users",
}

_SCRIPT = r"""
$src = @"
using System;
using System.Runtime.InteropServices;
public static class TxPriv {
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint acc, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr ret);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [StructLayout(LayoutKind.Sequential, Pack=1)] struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
  public static void Enable(string name) {
    IntPtr tok;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) throw new System.ComponentModel.Win32Exception();
    TokPriv1Luid tp; tp.Count = 1; tp.Luid = 0; tp.Attr = 2;
    if (!LookupPrivilegeValue(null, name, ref tp.Luid)) throw new System.ComponentModel.Win32Exception();
    if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
  }
}
"@
Add-Type -TypeDefinition $src
[TxPriv]::Enable("SeTakeOwnershipPrivilege")
[TxPriv]::Enable("SeRestorePrivilege")
[TxPriv]::Enable("SeBackupPrivilege")

$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::__HIVE__, [Microsoft.Win32.RegistryView]::Registry64)
$path = __PATH__
$key = $null
try {
  $key = $base.OpenSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
} catch { $key = $null }
if (-not $key) {
  $ownKey = $base.OpenSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
  if (-not $ownKey) { throw "Не удалось открыть раздел реестра: $path" }
  $ownAcl = $ownKey.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
  $ownAcl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  $ownKey.SetAccessControl($ownAcl)
  $ownKey.Close()
  $rights = [System.Security.AccessControl.RegistryRights]::ChangePermissions -bor [System.Security.AccessControl.RegistryRights]::ReadPermissions
  $key = $base.OpenSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
  if (-not $key) { throw "Не удалось открыть раздел после смены владельца: $path" }
}
$acl = $key.GetAccessControl()
$rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
foreach ($rule in $rules) {
  if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny) {
    [void]$acl.RemoveAccessRule($rule)
  }
}
foreach ($sidStr in @('S-1-5-32-544', 'S-1-5-18')) {
  $sid = New-Object System.Security.Principal.SecurityIdentifier($sidStr)
  $rule = New-Object System.Security.AccessControl.RegistryAccessRule($sid, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.InheritanceFlags]::ContainerInherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)
  $acl.SetAccessRule($rule)
}
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$ruleMe = New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.InheritanceFlags]::ContainerInherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)
$acl.SetAccessRule($ruleMe)
$key.SetAccessControl($acl)
$key.Close()
"""


def acl_unlock_key(hive: str, key_path: str) -> None:
    """Remove Deny ACL entries on a registry key, taking ownership if necessary."""
    hive_type = _HIVE_TYPES.get(hive.upper())
    if not hive_type:
        raise ValueError(f"Неизвестная ветка реестра: {hive}")
    script = _SCRIPT.replace("__HIVE__", hive_type).replace("__PATH__", ps_quote(key_path))
    try:
        run_powershell(script, timeout=40)
        log.info("ACL unlocked for %s\\%s", hive, key_path)
    except Exception:
        log.exception("ACL unlock failed for %s\\%s", hive, key_path)
        raise
