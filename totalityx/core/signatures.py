"""Built-in offline signature database for the totalityX file scanner.

The database is intentionally small and transparent: exact SHA-256 hashes of
well-known malware samples, byte/string markers of common malware families and
hack-tools, filename masks and heuristics.  It is *not* a replacement for a
full antivirus engine with daily signature updates, but it works completely
offline and gives explainable results.

The EICAR test string is assembled from parts so that the source file itself
never contains the contiguous 68-byte test pattern (some antivirus products
quarantine files that embed it verbatim).
"""
from __future__ import annotations

DB_VERSION = "2026.12.1"

# ---------------------------------------------------------------------------
# EICAR antivirus test file (harmless by design)
# ---------------------------------------------------------------------------

_EICAR_HEAD = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
_EICAR_TAIL = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_TEST_STRING = _EICAR_HEAD + _EICAR_TAIL  # exactly 68 bytes
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
WANNACRY_SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"

# SHA-256 -> rule.  A match means the whole file hashes to the same value.
HASH_SIGNATURES: dict[str, dict] = {
    EICAR_SHA256: {
        "id": "eicar_sha256",
        "name": "EICAR-Test-File (тестовый вирус)",
        "severity": "high",
        "category": "Сигнатура",
        "description": "SHA-256 файла совпадает с эталонным тестовым файлом EICAR (безвреден, применяется для проверки сканеров).",
    },
    WANNACRY_SHA256: {
        "id": "wannacry_sha256",
        "name": "WannaCry (шифровальщик)",
        "severity": "high",
        "category": "Сигнатура",
        "description": "SHA-256 файла совпадает с известным образцом сетевого червя-шифровальщика WannaCry (WCry).",
    },
}

# Content rules: every rule matches when ANY of its byte patterns is found.
# Matching is case-insensitive for ASCII.
CONTENT_RULES: list[dict] = [
    {
        "id": "eicar",
        "name": "EICAR-Test-File (тестовый вирус)",
        "severity": "high",
        "category": "Сигнатура",
        "description": "Найдена строка эталонного тестового файла EICAR — безопасный эталон для проверки антивирусного сканера.",
        "patterns": (EICAR_TEST_STRING,),
    },
    {
        "id": "wannacry_markers",
        "name": "WannaCry / WanaDecryptor (шифровальщик)",
        "severity": "high",
        "category": "Сигнатура",
        "description": "Найдены характерные строки червя-шифровальщика WannaCry (окно WanaDecryptor или домен-переключатель).",
        "patterns": (
            b"@WanaDecryptor@",
            b"iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com",
        ),
    },
    {
        "id": "mimikatz_markers",
        "name": "Mimikatz (кража учётных данных)",
        "severity": "high",
        "category": "Сигнатура",
        "description": "Найдены строки утилиты Mimikatz для извлечения паролей и хэшей (sekurlsa / lsadump).",
        "patterns": (
            b"sekurlsa::logonpasswords",
            b"lsadump::sam",
        ),
    },
    {
        "id": "php_webshell",
        "name": "Веб-оболочка (PHP)",
        "severity": "high",
        "category": "Сигнатура",
        "description": "Конструкция PHP, выполняющая код из параметров HTTP-запроса, — типичная веб-оболочка для удалённого управления сайтом.",
        "patterns": (
            b"eval($_POST",
            b"eval($_GET",
            b"eval($_REQUEST",
            b"assert($_POST",
            b"assert($_REQUEST",
            b"base64_decode($_POST",
            b"base64_decode($_REQUEST",
            b"shell_exec($_GET",
            b"system($_GET",
            b"passthru($_GET",
        ),
    },
    {
        "id": "shadow_copy_delete",
        "name": "Команда удаления теневых копий",
        "severity": "medium",
        "category": "Эвристика",
        "description": "Команда уничтожения теневых копий или каталога резервных копий — типичный приём программ-вымогателей.",
        "patterns": (
            b"vssadmin delete shadows",
            b"vssadmin.exe delete shadows",
            b"wmic shadowcopy delete",
            b"delete shadows /all /quiet",
            b"wbadmin delete catalog",
        ),
    },
]

# Filename masks (fnmatch against the lower-cased base name).
NAME_RULES: list[dict] = [
    {
        "id": "wannacry_names",
        "name": "WannaCry (шифровальщик)",
        "severity": "high",
        "category": "Маска имени",
        "description": "Имя файла совпадает с компонентом червя-шифровальщика WannaCry.",
        "masks": ("tasksche.exe", "taskdl.exe", "taskse.exe", "@wanadecryptor@.exe"),
    },
    {
        "id": "mimikatz_names",
        "name": "Mimikatz (хакерская утилита)",
        "severity": "high",
        "category": "Маска имени",
        "description": "Имя файла характерно для утилиты Mimikatz (переименованные копии выявляются по строкам внутри файла).",
        "masks": ("mimikatz*.exe", "mimikatz*.dll"),
    },
    {
        "id": "ransom_notes",
        "name": "Записка программы-вымогателя",
        "severity": "medium",
        "category": "Маска имени",
        "description": "Имя файла характерно для записок шифровальщиков. Откройте его только как текст и не запускайте вложенные файлы.",
        "masks": (
            "*decrypt*instructions*.txt",
            "*how*to*decrypt*.txt",
            "*how*to*decrypt*.html",
            "*restore*my*files*.txt",
            "*readme*decrypt*.txt",
            "*files*encrypted*.txt",
        ),
    },
    {
        "id": "masquerade_typos",
        "name": "Маскировка под системный процесс",
        "severity": "medium",
        "category": "Маска имени",
        "description": "Имя имитирует системный файл Windows (опечатка или замена символа).",
        "masks": ("svch0st.exe", "scvhost.exe", "svchosts.exe", "lsasss.exe", "csrsss.exe"),
    },
]

# Extensions checked by the quick scan (and inside archives in quick mode).
DANGEROUS_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".com", ".scr", ".pif", ".cpl", ".msc", ".msi", ".msp", ".mst",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".lnk", ".url", ".reg", ".inf", ".sys", ".drv", ".dll", ".ocx", ".ax",
    ".jar", ".xll", ".xlam", ".xlsm", ".xlsb", ".xltm", ".docm", ".dotm", ".pptm",
    ".potm", ".ppsm", ".ppam", ".application", ".appref-ms", ".gadget", ".jnlp",
    ".shb", ".shs", ".vb", ".ws", ".vxd", ".chm", ".hlp", ".diagcab", ".scf",
})

# Script files analysed by the script heuristics.
SCRIPT_EXTENSIONS: frozenset[str] = frozenset({
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".bat", ".cmd", ".vb", ".ws",
})

# Extensions commonly used as "cover" for double-extension tricks (report.pdf.exe).
DOUBLE_EXTENSION_LURES: frozenset[str] = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "ods", "txt", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "heic", "mp3", "wav", "flac",
    "mp4", "avi", "mkv", "mov", "wmv", "zip", "rar", "7z", "iso", "htm", "html", "mht",
})

# Names of Windows system binaries: seeing them outside the Windows folder is suspicious.
SYSTEM_FILE_NAMES: frozenset[str] = frozenset({
    "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "wininit.exe",
    "smss.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe",
    "rundll32.exe", "regsvr32.exe",
})

# Section names used by popular packers/protectors (compared in upper case).
PACKER_SECTIONS: dict[str, tuple[str, ...]] = {
    "UPX": ("UPX0", "UPX1", "UPX2", "UPX!", ".UPX0", ".UPX1"),
    "MPRESS": ("MPRESS1", "MPRESS2"),
    "ASPack": (".ASPACK", ".ADATA"),
    "PECompact": ("PEC2", "PEC2TO", "PECTO"),
    "Themida / WinLicense": (".THEMIDA", ".WINLICE"),
    "VMProtect": (".VMP0", ".VMP1"),
    "Enigma Protector": (".ENIGMA1", ".ENIGMA2"),
    "NsPack": (".NSP0", ".NSP1", ".NSP2"),
    "Petite": (".PETITE",),
    "FSG": ("FSG!",),
    "MEW": ("MEW",),
}


def content_pattern_count() -> int:
    return sum(len(rule["patterns"]) for rule in CONTENT_RULES)


def db_summary() -> str:
    """One-line human-readable description of the built-in database for the UI."""
    return (
        f"Встроенная база сигнатур {DB_VERSION}: {len(HASH_SIGNATURES)} SHA-256, "
        f"{content_pattern_count()} шаблонов содержимого, {len(NAME_RULES)} масок имён "
        f"+ эвристики PE, скриптов и имён файлов."
    )
