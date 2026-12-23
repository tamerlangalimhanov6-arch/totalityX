"""PE structure, Windows version resource and Authenticode helpers.

Used by the deep file check (:mod:`totalityx.core.filecheck`) to build a
detailed report about an executable: sections with entropy and permissions,
imports, compile timestamp, version metadata and the digital signature.

All functions are defensive: malformed files and unavailable Windows APIs
degrade to empty values instead of raising.
"""
from __future__ import annotations

import ctypes
import os
import struct
from datetime import datetime, timedelta, timezone

from . import scanner
from .logger import get_logger

log = get_logger("peinfo")

MACHINE_LABELS = {
    0x14C: "x86 (32-бит)",
    0x8664: "x64 (64-бит)",
    0xAA64: "ARM64",
    0x1C0: "ARM",
    0x1C4: "ARMv7 (Thumb-2)",
    0x200: "IA-64",
    0xEBC: "EFI Byte Code",
}
SUBSYSTEM_LABELS = {
    1: "Нативная (драйвер)",
    2: "Windows GUI (оконное приложение)",
    3: "Windows CUI (консольное приложение)",
    5: "OS/2 CUI",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows Boot Application",
}
FILE_CHARACTERISTICS = (
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
)
DLL_CHARACTERISTICS = (
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE (ASLR)"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT (DEP)"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
)
SECTION_KINDS = (
    (0x00000020, "Код"),
    (0x00000040, "Данные"),
    (0x00000080, "BSS"),
    (0x00000200, "Информация"),
)
# APIs that deserve attention in the "interesting imports" list. They do not
# change the verdict by themselves (many legitimate programs import them).
SUSPICIOUS_IMPORTS = {
    "virtualallocex": "выделение памяти в другом процессе",
    "virtualprotectex": "изменение защиты памяти другого процесса",
    "writeprocessmemory": "запись в память другого процесса",
    "readprocessmemory": "чтение памяти другого процесса",
    "createremotethread": "запуск кода в другом процессе",
    "createremotethreadex": "запуск кода в другом процессе",
    "ntunmapviewofsection": "выгрузка секции процесса (process hollowing)",
    "queueuserapc": "внедрение через APC",
    "setwindowshookexa": "глобальный перехват ввода (кейлоггер)",
    "setwindowshookexw": "глобальный перехват ввода (кейлоггер)",
    "getasynckeystate": "чтение состояния клавиш (кейлоггер)",
    "getkeyboardstate": "чтение состояния клавиатуры",
    "keybd_event": "эмуляция нажатий клавиш",
    "adjusttokenprivileges": "повышение привилегий процесса",
    "lookupprivilegevaluea": "поиск привилегии (SeDebugPrivilege и др.)",
    "lookupprivilegevaluew": "поиск привилегии (SeDebugPrivilege и др.)",
    "urldownloadtofilea": "загрузка файла из сети",
    "urldownloadtofilew": "загрузка файла из сети",
    "internetopenurl": "загрузка данных из сети",
    "internetopenurla": "загрузка данных из сети",
    "winexec": "запуск программы",
    "shellexecutea": "запуск программы",
    "shellexecutew": "запуск программы",
    "createprocessa": "запуск процесса",
    "createprocessw": "запуск процесса",
    "cryptencrypt": "шифрование данных (шифровальщик)",
    "cryptgenkey": "генерация ключа шифрования",
    "regsetvalueexa": "изменение реестра",
    "regsetvalueexw": "изменение реестра",
}

ENTROPY_SAMPLE_BYTES = 256 * 1024
MAX_IMPORT_DLLS = 32
MAX_IMPORT_FUNCS_PER_DLL = 24
MAX_IMPORT_DESCRIPTORS = 64

# --- Authenticode / WinTrust constants -------------------------------------

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_NONE = 0x00000010
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000

CERT_QUERY_OBJECT_FILE = 1
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 0x00000400
CERT_QUERY_FORMAT_FLAG_BINARY = 0x00000002
X509_ASN_ENCODING = 0x00000001
PKCS_7_ASN_ENCODING = 0x00010000
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
CERT_NAME_ISSUER_FLAG = 0x1
CERT_SHA1_HASH_PROP_ID = 3
CMSG_SIGNER_INFO_PARAM = 6

SIGNATURE_STATUS = {
    0x00000000: ("valid", "Подпись действительна"),
    0x800B0100: ("unsigned", "Файл не подписан (действующая цифровая подпись отсутствует)"),
    0x800B0003: ("unsigned", "Цифровая подпись отсутствует или не распознана"),
    0x800B0101: ("invalid", "Срок действия сертификата подписи истёк или ещё не наступил"),
    0x800B0109: ("invalid", "Корневой сертификат подписи не является доверенным"),
    0x800B010A: ("invalid", "Не удалось построить цепочку сертификатов"),
    0x800B010C: ("invalid", "Сертификат подписи отозван"),
    0x800B0111: ("invalid", "Сертификат подписи явно не доверенный"),
    0x80096010: ("invalid", "Подпись не соответствует содержимому файла (файл изменён)"),
    0x80092003: ("invalid", "Ошибка чтения файла при проверке подписи"),
    0x800B0004: ("invalid", "Субъект подписи не является доверенным"),
    0x800B010E: ("invalid", "Проверка отзыва сертификата не дала результата"),
}


def _u16(data: bytes, off: int) -> int | None:
    if off < 0 or off + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int | None:
    if off < 0 or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int) -> int | None:
    if off < 0 or off + 8 > len(data):
        return None
    return struct.unpack_from("<Q", data, off)[0]


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 for empty data)."""
    if not data:
        return 0.0
    import math

    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def _rva_to_offset(sections: list[dict], rva: int) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + span:
            off = sec["raw_pointer"] + (rva - va)
            if off >= 0:
                return off
    return None


def _read_cstr(read_at, offset: int | None, limit: int = 256) -> str | None:
    if offset is None or offset < 0:
        return None
    raw = read_at(offset, limit)
    if not raw:
        return None
    raw = raw.split(b"\x00", 1)[0]
    if not raw:
        return None
    return raw.decode("latin-1", "replace").strip()[:limit]


def _parse_imports(sections: list[dict], is64: bool, import_rva: int, read_at) -> tuple[list[dict], bool]:
    dlls: list[dict] = []
    if not import_rva:
        return dlls, False
    off = _rva_to_offset(sections, import_rva)
    if off is None:
        return dlls, False
    entry_size = 8 if is64 else 4
    ordinal_flag = (1 << 63) if is64 else (1 << 31)
    rva_mask = 0xFFFFFFFFFFFFFFFF if is64 else 0x7FFFFFFF
    truncated = False
    for i in range(MAX_IMPORT_DESCRIPTORS):
        raw = read_at(off + i * 20, 20)
        if len(raw) < 20:
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack("<IIIII", raw)
        if not (oft or _ts or _fwd or name_rva or ft):
            break
        if len(dlls) >= MAX_IMPORT_DLLS:
            truncated = True
            break
        name = _read_cstr(read_at, _rva_to_offset(sections, name_rva), 256) or f"<RVA 0x{name_rva:X}>"
        funcs: list[str] = []
        total = 0
        thunk_rva = oft or ft
        thunk_off = _rva_to_offset(sections, thunk_rva) if thunk_rva else None
        if thunk_off is not None:
            for j in range(1024):
                data = read_at(thunk_off + j * entry_size, entry_size)
                if len(data) < entry_size:
                    break
                value = int.from_bytes(data, "little")
                if value == 0:
                    break
                total += 1
                if len(funcs) >= MAX_IMPORT_FUNCS_PER_DLL:
                    continue
                if value & ordinal_flag:
                    funcs.append(f"#{value & 0xFFFF} (ordinal)")
                    continue
                fn_rva = value & rva_mask
                fn_off = _rva_to_offset(sections, fn_rva)
                if fn_off is None:
                    funcs.append(f"<RVA 0x{fn_rva:X}>")
                    continue
                hint = read_at(fn_off, 2)
                fn_name = _read_cstr(read_at, fn_off + 2, 128) if len(hint) == 2 else None
                funcs.append(fn_name or f"<RVA 0x{fn_rva:X}>")
        dlls.append({
            "name": name,
            "functions": funcs,
            "functions_total": total,
            "truncated": total > len(funcs),
        })
    return dlls, truncated


def _format_reason(code: int) -> str:
    info = SIGNATURE_STATUS.get(code)
    if info:
        return info[1]
    return f"Не удалось проверить подпись (код 0x{code:08X})"


def _filetime_to_datetime(ticks: int) -> datetime | None:
    if ticks <= 0:
        return None
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)
    except (OverflowError, ValueError):
        return None


def _iso_utc(dt: datetime | None) -> str:
    if dt is None:
        return ""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# Authenticode (WinVerifyTrust + CryptQueryObject)
# ---------------------------------------------------------------------------

class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _make_guid(text: str) -> _GUID:
    import uuid

    u = uuid.UUID(text)
    guid = _GUID()
    guid.Data1 = u.time_low
    guid.Data2 = u.time_mid
    guid.Data3 = u.time_hi_version
    for i, b in enumerate(u.bytes[8:]):
        guid.Data4[i] = b
    return guid


_WINTRUST_ACTION_GENERIC_VERIFY_V2 = _make_guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee")


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("pcwszFilePath", ctypes.c_wchar_p),
        ("hFile", ctypes.c_void_p),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", ctypes.c_uint32),
        ("fdwRevocationChecks", ctypes.c_uint32),
        ("dwUnionChoice", ctypes.c_uint32),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", ctypes.c_uint32),
        ("hWVTStateData", ctypes.c_void_p),
        ("pwszURLReference", ctypes.c_void_p),
        ("dwProvFlags", ctypes.c_uint32),
        ("dwUIContext", ctypes.c_uint32),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_void_p)]


class _ALG_ID(ctypes.Structure):
    _fields_ = [("pszObjId", ctypes.c_char_p), ("Parameters", _BLOB)]


class _CMSG_SIGNER_INFO_HEAD(ctypes.Structure):
    _fields_ = [
        ("dwVersion", ctypes.c_uint32),
        ("Issuer", _BLOB),
        ("SerialNumber", _BLOB),
    ]


class _CERT_INFO_HEAD(ctypes.Structure):
    _fields_ = [
        ("dwVersion", ctypes.c_uint32),
        ("SerialNumber", _BLOB),
        ("SignatureAlgorithm", _ALG_ID),
        ("Issuer", _BLOB),
        ("NotBefore", ctypes.c_uint64),  # FILETIME stored as 64 bits
        ("NotAfter", ctypes.c_uint64),
        ("Subject", _BLOB),
    ]


class _CERT_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", ctypes.c_uint32),
        ("pbCertEncoded", ctypes.c_void_p),
        ("cbCertEncoded", ctypes.c_uint32),
        ("pCertInfo", ctypes.POINTER(_CERT_INFO_HEAD)),
        ("hCertStore", ctypes.c_void_p),
    ]


def _winverifytrust_code(path: str) -> int | None:
    try:
        wintrust = ctypes.WinDLL("wintrust")
        fn = wintrust.WinVerifyTrust
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_void_p]
        fn.restype = ctypes.c_int32
    except Exception:  # pragma: no cover - only on non-Windows
        return None
    file_info = _WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = path
    file_info.hFile = None
    file_info.pgKnownSubject = None
    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice = WTD_UI_NONE
    data.fdwRevocationChecks = WTD_REVOKE_NONE
    data.dwUnionChoice = WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = WTD_STATEACTION_VERIFY
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
    data.dwUIContext = 0
    data.pSignatureSettings = None
    try:
        result = int(fn(None, ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data)))
        code = result & 0xFFFFFFFF
    except Exception:  # pragma: no cover - defensive
        log.debug("WinVerifyTrust failed", exc_info=True)
        return None
    finally:
        data.dwStateAction = WTD_STATEACTION_CLOSE
        try:
            fn(None, ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data))
        except Exception:  # pragma: no cover
            pass
    return code


def _blob_bytes(blob: _BLOB) -> bytes:
    if not blob.cbData or not blob.pbData:
        return b""
    try:
        return ctypes.string_at(blob.pbData, int(blob.cbData))
    except Exception:
        return b""


def _cert_name(cert: ctypes.c_void_p, issuer: bool) -> str:
    try:
        crypt32 = ctypes.WinDLL("crypt32")
        fn = crypt32.CertGetNameStringW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                       ctypes.c_wchar_p, ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
        flags = CERT_NAME_ISSUER_FLAG if issuer else 0
        needed = int(fn(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, None, 0))
        if needed <= 1:
            return ""
        buf = ctypes.create_unicode_buffer(needed + 1)
        got = int(fn(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, buf, needed + 1))
        return buf.value[:300] if got else ""
    except Exception:
        return ""


def _cert_thumbprint(cert: ctypes.c_void_p) -> str:
    try:
        crypt32 = ctypes.WinDLL("crypt32")
        fn = crypt32.CertGetCertificateContextProperty
        fn.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        fn.restype = ctypes.c_int32
        size = ctypes.c_uint32(0)
        if not fn(cert, CERT_SHA1_HASH_PROP_ID, None, ctypes.byref(size)) or size.value == 0 or size.value > 64:
            return ""
        buf = (ctypes.c_ubyte * size.value)()
        if not fn(cert, CERT_SHA1_HASH_PROP_ID, buf, ctypes.byref(size)):
            return ""
        return bytes(buf[: size.value]).hex()
    except Exception:
        return ""


def _extract_signer(path: str) -> dict | None:
    """Read the embedded PKCS#7 signer certificate from an Authenticode-signed file."""
    if os.name != "nt":
        return None
    try:
        crypt32 = ctypes.WinDLL("crypt32")
    except Exception:  # pragma: no cover
        return None

    def _bind(name, argtypes, restype):
        fn = getattr(crypt32, name)
        fn.argtypes = argtypes
        fn.restype = restype
        return fn

    try:
        query = _bind("CryptQueryObject", [
            ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ], ctypes.c_int32)
        close_store = _bind("CertCloseStore", [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int32)
        msg_get = _bind("CryptMsgGetParam", [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
        ], ctypes.c_int32)
        msg_close = _bind("CryptMsgClose", [ctypes.c_void_p], ctypes.c_int32)
        enum_cert = _bind("CertEnumCertificatesInStore", [ctypes.c_void_p, ctypes.c_void_p],
                          ctypes.POINTER(_CERT_CONTEXT))
        free_cert = _bind("CertFreeCertificateContext", [ctypes.c_void_p], ctypes.c_int32)
    except Exception:
        return None

    encoding = ctypes.c_uint32(0)
    content_type = ctypes.c_uint32(0)
    fmt_type = ctypes.c_uint32(0)
    h_store = ctypes.c_void_p()
    h_msg = ctypes.c_void_p()
    ctx = ctypes.c_void_p()
    path_buf = ctypes.create_unicode_buffer(path)
    ok = query(
        CERT_QUERY_OBJECT_FILE, ctypes.cast(path_buf, ctypes.c_void_p),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
        ctypes.byref(encoding), ctypes.byref(content_type), ctypes.byref(fmt_type),
        ctypes.byref(h_store), ctypes.byref(h_msg), ctypes.byref(ctx),
    )
    if not ok:
        return None
    # The message handle is passed in ppvContext for embedded PKCS#7 on modern Windows.
    message = ctx.value or h_msg.value
    signer_info: dict | None = None
    cert_result: dict | None = None
    try:
        if message:
            size = ctypes.c_uint32(0)
            if msg_get(message, CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(size)) and 0 < size.value <= 65536:
                raw = ctypes.create_string_buffer(size.value)
                if msg_get(message, CMSG_SIGNER_INFO_PARAM, 0, raw, ctypes.byref(size)):
                    info = _CMSG_SIGNER_INFO_HEAD.from_buffer_copy(raw.raw[: ctypes.sizeof(_CMSG_SIGNER_INFO_HEAD)])
                    signer_info = {
                        "serial": _blob_bytes(info.SerialNumber),
                        "issuer": _blob_bytes(info.Issuer),
                    }
        if h_store.value:
            # Enumerate certificates in the embedded PKCS#7 store. Passing a context back to
            # CertEnumCertificatesInStore frees it, so ownership is tracked explicitly here.
            prev_ptr = None       # owned by the enumeration loop
            first_addr = None     # first certificate seen (fallback), still owned by us
            chosen_addr = None
            chosen_info: tuple[int, int] = (0, 0)
            for _ in range(32):
                cur = enum_cert(h_store, ctypes.c_void_p(prev_ptr) if prev_ptr else None)
                prev_ptr = None
                if not cur:
                    break
                cur_addr = ctypes.cast(cur, ctypes.c_void_p).value
                ci = cur.contents.pCertInfo.contents
                serial = _blob_bytes(ci.SerialNumber)
                issuer = _blob_bytes(ci.Issuer)
                matched = signer_info is not None and serial == signer_info["serial"] and issuer == signer_info["issuer"]
                if first_addr is None:
                    first_addr = cur_addr
                if matched:
                    chosen_addr = cur_addr
                    break
                prev_ptr = cur_addr
            if chosen_addr is None and first_addr is not None:
                chosen_addr = first_addr
                first_addr = None
            if prev_ptr and prev_ptr != chosen_addr and prev_ptr != first_addr:
                free_cert(ctypes.c_void_p(prev_ptr))
            if first_addr and first_addr != chosen_addr:
                free_cert(ctypes.c_void_p(first_addr))
            if chosen_addr is not None:
                ctx_obj = _CERT_CONTEXT.from_address(chosen_addr)
                cif = ctx_obj.pCertInfo.contents
                cert_result = {
                    "signer": _cert_name(ctypes.c_void_p(chosen_addr), issuer=False),
                    "issuer": _cert_name(ctypes.c_void_p(chosen_addr), issuer=True),
                    "thumbprint": _cert_thumbprint(ctypes.c_void_p(chosen_addr)),
                    "not_before": _iso_utc(_filetime_to_datetime(int(cif.NotBefore))),
                    "not_after": _iso_utc(_filetime_to_datetime(int(cif.NotAfter))),
                }
                free_cert(ctypes.c_void_p(chosen_addr))
        if h_msg.value and h_msg.value != message:
            msg_close(h_msg)
        if message:
            msg_close(message)
        if h_store.value:
            close_store(h_store, 0)
    except Exception:  # pragma: no cover - defensive
        log.debug("Extracting signer certificate failed", exc_info=True)
    if cert_result is None:
        return None
    return {k: v for k, v in cert_result.items() if v}


def verify_signature(path: str) -> dict:
    """Return Authenticode verification info for a file on disk.

    Revocation is not checked over the network (cache only) so the call is
    fast and offline-friendly.
    """
    result = {
        "state": "unknown",
        "label": "Не удалось проверить подпись",
        "code": None,
        "trusted": False,
        "signer": "",
        "issuer": "",
        "thumbprint": "",
        "not_before": "",
        "not_after": "",
        "offline_revocation": True,
    }
    if os.name != "nt":
        result["label"] = "Проверка подписи доступна только в Windows"
        return result
    code = _winverifytrust_code(path)
    if code is None:
        result["label"] = "Не удалось вызвать WinVerifyTrust"
        return result
    result["code"] = code
    info = SIGNATURE_STATUS.get(code)
    if info:
        state, label = info
    else:
        state, label = "invalid", _format_reason(code)
    if code == 0:
        result.update(state="valid", label=label, trusted=True)
    elif state == "unsigned":
        result.update(state="unsigned", label=label, trusted=False)
    else:
        result.update(state=state, label=label, trusted=False)
    signer = _extract_signer(path)
    if signer:
        result.update(signer=signer.get("signer", ""), issuer=signer.get("issuer", ""),
                      thumbprint=signer.get("thumbprint", ""), not_before=signer.get("not_before", ""),
                      not_after=signer.get("not_after", ""))
        if state == "unsigned":
            # Embedded signature exists but the trust chain is not valid (e.g. self-signed).
            result["state"] = "invalid"
            result["label"] = "Подпись встроена, но не является доверенной"
    return result


# ---------------------------------------------------------------------------
# Windows version resource (GetFileVersionInfoW)
# ---------------------------------------------------------------------------

VERSION_STRING_KEYS = (
    "CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright",
    "OriginalFilename", "ProductName", "ProductVersion", "Comments", "PrivateBuild",
    "SpecialBuild", "LegalTrademarks",
)
FILE_TYPE_LABELS = {
    0: "Неизвестно", 1: "Приложение", 2: "DLL", 3: "Драйвер", 4: "Шрифт", 5: "VXD",
    6: "Каталог", 7: "Данные",
}
FILE_SUBTYPE_LABELS = {1: "Стандартный драйвер принтера", 2: "Драйвер для нескольких языков", 3: "Драйвер клавиатуры", 4: "Драйвер языка", 5: "Драйвер отображения", 6: "Драйвер мыши", 7: "Драйвер звуковой карты", 8: "Драйвер сетевой карты"}
FILE_FLAG_LABELS = {0x1: "DEBUG", 0x2: "PRERELEASE", 0x4: "PATCHED", 0x8: "PRIVATEBUILD", 0x10: "INFOINFERRED", 0x20: "SPECIALBUILD"}


def _format_version(ms: int, ls: int) -> str:
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def _clean_text(value: str, limit: int = 300) -> str:
    cleaned = " ".join(str(value).replace("\x00", " ").split())
    return cleaned[:limit]


def get_version_info(path: str) -> dict | None:
    """Parse the VS_VERSIONINFO resource via the Windows version API."""
    if os.name != "nt":
        return None
    try:
        version = ctypes.WinDLL("version")
        size_fn = version.GetFileVersionInfoSizeW
        size_fn.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        size_fn.restype = ctypes.c_uint32
        info_fn = version.GetFileVersionInfoW
        info_fn.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        info_fn.restype = ctypes.c_int32
        query_fn = version.VerQueryValueW
        query_fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p),
                             ctypes.POINTER(ctypes.c_uint32)]
        query_fn.restype = ctypes.c_int32
    except Exception:  # pragma: no cover
        return None
    handle = ctypes.c_uint32(0)
    try:
        size = int(size_fn(path, ctypes.byref(handle)))
        if size <= 0 or size > 16 * 1024 * 1024:
            return None
        buf = ctypes.create_string_buffer(size)
        if not info_fn(path, 0, size, buf):
            return None
    except Exception:
        return None
    result: dict = {"fixed": {}, "strings": {}}

    def _query(subblock: str) -> tuple[int, int] | None:
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint32(0)
        if not query_fn(buf, subblock, ctypes.byref(ptr), ctypes.byref(length)):
            return None
        if not ptr.value or not length.value:
            return None
        return ptr.value, int(length.value)

    try:
        root = _query("\\")
        if root is not None:
            ptr, length = root
            raw = ctypes.string_at(ptr, min(length, 64))
            if len(raw) >= 52:
                fields = struct.unpack_from("<13I", raw, 0)
                if fields[0] == 0xFEEF04BD:
                    file_flags = fields[7]
                    file_type = fields[9]
                    fixed = {
                        "file_version": _format_version(fields[2], fields[3]),
                        "product_version": _format_version(fields[4], fields[5]),
                        "file_flags": [name for bit, name in FILE_FLAG_LABELS.items() if file_flags & bit],
                        "os": fields[8],
                        "file_type": FILE_TYPE_LABELS.get(file_type, f"Тип {file_type}"),
                        "file_subtype": fields[10],
                    }
                    if file_type == 3 and fields[10] in FILE_SUBTYPE_LABELS:
                        fixed["file_subtype_label"] = FILE_SUBTYPE_LABELS[fields[10]]
                    result["fixed"] = fixed
    except Exception:
        log.debug("version fixed info parse failed", exc_info=True)

    translations: list[tuple[int, int]] = []
    try:
        trans = _query("\\VarFileInfo\\Translation")
        if trans is not None:
            ptr, length = trans
            raw = ctypes.string_at(ptr, min(length, 64))
            for i in range(0, len(raw) - 3, 4):
                lang, codepage = struct.unpack_from("<HH", raw, i)
                if (lang, codepage) not in translations:
                    translations.append((lang, codepage))
    except Exception:
        translations = []
    for fallback in ((0x0409, 0x04B0), (0x0409, 0x04E4), (0x0407, 0x04B0), (0x0419, 0x04B0), (0x0409, 0x0000)):
        if fallback not in translations:
            translations.append(fallback)
    strings: dict[str, str] = {}
    for lang, codepage in translations[:6]:
        prefix = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\"
        for key in VERSION_STRING_KEYS:
            if key in strings:
                continue
            try:
                item = _query(prefix + key)
                if item is None:
                    continue
                ptr, length = item
                value = ctypes.wstring_at(ptr, min(length, 1024)).split("\x00", 1)[0]
                value = _clean_text(value)
                if value:
                    strings[key] = value
            except Exception:
                continue
        if strings:
            break
    result["strings"] = strings
    if not result["fixed"] and not result["strings"]:
        return None
    return result


# ---------------------------------------------------------------------------
# Detailed PE parsing
# ---------------------------------------------------------------------------

def _safe_reader(read_at, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0:
        return b""
    try:
        data = read_at(offset, size)
    except Exception:
        return b""
    return data or b""


def parse_pe_extended(head: bytes, read_at, file_size: int) -> dict | None:
    """Parse PE headers, sections (with entropy), imports and overlay info.

    ``head`` must contain at least the PE headers and section table (same
    requirement as :func:`scanner.parse_pe`); ``read_at(offset, size)`` provides
    random access to the whole file for entropy sampling and import tables.
    """
    basic = scanner.parse_pe(head)
    if basic is None:
        return None
    try:
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        machine, nsec, timestamp, _psym, _nsym, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", head, e_lfanew + 4
        )
        opt_off = e_lfanew + 24
        magic = struct.unpack_from("<H", head, opt_off)[0]
        is64 = magic == 0x20B
        opt = head[opt_off: opt_off + opt_size]
        major_linker = opt[2] if len(opt) > 2 else 0
        minor_linker = opt[3] if len(opt) > 3 else 0
        size_of_code = _u32(opt, 4) or 0
        entry_point = _u32(opt, 16) or 0
        if is64:
            image_base = _u64(opt, 24) or 0
            dirs_off, dirs_count_off = 112, 108
        else:
            image_base = _u32(opt, 28) or 0
            dirs_off, dirs_count_off = 96, 92
        section_alignment = _u32(opt, 32) or 0
        file_alignment = _u32(opt, 36) or 0
        os_version = (_u16(opt, 40) or 0, _u16(opt, 42) or 0)
        image_version = (_u16(opt, 44) or 0, _u16(opt, 46) or 0)
        subsystem_version = (_u16(opt, 48) or 0, _u16(opt, 50) or 0)
        size_of_image = _u32(opt, 56) or 0
        size_of_headers = _u32(opt, 60) or 0
        checksum = _u32(opt, 64) or 0
        subsystem = _u16(opt, 68) or 0
        dll_chars = _u16(opt, 70) or 0
        num_dirs = _u32(opt, dirs_count_off) or 0
        directories: list[tuple[int, int]] = []
        for i in range(min(max(num_dirs, 0), 16)):
            rva = _u32(opt, dirs_off + i * 8)
            size = _u32(opt, dirs_off + i * 8 + 4)
            if rva is None or size is None:
                break
            directories.append((rva, size))
    except (struct.error, IndexError):
        return None

    sections: list[dict] = []
    for sec in basic["sections"]:
        chars = sec["characteristics"]
        raw_ptr, raw_size = sec["raw_pointer"], sec["raw_size"]
        sample = b""
        if raw_ptr and raw_size and raw_ptr < file_size:
            sample = _safe_reader(read_at, raw_ptr, min(raw_size, ENTROPY_SAMPLE_BYTES))
        entropy = round(shannon_entropy(sample), 3) if sample else None
        perms = "".join((
            "R" if chars & 0x40000000 else "-",
            "W" if chars & 0x80000000 else "-",
            "X" if chars & 0x20000000 else "-",
        ))
        kinds = [label for bit, label in SECTION_KINDS if chars & bit]
        sections.append({
            "name": sec["name"],
            "virtual_size": sec["virtual_size"],
            "virtual_address": sec["virtual_address"],
            "raw_size": raw_size,
            "raw_pointer": raw_ptr,
            "characteristics": chars,
            "perms": perms,
            "kinds": kinds,
            "entropy": entropy,
        })

    import_rva, import_size = directories[1] if len(directories) > 1 else (0, 0)
    imports, imports_truncated = _parse_imports(sections, is64, import_rva, read_at)
    suspicious_imports: list[dict] = []
    seen_functions: set[str] = set()
    for dll in imports:
        for fn in dll["functions"]:
            key = fn.lower()
            if key in seen_functions:
                continue
            label = SUSPICIOUS_IMPORTS.get(key)
            if label:
                seen_functions.add(key)
                suspicious_imports.append({"dll": dll["name"], "function": fn, "label": label})

    last_end = max([s["raw_pointer"] + s["raw_size"] for s in sections if s["raw_size"]] or [size_of_headers])
    overlay = file_size - last_end if 0 < last_end <= file_size else 0

    compile_time = ""
    if timestamp:
        try:
            dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
            if 1980 <= dt.year <= 2100:
                compile_time = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            else:
                compile_time = f"некорректная метка ({timestamp})"
        except (OverflowError, OSError, ValueError):
            compile_time = f"некорректная метка ({timestamp})"
    else:
        compile_time = "не задано"

    return {
        "machine": machine,
        "machine_label": MACHINE_LABELS.get(machine, f"неизвестная (0x{machine:04X})"),
        "is_64": is64,
        "is_dll": bool(characteristics & 0x2000),
        "characteristics": [name for bit, name in FILE_CHARACTERISTICS if characteristics & bit],
        "compile_time": compile_time,
        "compile_timestamp": int(timestamp),
        "entry_point": entry_point,
        "image_base": image_base,
        "linker_version": f"{major_linker}.{minor_linker}",
        "subsystem": subsystem,
        "subsystem_label": SUBSYSTEM_LABELS.get(subsystem, f"неизвестная ({subsystem})"),
        "dll_characteristics": [name for bit, name in DLL_CHARACTERISTICS if dll_chars & bit],
        "os_version": f"{os_version[0]}.{os_version[1]}",
        "image_version": f"{image_version[0]}.{image_version[1]}",
        "subsystem_version": f"{subsystem_version[0]}.{subsystem_version[1]}",
        "size_of_image": size_of_image,
        "size_of_code": size_of_code,
        "size_of_headers": size_of_headers,
        "checksum": checksum,
        "section_alignment": section_alignment,
        "file_alignment": file_alignment,
        "sections": sections,
        "imports": imports,
        "imports_truncated": imports_truncated,
        "suspicious_imports": suspicious_imports[:20],
        "overlay_size": overlay,
        "has_relocations": bool(directories[5][0]) if len(directories) > 5 else False,
        "has_resources": bool(directories[2][0]) if len(directories) > 2 else False,
        "security_directory": directories[4] if len(directories) > 4 else (0, 0),
    }
