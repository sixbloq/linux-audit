"""Read-only audit checks. Each one degrades gracefully without privileges."""

from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import socket
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from .models import Finding


@dataclass(frozen=True)
class Context:
    """Filesystem root the audit runs against (``/`` in normal use)."""

    root: Path = Path("/")

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PRUNE_DIR_NAMES = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".cache",
    ".npm", ".cargo", ".rustup",
}
_PRUNE_ABSOLUTE = {
    "/proc", "/sys", "/dev", "/run", "/snap", "/var/lib", "/var/cache",
    "/var/log", "/mnt", "/media", "/lost+found", "/.snapshots",
}


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _walk_entries(root: Path) -> Iterator[os.DirEntry]:
    """Yield every non-pruned directory entry under ``root`` using scandir."""
    stack = [str(root)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as iterator:
                for entry in iterator:
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if is_dir:
                        if entry.name in _PRUNE_DIR_NAMES or entry.path in _PRUNE_ABSOLUTE:
                            continue
                        stack.append(entry.path)
                    yield entry
        except OSError:
            continue


def _run(command: list[str], timeout: float = 15) -> str | None:
    """Run a command and return its stdout, or None when unavailable/failed."""
    if shutil.which(command[0]) is None:
        return None
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def system_info(ctx: Context) -> dict[str, str]:
    info = {
        "os": "Linux",
        "kernel": platform.release(),
        "arch": platform.machine(),
        "hostname": socket.gethostname(),
    }
    text = _read_text(ctx.path("/etc/os-release"))
    if text:
        for line in text.splitlines():
            if line.startswith("PRETTY_NAME="):
                info["os"] = line.split("=", 1)[1].strip().strip('"')
                break
    return info


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------

def check_accounts(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    passwd_text = _read_text(ctx.path("/etc/passwd"))
    if passwd_text is None:
        return [Finding("accounts", "info", "No se pudo leer /etc/passwd")]

    shells: dict[str, str] = {}
    for line in passwd_text.splitlines():
        fields = line.split(":")
        if len(fields) < 7:
            continue
        name, password, uid, _gid, _gecos, _home, shell = fields[:7]
        try:
            uid_number = int(uid)
        except ValueError:
            continue
        shells[name] = shell
        if uid_number == 0 and name != "root":
            findings.append(
                Finding(
                    "accounts",
                    "critical",
                    f"Cuenta con UID 0 (privilegios de root): {name!r}",
                    f"shell={shell}",
                    "Elimina la cuenta o cámbiale el UID",
                )
            )
        if password == "":
            findings.append(
                Finding(
                    "accounts",
                    "critical",
                    f"Contraseña vacía en /etc/passwd para {name!r}",
                    None,
                    f"Bloquea la cuenta: passwd -l {name}",
                )
            )

    shadow_text = _read_text(ctx.path("/etc/shadow"))
    if shadow_text is None:
        findings.append(
            Finding(
                "accounts",
                "info",
                "No se pudo leer /etc/shadow sin privilegios; el chequeo de contraseñas quedó incompleto",
                None,
                "Ejecuta la auditoría con sudo para revisar contraseñas vacías",
            )
        )
        return findings

    for line in shadow_text.splitlines():
        fields = line.split(":")
        if len(fields) < 2:
            continue
        name, password_hash = fields[0], fields[1]
        if password_hash == "":
            findings.append(
                Finding(
                    "accounts",
                    "critical",
                    f"Cuenta con contraseña vacía: {name!r}",
                    f"shell={shells.get(name, '?')}",
                    "Establece una contraseña o bloquea la cuenta",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# SSH configuration
# ---------------------------------------------------------------------------

SSH_RULES: dict[str, tuple[str, str, str, str]] = {
    "permitrootlogin": (
        "yes", "high",
        "PermitRootLogin yes permite inicio de sesión directo de root",
        "Configura 'PermitRootLogin no' o 'prohibit-password'",
    ),
    "passwordauthentication": (
        "yes", "medium",
        "PasswordAuthentication yes permite autenticación por contraseña (fuerza bruta)",
        "Usa claves públicas: 'PasswordAuthentication no'",
    ),
    "permitemptypasswords": (
        "yes", "critical",
        "PermitEmptyPasswords yes permite contraseñas vacías",
        "Configura 'PermitEmptyPasswords no'",
    ),
    "x11forwarding": (
        "yes", "low",
        "X11Forwarding yes expone el servidor X al cliente",
        "Configura 'X11Forwarding no' si no lo usas",
    ),
    "protocol": (
        "1", "critical",
        "Protocol 1 es obsoleto e inseguro",
        "Elimina la directiva (SSH usa protocolo 2)",
    ),
}


def check_ssh(ctx: Context) -> list[Finding]:
    config_paths = [ctx.path("/etc/ssh/sshd_config")]
    drop_in = ctx.path("/etc/ssh/sshd_config.d")
    if drop_in.is_dir():
        config_paths.extend(sorted(drop_in.glob("*.conf")))
    readable = [path for path in config_paths if path.is_file()]
    if not readable:
        return [Finding("ssh", "info", "No se encontró configuración de SSH en /etc/ssh")]

    findings: list[Finding] = []
    seen: set[str] = set()
    for path in readable:
        text = _read_text(path)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split(None, 1)
            keyword = parts[0].lower()
            value = parts[1].strip() if len(parts) > 1 else ""
            rule = SSH_RULES.get(keyword)
            if rule is None or keyword in seen:
                continue
            insecure_value, severity, title, remediation = rule
            actual = value.lower().split()[0] if value.split() else ""
            if actual == insecure_value:
                seen.add(keyword)
                findings.append(
                    Finding(
                        "ssh", severity, title,
                        f"{path}:{lineno}  {stripped}",
                        remediation,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Listening ports
# ---------------------------------------------------------------------------

RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("ftp", "medium"),
    23: ("telnet", "high"),
    25: ("smtp", "low"),
    135: ("msrpc", "medium"),
    139: ("netbios", "medium"),
    445: ("smb", "high"),
    1433: ("mssql", "medium"),
    2375: ("docker (sin TLS)", "high"),
    3306: ("mysql", "medium"),
    3389: ("rdp", "high"),
    5432: ("postgresql", "medium"),
    5900: ("vnc", "medium"),
    6379: ("redis", "high"),
    9200: ("elasticsearch", "high"),
    11211: ("memcached", "high"),
    27017: ("mongodb", "medium"),
}


@dataclass(frozen=True)
class ListeningSocket:
    protocol: str  # tcp | udp
    address: str
    port: int


def parse_ss_output(text: str) -> list[ListeningSocket]:
    """Parse the output of ``ss -tulnH``."""
    sockets: list[ListeningSocket] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        netid, local = parts[0], parts[4]
        if not netid.startswith(("tcp", "udp")):
            continue
        address, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        sockets.append(
            ListeningSocket(
                protocol=netid.rstrip("6"),
                address=address.strip("[]") or "0.0.0.0",
                port=int(port),
            )
        )
    return sockets


def _is_exposed(address: str) -> bool:
    cleaned = address.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    return not ip.is_loopback


def analyze_sockets(sockets: list[ListeningSocket]) -> list[Finding]:
    exposed = [sock for sock in sockets if _is_exposed(sock.address)]
    if not exposed:
        return [Finding("ports", "info", "Sin servicios escuchando en interfaces expuestas")]

    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    others: list[str] = []
    for sock in exposed:
        key = (sock.protocol, sock.port)
        if key in seen:
            continue
        seen.add(key)
        risk = RISKY_PORTS.get(sock.port)
        if risk is None:
            others.append(f"{sock.port}/{sock.protocol}")
            continue
        name, severity = risk
        findings.append(
            Finding(
                "ports",
                severity,
                f"Servicio potencialmente inseguro expuesto: {sock.port}/{sock.protocol} ({name})",
                f"{sock.address}:{sock.port}",
                "Restringe el servicio a localhost o protégelo con firewall y autenticación",
            )
        )
    if others:
        unique = list(dict.fromkeys(others))
        detail = ", ".join(unique[:15]) + (" ..." if len(unique) > 15 else "")
        findings.append(
            Finding("ports", "info", "Puertos expuestos en interfaces no locales", detail)
        )
    return findings


def check_listening_ports(ctx: Context) -> list[Finding]:
    if shutil.which("ss") is None:
        return [Finding("ports", "info", "El comando 'ss' no está disponible")]
    output = _run(["ss", "-tulnH"])
    if output is None:
        return [Finding("ports", "info", "No se pudo ejecutar 'ss'")]
    return analyze_sockets(parse_ss_output(output))


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

def classify_firewall(
    ufw_status: str | None, firewalld_active: bool, nft_ruleset: str | None
) -> list[Finding]:
    if ufw_status and "status: active" in ufw_status.lower():
        return [Finding("firewall", "info", "Firewall activo: ufw")]
    if firewalld_active:
        return [Finding("firewall", "info", "Firewall activo: firewalld")]
    if nft_ruleset and len(nft_ruleset.strip().splitlines()) > 2:
        return [Finding("firewall", "info", "Firewall activo: nftables")]
    return [
        Finding(
            "firewall",
            "medium",
            "No se detectó un firewall activo",
            None,
            "Activa ufw o firewalld, o revisa las reglas de nftables",
        )
    ]


def check_firewall(ctx: Context) -> list[Finding]:
    ufw_status = _run(["ufw", "status"])
    firewalld_active = _run(["systemctl", "is-active", "firewalld"]) == "active"
    nft_ruleset = _run(["nft", "list", "ruleset"])
    return classify_firewall(ufw_status, firewalld_active, nft_ruleset)


# ---------------------------------------------------------------------------
# SUID / SGID
# ---------------------------------------------------------------------------

STANDARD_SUID_PREFIXES = (
    "usr/bin", "usr/sbin", "usr/lib", "usr/libexec", "usr/lib64",
    "usr/local/bin", "usr/share", "bin", "sbin", "lib", "lib64",
)


def _is_standard_suid_path(relative: str) -> bool:
    return any(
        relative == prefix or relative.startswith(prefix + "/")
        for prefix in STANDARD_SUID_PREFIXES
    )


def check_suid_files(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    standard_count = 0
    for entry in _walk_entries(ctx.root):
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        if not info.st_mode & (stat.S_ISUID | stat.S_ISGID):
            continue

        path = Path(entry.path)
        relative = os.path.relpath(path, ctx.root).replace(os.sep, "/")
        mode = oct(info.st_mode & 0o7777)

        if info.st_mode & stat.S_IWOTH:
            findings.append(
                Finding(
                    "suid", "critical",
                    "Archivo SUID/SGID modificable por cualquier usuario",
                    f"{path} (modo {mode})",
                    "Quita el bit SUID/SGID o corrige los permisos",
                )
            )
            continue
        if _is_standard_suid_path(relative):
            standard_count += 1
            continue

        severity = "high" if info.st_uid == 0 else "medium"
        findings.append(
            Finding(
                "suid", severity,
                "Archivo SUID/SGID fuera de rutas estándar",
                f"{path} (uid {info.st_uid}, modo {mode})",
                "Revisa si es necesario; si no: chmod u-s,g-s <archivo>",
            )
        )

    if standard_count:
        findings.append(
            Finding(
                "suid", "info",
                f"{standard_count} archivo(s) SUID/SGID en rutas estándar (esperado, no se listan)",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# World-writable files and directories
# ---------------------------------------------------------------------------

WORLD_WRITABLE_ROOTS = ("etc", "usr", "bin", "sbin", "opt", "root", "home")


def check_world_writable(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for base in WORLD_WRITABLE_ROOTS:
        start = ctx.path(base)
        if not start.exists():
            continue
        for entry in _walk_entries(start):
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if entry.is_dir(follow_symlinks=False):
                if info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX:
                    findings.append(
                        Finding(
                            "world-writable", "medium",
                            "Directorio escribible por todos sin sticky bit",
                            entry.path,
                            "chmod o-w <dir> (o +t si debe ser compartido)",
                        )
                    )
            elif stat.S_ISREG(info.st_mode) and info.st_mode & stat.S_IWOTH:
                findings.append(
                    Finding(
                        "world-writable", "medium",
                        "Archivo escribible por todos",
                        entry.path,
                        "chmod o-w <archivo>",
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Password policy
# ---------------------------------------------------------------------------

def check_password_policy(ctx: Context) -> list[Finding]:
    text = _read_text(ctx.path("/etc/login.defs"))
    if text is None:
        return []
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            values[parts[0].upper()] = parts[1]

    findings: list[Finding] = []
    max_days_raw = values.get("PASS_MAX_DAYS")
    max_days = int(max_days_raw) if max_days_raw and max_days_raw.isdigit() else None
    if max_days is None or max_days > 365:
        findings.append(
            Finding(
                "password-policy", "low",
                f"PASS_MAX_DAYS = {max_days_raw or 'no definido'} (caducidad mayor a un año o sin definir)",
                None,
                "Define PASS_MAX_DAYS 365 o menos",
            )
        )
    min_len_raw = values.get("PASS_MIN_LEN")
    min_len = int(min_len_raw) if min_len_raw and min_len_raw.isdigit() else 0
    if min_len < 8:
        findings.append(
            Finding(
                "password-policy", "low",
                f"PASS_MIN_LEN = {min_len} (longitud mínima de contraseña baja)",
                None,
                "Define PASS_MIN_LEN 8 o más, o usa pam_pwquality",
            )
        )
    return findings


CHECKS: dict[str, Callable[[Context], list[Finding]]] = {
    "accounts": check_accounts,
    "ssh": check_ssh,
    "ports": check_listening_ports,
    "firewall": check_firewall,
    "password-policy": check_password_policy,
    "suid": check_suid_files,
    "world-writable": check_world_writable,
}
