# Linux Audit

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/linux-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/linux-audit/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A basic Linux security audit written in Python, **read-only**: it changes
nothing on the system, needs no external dependencies and degrades gracefully
without privileges.

Ideal to review your own server or desktop before hardening it, or to practise
defensive analysis (blue team).

## Checks

| Check | What it reviews | Max severity |
| --- | --- | --- |
| `accounts` | Duplicate UID 0 accounts, empty passwords in `/etc/passwd` and `/etc/shadow` | critical |
| `ssh` | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `X11Forwarding`, `Protocol 1` | critical |
| `ports` | Services listening on exposed interfaces; sensitive ports (Redis, MySQL, SMB, RDP, Docker...) | high |
| `firewall` | Active ufw, firewalld or nftables detection | medium |
| `password-policy` | `PASS_MAX_DAYS` and `PASS_MIN_LEN` in `/etc/login.defs` | low |
| `suid` | SUID/SGID files outside standard paths or writable by anyone | critical |
| `world-writable` | World-writable files and directories (without the sticky bit) | medium |

Every finding includes evidence and a suggested remediation. Filesystem checks
skip paths such as `/proc`, `/sys`, `/dev`, `/run`, `/.snapshots`, `/var/lib`,
`/var/cache`, `/mnt`, `/media` and user caches to keep the scan fast.

## Installation

Requires Python 3.10 or newer on Linux. Nothing to install:

```bash
git clone https://github.com/sixbloq/linux-audit.git
cd linux-audit
python -m linuxaudit --help
```

Optionally install the `linuxaudit` command on your PATH:

```bash
pip install -e .
```

## Usage

```bash
# Full audit of the current system
python -m linuxaudit

# With privileges: completes the /etc/shadow check
sudo python -m linuxaudit

# Only some checks
python -m linuxaudit --checks ssh,ports,firewall

# Medium or worse only, and save the report
python -m linuxaudit --min-severity medium --json report.json

# Audit an image or another mounted system root
python -m linuxaudit --root /mnt/image --checks accounts,ssh
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--root PATH` | System root to audit | `/` |
| `--checks LIST` | Comma-separated checks | all |
| `--min-severity LEVEL` | `info`, `low`, `medium`, `high` or `critical` | `info` |
| `--max-findings N` | Max shown per check; `0` = unlimited | `20` |
| `--json FILE` | Save the full report as JSON | — |

The exit code is `1` when there are high or critical findings, `2` on a read
error and `0` otherwise.

### Sample output

```
Auditoría básica de Linux
Sistema: Arch Linux | kernel 6.12.0 (x86_64)
Raíz: / | Fecha: 2026-12-05T10:06:45 | Chequeos: 7

[accounts]
  [INFO    ] No se pudo leer /etc/shadow sin privilegios; el chequeo de contraseñas quedó incompleto
             remediación: Ejecuta la auditoría con sudo para revisar contraseñas vacías

[ssh]
  sin hallazgos visibles

[ports]
  [INFO    ] Puertos expuestos en interfaces no locales
             evidencia: 5353/udp, 5355/udp, 5355/tcp, 631/tcp

[firewall]
  [MEDIO   ] No se detectó un firewall activo
             remediación: Activa ufw o firewalld, o revisa las reglas de nftables

[password-policy]
  [BAJO    ] PASS_MAX_DAYS = no definido (caducidad mayor a un año o sin definir)
  [BAJO    ] PASS_MIN_LEN = 5 (longitud mínima de contraseña baja)

[suid]
  [INFO    ] 26 archivo(s) SUID/SGID en rutas estándar (esperado, no se listan)

[world-writable]
  [MEDIO   ] Archivo escribible por todos
             evidencia: /home/user/game/libdecor-cairo.so
  ... y 4304 hallazgo(s) más (usa --json para el informe completo)

Resumen: 0 críticos, 0 altos, 4325 medios, 2 bajos, 3 info
Resultado: hay problemas que conviene revisar.
```

CLI messages are currently printed in Spanish.

## Limitations

- Without `sudo`, `/etc/shadow` is not readable: empty passwords cannot be
  checked (reported as `info`).
- Firewall detection depends on privileges: `nft` without root may return an
  empty ruleset, so "not detected" does not always mean "disabled".
- Ports come from `ss` (without the owning process, which needs root).
- Heuristics can produce false positives (e.g. game files written by everyone).
  The JSON keeps every finding so you can filter them.

## Project structure

```
linux-audit/
├── linuxaudit/
│   ├── models.py      # Finding and severity levels
│   ├── checks.py      # context, helpers and the 7 checks
│   ├── cli.py         # arguments, text and JSON reports
│   └── __main__.py    # enables `python -m linuxaudit`
├── tests/
│   └── test_checks.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Legal notice

Audit only systems you own or have authorization for. This tool is read-only,
but running it against third-party systems may be illegal.

## License

MIT. See [LICENSE](LICENSE).
