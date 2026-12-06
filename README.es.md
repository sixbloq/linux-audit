# Linux Audit

**English** | [Español](README.es.md)

Auditoría básica de seguridad para Linux, escrita en Python y **de solo
lectura**: no modifica nada del sistema, no requiere dependencias externas y
degrada con elegancia cuando no tiene privilegios.

Ideal para revisar un servidor o escritorio propio antes de endurecerlo, o para
practicar análisis defensivo (blue team).

## Chequeos incluidos

| Chequeo | Qué revisa | Gravedad máxima |
| --- | --- | --- |
| `accounts` | Cuentas con UID 0 duplicado, contraseñas vacías en `/etc/passwd` y `/etc/shadow` | crítico |
| `ssh` | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `X11Forwarding`, `Protocol 1` | crítico |
| `ports` | Servicios escuchando en interfaces expuestas; puertos sensibles (Redis, MySQL, SMB, RDP, Docker...) | alto |
| `firewall` | Detección de ufw, firewalld o nftables activos | medio |
| `password-policy` | `PASS_MAX_DAYS` y `PASS_MIN_LEN` en `/etc/login.defs` | bajo |
| `suid` | Archivos SUID/SGID fuera de rutas estándar o modificables por todos | crítico |
| `world-writable` | Archivos y directorios escribibles por todos (sin sticky bit) | medio |

Cada hallazgo incluye evidencia y una remediación sugerida. Los chequeos de
sistema de archivos omiten rutas como `/proc`, `/sys`, `/dev`, `/run`,
`/.snapshots`, `/var/lib`, `/var/cache`, `/mnt`, `/media` y cachés de usuario
para mantener el escaneo rápido.

## Instalación

Requiere Python 3.10 o superior en Linux. No hace falta instalar nada:

```bash
git clone https://github.com/<tu-usuario>/linux-audit.git
cd linux-audit
python -m linuxaudit --help
```

Opcionalmente, instala el comando `linuxaudit` en tu PATH:

```bash
pip install -e .
```

## Uso

```bash
# Auditoría completa del sistema actual
python -m linuxaudit

# Con privilegios: completa el chequeo de /etc/shadow
sudo python -m linuxaudit

# Solo algunos chequeos
python -m linuxaudit --checks ssh,ports,firewall

# Ver solo hallazgos medios o peores, y guardar el informe
python -m linuxaudit --min-severity medium --json informe.json

# Auditar una imagen o sistema montado en otra raíz
python -m linuxaudit --root /mnt/imagen --checks accounts,ssh
```

### Opciones

| Opción | Descripción | Por defecto |
| --- | --- | --- |
| `--root RUTA` | Raíz del sistema a auditar | `/` |
| `--checks LISTA` | Chequeos separados por coma | todos |
| `--min-severity NIVEL` | `info`, `low`, `medium`, `high` o `critical` | `info` |
| `--max-findings N` | Máximo mostrado por chequeo; `0` = sin límite | `20` |
| `--json ARCHIVO` | Guardar el informe completo en JSON | — |

El código de salida es `1` si hay hallazgos altos o críticos, `2` si hay un
error de lectura y `0` en caso contrario.

### Ejemplo de salida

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
             evidencia: /home/usuario/juego/libdecor-cairo.so
  ... y 4304 hallazgo(s) más (usa --json para el informe completo)

Resumen: 0 críticos, 0 altos, 4325 medios, 2 bajos, 3 info
Resultado: hay problemas que conviene revisar.
```

## Limitaciones

- Sin `sudo`, `/etc/shadow` no es legible: las contraseñas vacías no se pueden
  comprobar (se indica como `info`).
- La detección de firewall depende de permisos: `nft` sin root puede devolver
  reglas vacías, así que un "no detectado" no siempre significa "apagado".
- Los puertos se obtienen de `ss` (sin proceso asociado, eso requiere root).
- Las heurísticas pueden dar falsos positivos (por ejemplo, archivos de juegos
  escritos por todos). El JSON conserva todos los hallazgos para filtrarlos.

## Estructura del proyecto

```
linux-audit/
├── linuxaudit/
│   ├── models.py      # Finding y niveles de gravedad
│   ├── checks.py      # contexto, helpers y los 7 chequeos
│   ├── cli.py         # argumentos, informe de texto y JSON
│   └── __main__.py    # permite `python -m linuxaudit`
├── tests/
│   └── test_checks.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Aviso legal

Audita solo sistemas que te pertenezcan o para los que tengas autorización.
Esta herramienta es de solo lectura, pero ejecutarla contra sistemas ajenos
puede ser ilegal.

## Licencia

MIT. Ver [LICENSE](LICENSE).
