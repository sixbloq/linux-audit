"""Command-line interface for the Linux audit tool."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .checks import CHECKS, Context, system_info
from .models import SEVERITY_LABELS, SEVERITY_RANK, Finding


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linuxaudit",
        description=(
            "Auditoría básica de seguridad de un sistema Linux. "
            "Todos los chequeos son de solo lectura."
        ),
        epilog=(
            "Ejemplos:\n"
            "  python -m linuxaudit\n"
            "  sudo python -m linuxaudit --json informe.json\n"
            "  python -m linuxaudit --checks ssh,ports,firewall\n"
            "  python -m linuxaudit --root /mnt/imagen --checks accounts,ssh\n\n"
            "Audita solo sistemas que te pertenezcan o para los que tengas autorización."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--root",
        default="/",
        metavar="RUTA",
        help="raíz del sistema a auditar (por defecto: /)",
    )
    parser.add_argument(
        "--checks",
        metavar="LISTA",
        help="chequeos separados por coma (por defecto: todos): " + ", ".join(CHECKS),
    )
    parser.add_argument(
        "--min-severity",
        choices=["info", "low", "medium", "high", "critical"],
        default="info",
        help="ocultar hallazgos por debajo de este nivel (por defecto: info)",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=20,
        metavar="N",
        help="máximo de hallazgos mostrados por chequeo; 0 = sin límite (por defecto: 20)",
    )
    parser.add_argument(
        "--json",
        metavar="ARCHIVO",
        help="guardar el informe en un archivo JSON",
    )
    return parser


def _truncate(text: str, limit: int = 180) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _print_finding(finding: Finding) -> None:
    label = SEVERITY_LABELS[finding.severity]
    print(f"  [{label:<8}] {finding.title}")
    if finding.evidence:
        print(f"             evidencia: {_truncate(finding.evidence)}")
    if finding.remediation:
        print(f"             remediación: {finding.remediation}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root = Path(args.root).expanduser()
    if not root.is_dir():
        parser.error(f"la raíz {root} no es un directorio")
    if args.max_findings < 0:
        parser.error("--max-findings no puede ser negativo")
    ctx = Context(root=root)

    if args.checks:
        selected = [name.strip() for name in args.checks.split(",") if name.strip()]
        unknown = [name for name in selected if name not in CHECKS]
        if unknown:
            parser.error(
                f"chequeos desconocidos: {', '.join(unknown)}. "
                f"Disponibles: {', '.join(CHECKS)}"
            )
    else:
        selected = list(CHECKS)

    system = system_info(ctx)
    generated_at = datetime.now().isoformat(timespec="seconds")
    print("Auditoría básica de Linux")
    print(f"Sistema: {system['os']} | kernel {system['kernel']} ({system['arch']})")
    print(f"Raíz: {root} | Fecha: {generated_at} | Chequeos: {len(selected)}")
    print()

    threshold = SEVERITY_RANK[args.min_severity]
    all_findings: list[Finding] = []
    for name in selected:
        try:
            findings = CHECKS[name](ctx)
        except Exception as exc:  # a broken check must not abort the audit
            findings = [Finding(name, "info", f"El chequeo falló: {exc}")]
        print(f"[{name}]")
        visible = [
            finding
            for finding in sorted(
                findings, key=lambda item: SEVERITY_RANK[item.severity], reverse=True
            )
            if SEVERITY_RANK[finding.severity] >= threshold
        ]
        if not visible:
            print("  sin hallazgos visibles")
        shown = visible
        if args.max_findings and len(visible) > args.max_findings:
            shown = visible[: args.max_findings]
        for finding in shown:
            _print_finding(finding)
        if len(visible) > len(shown):
            print(
                f"  ... y {len(visible) - len(shown)} hallazgo(s) más "
                "(usa --json para el informe completo)"
            )
        print()
        all_findings.extend(findings)

    counts = Counter(finding.severity for finding in all_findings)
    print(
        "Resumen: "
        f"{counts['critical']} críticos, {counts['high']} altos, "
        f"{counts['medium']} medios, {counts['low']} bajos, {counts['info']} info"
    )
    if counts["critical"] or counts["high"]:
        print("Resultado: se encontraron problemas graves.")
        exit_code = 1
    elif counts["medium"]:
        print("Resultado: hay problemas que conviene revisar.")
        exit_code = 0
    else:
        print("Resultado: sin problemas relevantes.")
        exit_code = 0

    if args.json:
        payload = {
            "generated_at": generated_at,
            "root": str(root),
            "system": system,
            "checks": selected,
            "summary": {
                severity: counts[severity]
                for severity in ("critical", "high", "medium", "low", "info")
            },
            "findings": [finding.as_dict() for finding in all_findings],
        }
        Path(args.json).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Informe guardado en {args.json}")

    return exit_code
