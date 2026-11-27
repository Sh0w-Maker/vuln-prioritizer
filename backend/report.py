"""Generación de reportes de salida: HTML (jinja2), CSV (pandas) y Markdown."""
from __future__ import annotations

from pathlib import Path

import pandas as pd
from jinja2 import Environment, FileSystemLoader

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

ORDEN_PRIORIDADES = ("CRITICA", "ALTA", "MEDIA", "BAJA")

COLUMNAS_CSV = [
    "cve_id",
    "prioridad_final",
    "prioridad_base",
    "score_base",
    "razon_ajuste",
    "justificacion",
    "plan_remediacion",
    "cvss_escaner",
    "cvss_nvd",
    "cvss_escaner_vs_nvd_difiere",
    "en_cisa_kev",
    "epss_score",
    "sin_verificacion_externa",
    "nvd_encontrado",
    "expuesto_internet",
    "criticidad_activo",
    "rol_activo",
    "activo",
    "fecha_deteccion",
    "descripcion",
    "desglose_base",
]


def contar_prioridades(items: list[dict]) -> dict[str, int]:
    """Cuenta items por prioridad final, en el orden CRITICA→BAJA."""
    conteo = {p: 0 for p in ORDEN_PRIORIDADES}
    for item in items:
        prioridad = item.get("prioridad_final", "BAJA")
        if prioridad in conteo:
            conteo[prioridad] += 1
    return conteo


def _texto_md(valor) -> str:
    """Escapa texto para tablas Markdown."""
    return str(valor).replace("|", "\\|").replace("\n", " ")


def generar_csv(items: list[dict]) -> str:
    """CSV con una fila por CVE y todas las columnas del reporte."""
    filas = [{col: item.get(col) for col in COLUMNAS_CSV} for item in items]
    df = pd.DataFrame(filas, columns=COLUMNAS_CSV)
    return df.to_csv(index=False)


def generar_md(items: list[dict], meta: dict, avisos: list[str]) -> str:
    """Reporte Markdown legible para incluir en informes/README."""
    lineas: list[str] = []
    lineas.append("# Reporte de priorización de vulnerabilidades")
    lineas.append("")
    ia = f"{meta['proveedor']} / {meta['modelo']}" if meta.get("uso_ia") else "fallback determinista (sin IA)"
    lineas.append(f"- **Generado:** {meta['fecha']}")
    lineas.append(f"- **IA:** {ia}")
    lineas.append(f"- **Fuentes externas:** {', '.join(meta['fuentes']) or 'ninguna'}")
    lineas.append(f"- **Vulnerabilidades:** {meta['total']}")

    if avisos:
        lineas.append("")
        lineas.append("## Avisos")
        for aviso in avisos:
            lineas.append(f"- ⚠ {_texto_md(aviso)}")

    conteo = contar_prioridades(items)
    lineas.append("")
    lineas.append("## Resumen")
    lineas.append("| Prioridad | Cantidad |")
    lineas.append("|---|---|")
    for prioridad in ORDEN_PRIORIDADES:
        if conteo[prioridad]:
            lineas.append(f"| {prioridad} | {conteo[prioridad]} |")

    lineas.append("")
    lineas.append("## Priorización (orden de atención)")
    lineas.append("| # | CVE | Prioridad | Base | Ajuste de la IA | Activo |")
    lineas.append("|---|---|---|---|---|---|")
    for i, item in enumerate(items, 1):
        ajuste = _texto_md(item["razon_ajuste"]) if item["razon_ajuste"] else "—"
        lineas.append(
            f"| {i} | {item['cve_id']} | {item['prioridad_final']} | "
            f"{item['prioridad_base']} | {ajuste} | {_texto_md(item['activo'])} |"
        )

    lineas.append("")
    lineas.append("## Detalle por vulnerabilidad")
    for i, item in enumerate(items, 1):
        lineas.append("")
        lineas.append(f"### {i}. {item['cve_id']} — {item['prioridad_final']} (base: {item['prioridad_base']})")
        lineas.append("")
        lineas.append(f"- **Activo:** {_texto_md(item['activo'])} — {_texto_md(item['rol_activo'])}")
        expuesto = "sí" if item["expuesto_internet"] else "no"
        lineas.append(f"- **Expuesto a internet:** {expuesto} · **Criticidad:** {item['criticidad_activo']}")
        cvss_nvd = item["cvss_nvd"] if item["cvss_nvd"] is not None else "no encontrado"
        lineas.append(f"- **CVSS escáner:** {item['cvss_escaner']} · **CVSS NVD:** {cvss_nvd}")
        senales: list[str] = []
        if item["en_cisa_kev"] is True:
            senales.append("explotación activa (CISA KEV)")
        if item["epss_score"] is not None:
            senales.append(f"EPSS {item['epss_score']:.1%}")
        if item["sin_verificacion_externa"]:
            senales.append("sin verificación externa")
        lineas.append(f"- **Señales:** {'; '.join(senales) or '—'}")
        lineas.append(f"- **Score determinista:** {item['score_base']} ({_texto_md(item['desglose_base'])})")
        ajuste = item["razon_ajuste"] if item["razon_ajuste"] else "sin cambio"
        lineas.append(f"- **Ajuste de la IA:** {_texto_md(ajuste)}")
        lineas.append(f"- **Justificación:** {_texto_md(item['justificacion'])}")
        lineas.append(f"- **Plan de remediación:** {_texto_md(item['plan_remediacion'])}")

    lineas.append("")
    lineas.append("---")
    lineas.append("Generado por vuln-prioritizer-web · motor determinista + IA evaluadora.")
    return "\n".join(lineas)


def generar_html(items: list[dict], meta: dict, avisos: list[str]) -> str:
    """Reporte HTML autocontenido (CSS inline) vía jinja2."""
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    plantilla = env.get_template("report_template.html")
    return plantilla.render(
        items=items,
        meta=meta,
        avisos=avisos,
        conteo=contar_prioridades(items),
        mapa={"CRITICA": 4, "ALTA": 3, "MEDIA": 2, "BAJA": 1},
    )
