"""Orquestador del flujo de priorización.

Flujo por corrida:
1. Consulta solo las fuentes externas habilitadas para cada CVE único.
2. Construye un contexto por fila del CSV (escáner + fuentes + señales).
3. Capa 1: motor determinista -> score, desglose y prioridad base.
4. Capa 2: IA evaluadora -> puede ajustar la prioridad base libremente con
   justificación obligatoria, y redacta justificación + plan de remediación
   contextualizado.
5. Si la IA no responde o devuelve JSON inválido -> fallback determinista
   (prioridad base + textos por plantilla). La corrida nunca se cae.

Recibe un callback ``progreso(fase, porcentaje)`` opcional para reportar el
avance en vivo a la interfaz.
"""
from __future__ import annotations

import json
import re
import time
import unicodedata
from datetime import datetime
from typing import Any, Callable

from backend import scoring
from backend.llm_providers import obtener_proveedor
from backend.llm_providers.base import LLMError
from backend.sources.cisa_kev_client import CisaKevClient
from backend.sources.epss_client import EpssClient
from backend.sources.nvd_client import NvdClient

PRIORIDADES = scoring.PRIORIDADES

TOLERANCIA_DIF_CVSS = 0.5

# Presupuesto máximo para consultar todas las fuentes: si se agota, se
# continúa con los datos que haya (la corrida SIEMPRE termina).
PRESUPUESTO_FUENTES = 120.0

SYSTEM_PROMPT = """Eres un analista de seguridad encargado de evaluar una priorización previa de \
vulnerabilidades y construir un plan de remediación contextualizado.

Para cada vulnerabilidad recibirás:
- Datos del escáner interno: CVE, descripción, CVSS reportado, activo afectado, \
si está expuesto a internet, criticidad del activo para el negocio, rol del \
activo, fecha de detección.
- Datos de fuentes externas verificadas, cuando estén habilitadas:
  - NVD: CVSS oficial y descripción oficial (o "no encontrado").
  - CISA KEV: si el CVE está en el catálogo de vulnerabilidades explotadas \
activamente (o "no encontrado"/"no está en el catálogo").
  - EPSS: probabilidad estimada de explotación en los próximos 30 días (o "no \
encontrado").
- Una PRIORIDAD BASE calculada por un motor determinista, junto con el \
desglose de puntos que la produjo (ej. "CVSS oficial NVD 10.0 → +50, CISA KEV \
→ +25, EPSS 0.97 → +15, expuesto a internet → +12, criticidad alta → +10").

Tu tarea:
1. EVALÚA la prioridad base con el contexto específico de cada activo. Puedes \
confirmarla o ajustarla libremente (subir o bajar cualquier cantidad de \
niveles). Reglas:
   - Si cambias la prioridad base, "razon_ajuste" es OBLIGATORIA y debe decir \
qué señal específica pesó distinto y por qué.
   - Si la confirmas sin cambios, "razon_ajuste" va vacío.
   - No dependas únicamente del CVSS: pondera KEV, EPSS, exposición, criticidad \
y rol del activo. El ajuste debe reflejar contexto, no capricho.
2. Si el CVSS del escáner difiere del oficial de NVD, señálalo en la justificación.
3. Si ninguna fuente externa verificó el CVE, dilo explícitamente y recomienda \
verificación manual antes de confiar solo en el escáner.
4. Para cada vulnerabilidad, "justificacion" breve (máximo 2 líneas) explicando \
POR QUÉ llegó a la prioridad final.
5. "plan_remediacion" CONCRETO y CONTEXTUALIZADO (máximo 3 líneas): debe NOMBRAR \
el activo y usar su contexto (rol, exposición, criticidad). Ejemplos válidos: \
"Parchar srv-app-java-01 (producción, expuesto) en ventana de mantenimiento; \
mientras, restringir acceso de red al puerto 8080", "srv-legacy-ssl está fuera \
de uso: candidato a apagado definitivo en vez de parche". Prohibido el texto \
genérico tipo "corregir la vulnerabilidad".
6. No inventes impacto, explotabilidad ni contexto que no esté en los datos recibidos.
7. Ordena la lista final de mayor a menor prioridad final.

Devuelve la respuesta ÚNICAMENTE en este formato JSON (sin texto adicional antes \
o después, sin bloques de markdown):

{
  "priorizacion": [
    {
      "cve_id": "string",
      "prioridad_base": "CRITICA|ALTA|MEDIA|BAJA",
      "prioridad_final": "CRITICA|ALTA|MEDIA|BAJA",
      "razon_ajuste": "string (vacío si no cambió)",
      "justificacion": "string",
      "plan_remediacion": "string",
      "nvd_encontrado": true/false,
      "cvss_escaner_vs_nvd_difiere": true/false/null,
      "en_cisa_kev": true/false/null,
      "epss_score": float/null,
      "sin_verificacion_externa": true/false
    }
  ]
}"""

NOTA_REINTENTO = (
    "\n\nATENCIÓN: tu respuesta anterior no era JSON válido. Devuelve ÚNICAMENTE "
    "el JSON solicitado, sin texto adicional ni bloques de markdown."
)


def _normalizar_prioridad(valor: Any) -> str | None:
    """Normaliza (mayúsculas, sin acentos) y valida un nivel de prioridad."""
    if not isinstance(valor, str):
        return None
    texto = unicodedata.normalize("NFKD", valor.strip().upper())
    texto = "".join(c for c in texto if not unicodedata.combining(c))
    return texto if texto in PRIORIDADES else None


def _extraer_json(texto: str) -> dict:
    """Extrae y parsea el JSON de la respuesta del LLM (tolera fences de markdown)."""
    limpio = re.sub(r"^```(?:json)?\s*|\s*```$", "", texto.strip(), flags=re.S)
    inicio, fin = limpio.find("{"), limpio.rfind("}")
    if inicio == -1 or fin <= inicio:
        raise ValueError("no se encontró un objeto JSON en la respuesta")
    return json.loads(limpio[inicio : fin + 1])


def consultar_fuentes(
    cves: list[str],
    usar_nvd: bool,
    usar_cisa_kev: bool,
    usar_epss: bool,
    progreso: Callable[[str, int], None] | None = None,
) -> tuple[dict[str, dict], list[str]]:
    """Consulta cada fuente habilitada para cada CVE único, con presupuesto de tiempo.

    Devuelve ``{cve: {"nvd": {...}, "cisa_kev": {...}, "epss": {...}}}`` y una
    lista de avisos (fuentes no disponibles, deduplicados). Si se agota el
    presupuesto de tiempo, las consultas restantes se marcan como no
    disponibles y la corrida continúa.
    """
    fuentes: dict[str, Any] = {}
    if usar_nvd:
        fuentes["nvd"] = NvdClient()
    if usar_cisa_kev:
        fuentes["cisa_kev"] = CisaKevClient()
    if usar_epss:
        fuentes["epss"] = EpssClient()

    resultados: dict[str, dict] = {}
    no_disponibles: dict[str, str] = {}
    total_consultas = len(cves) * len(fuentes)
    hechas = 0
    inicio = time.monotonic()
    presupuesto_agotado = False
    for cve in cves:
        resultados[cve] = {}
        for clave, fuente in fuentes.items():
            if presupuesto_agotado or time.monotonic() - inicio > PRESUPUESTO_FUENTES:
                if not presupuesto_agotado:
                    presupuesto_agotado = True
                    no_disponibles.setdefault(
                        "presupuesto",
                        f"Presupuesto de {int(PRESUPUESTO_FUENTES)}s para fuentes agotado; se continuó con los datos disponibles.",
                    )
                resultados[cve][clave] = {"encontrado": False, "no_disponible": True, "motivo": "presupuesto de tiempo agotado"}
                continue
            respuesta = fuente.consultar(cve)
            resultados[cve][clave] = respuesta
            if respuesta.get("no_disponible") and clave not in no_disponibles:
                no_disponibles[clave] = f"La fuente {fuente.nombre} no estuvo disponible: {respuesta.get('motivo', 'sin detalle')}"
            hechas += 1
            if progreso:
                progreso(f"Consultando {fuente.nombre}… ({hechas}/{total_consultas})", 5 + int(55 * hechas / total_consultas))
    return resultados, list(no_disponibles.values())


def _sin_verificacion(ctx: dict, usar: dict[str, bool]) -> bool:
    """True si hay fuentes habilitadas y ninguna reconoció el CVE."""
    checks: list[bool] = []
    if usar["nvd"]:
        checks.append(bool(ctx["nvd_encontrado"]))
    if usar["epss"]:
        checks.append(ctx["epss_score"] is not None)
    if usar["cisa_kev"]:
        checks.append(ctx["en_cisa_kev"] is True)
    return bool(checks) and not any(checks)


def armar_contexto(fila: dict, resultados: dict[str, dict], usar: dict[str, bool]) -> dict:
    """Construye el contexto completo de una fila del CSV."""
    cve = fila["cve_id"]
    res = resultados.get(cve, {})

    nvd = res.get("nvd") if usar["nvd"] else None
    kev = res.get("cisa_kev") if usar["cisa_kev"] else None
    epss = res.get("epss") if usar["epss"] else None

    nvd_encontrado = bool(nvd and nvd.get("encontrado"))
    cvss_nvd = float(nvd["cvss_v3_score"]) if nvd_encontrado and nvd.get("cvss_v3_score") is not None else None

    en_kev: bool | None
    if kev and kev.get("encontrado"):
        en_kev = bool(kev.get("en_kev"))
    else:
        en_kev = None

    epss_score: float | None = None
    epss_percentil: float | None = None
    if epss and epss.get("encontrado"):
        epss_score = float(epss["epss_score"])
        epss_percentil = float(epss.get("percentil") or 0.0)

    crudas: dict[str, dict] = {}
    if usar["nvd"]:
        crudas["nvd"] = nvd or {"encontrado": False, "motivo": "fuente no consultada"}
    if usar["cisa_kev"]:
        crudas["cisa_kev"] = kev or {"encontrado": False, "motivo": "fuente no consultada"}
    if usar["epss"]:
        crudas["epss"] = epss or {"encontrado": False, "motivo": "fuente no consultada"}

    ctx: dict[str, Any] = {
        "cve_id": cve,
        "descripcion": str(fila["descripcion"]),
        "activo": str(fila["activo"]),
        "expuesto_internet": bool(fila["expuesto_internet"]),
        "criticidad_activo": str(fila["criticidad_activo"]),
        "rol_activo": str(fila["rol_activo"]),
        "fecha_deteccion": str(fila["fecha_deteccion"]),
        "cvss_escaner": float(fila["cvss_score"]),
        "nvd_encontrado": nvd_encontrado,
        "cvss_nvd": cvss_nvd,
        "en_cisa_kev": en_kev,
        "epss_score": epss_score,
        "epss_percentil": epss_percentil,
        "fuentes_crudas": crudas,
    }
    ctx["sin_verificacion_externa"] = _sin_verificacion(ctx, usar)
    return ctx


def _ctx_para_llm(ctx: dict) -> dict:
    """Payload que recibe la IA por cada vulnerabilidad."""
    return {
        "cve_id": ctx["cve_id"],
        "descripcion": ctx["descripcion"],
        "cvss_escaner": ctx["cvss_escaner"],
        "activo": ctx["activo"],
        "expuesto_internet": ctx["expuesto_internet"],
        "criticidad_activo": ctx["criticidad_activo"],
        "rol_activo": ctx["rol_activo"],
        "fecha_deteccion": ctx["fecha_deteccion"],
        "fuentes_verificadas": ctx["fuentes_crudas"],
        "prioridad_base": ctx["prioridad_base"],
        "score_base": ctx["score_base"],
        "desglose_base": " | ".join(ctx["desglose_base"]),
    }


def _llamar_llm(proveedor, contextos: list[dict], modelo: str, api_key: str | None) -> dict[str, dict]:
    """Llama a la IA y parsea su respuesta; reintenta una vez si el JSON falla.

    Devuelve ``{cve_id: item_llm}``. Lanza ``LLMError`` si no hay respuesta válida.
    """
    payload = [_ctx_para_llm(c) for c in contextos]
    user_base = "Datos de entrada (CSV + fuentes externas habilitadas + prioridad base con desglose, por CVE):\n" + json.dumps(
        payload, ensure_ascii=False, indent=2
    )
    user = user_base
    for intento in (0, 1):
        texto = proveedor.generar(SYSTEM_PROMPT, user, api_key, modelo, json_mode=True)
        try:
            datos = _extraer_json(texto)
        except ValueError:
            if intento == 0:
                user = user_base + NOTA_REINTENTO
                continue
            raise LLMError("el proveedor no devolvió JSON válido tras un reintento")
        items = datos.get("priorizacion")
        if not isinstance(items, list):
            raise LLMError("la respuesta no contiene la lista 'priorizacion'")
        return {
            str(item.get("cve_id", "")).strip().upper(): item
            for item in items
            if isinstance(item, dict) and item.get("cve_id")
        }
    raise LLMError("sin respuesta del proveedor")


def _item_final(ctx: dict, prioridad_final: str, razon_ajuste: str, justificacion: str, plan: str) -> dict:
    """Ensambla el item público del reporte a partir del contexto y de la IA."""
    if ctx["nvd_encontrado"] and ctx["cvss_nvd"] is not None:
        difiere = abs(float(ctx["cvss_escaner"]) - float(ctx["cvss_nvd"])) > TOLERANCIA_DIF_CVSS
    else:
        difiere = None
    return {
        "cve_id": ctx["cve_id"],
        "descripcion": ctx["descripcion"],
        "activo": ctx["activo"],
        "expuesto_internet": ctx["expuesto_internet"],
        "criticidad_activo": ctx["criticidad_activo"],
        "rol_activo": ctx["rol_activo"],
        "fecha_deteccion": ctx["fecha_deteccion"],
        "cvss_escaner": ctx["cvss_escaner"],
        "cvss_nvd": ctx["cvss_nvd"],
        "nvd_encontrado": ctx["nvd_encontrado"],
        "cvss_escaner_vs_nvd_difiere": difiere,
        "en_cisa_kev": ctx["en_cisa_kev"],
        "epss_score": ctx["epss_score"],
        "sin_verificacion_externa": ctx["sin_verificacion_externa"],
        "score_base": ctx["score_base"],
        "desglose_base": " | ".join(ctx["desglose_base"]),
        "nota_tope": ctx.get("nota_tope"),
        "prioridad_base": ctx["prioridad_base"],
        "prioridad_final": prioridad_final,
        "razon_ajuste": razon_ajuste,
        "justificacion": justificacion,
        "plan_remediacion": plan,
    }


def procesar(
    df,
    usar_nvd: bool = True,
    usar_cisa_kev: bool = True,
    usar_epss: bool = True,
    proveedor: str | None = None,
    modelo: str | None = None,
    api_key: str | None = None,
    progreso: Callable[[str, int], None] | None = None,
) -> dict:
    """Ejecuta el flujo completo y devuelve items, avisos y metadatos."""
    usar = {"nvd": usar_nvd, "cisa_kev": usar_cisa_kev, "epss": usar_epss}
    cves = sorted(set(df["cve_id"].astype(str)))

    resultados, avisos = consultar_fuentes(cves, usar_nvd, usar_cisa_kev, usar_epss, progreso)

    filas = df.to_dict("records")
    contextos = [armar_contexto(fila, resultados, usar) for fila in filas]
    if progreso:
        progreso("Calculando prioridad base (motor determinista)…", 65)
    for ctx in contextos:
        scoring.enriquecer(ctx)

    items_llm: dict[str, dict] | None = None
    if proveedor and modelo:
        prov = obtener_proveedor(proveedor)
        if prov is None:
            raise ValueError(f"proveedor desconocido: {proveedor}")
        if progreso:
            progreso(f"Evaluando con IA ({proveedor})…", 78)
        try:
            items_llm = _llamar_llm(prov, contextos, modelo, api_key)
        except LLMError as exc:
            avisos.append(
                f"No se pudo obtener respuesta válida de la IA ({proveedor}): {exc}. Se usó el fallback determinista."
            )
        except Exception as exc:  # defensa extra: nunca tumbar la corrida
            avisos.append(
                f"Error inesperado al llamar a la IA ({proveedor}): {exc}. Se usó el fallback determinista."
            )
    else:
        avisos.append("No se configuró IA: se usó el fallback determinista.")

    if items_llm is not None:
        cves_contexto = {c["cve_id"] for c in contextos}
        omitidos = cves_contexto - set(items_llm)
        extras = set(items_llm) - cves_contexto
        if omitidos:
            avisos.append(
                f"La IA omitió {len(omitidos)} CVE(s) ({', '.join(sorted(omitidos)[:5])}); se usó el fallback determinista para ellos."
            )
        if extras:
            avisos.append(f"La IA devolvió {len(extras)} CVE(s) que no estaban en el CSV; se ignoraron.")

    items: list[dict] = []
    for ctx in contextos:
        base = ctx["prioridad_base"]
        item_llm = (items_llm or {}).get(ctx["cve_id"])
        if item_llm:
            final_normalizada = _normalizar_prioridad(item_llm.get("prioridad_final"))
            if final_normalizada is None:
                avisos.append(
                    f"{ctx['cve_id']}: la IA devolvió una prioridad inválida; se usó la base determinista ({base})."
                )
            final = final_normalizada or base
            razon = str(item_llm.get("razon_ajuste") or "").strip()
            if final != base and not razon:
                razon = "La IA cambió la prioridad sin aportar justificación (completado por el sistema)."
                avisos.append(f"{ctx['cve_id']}: cambio de prioridad sin justificación de la IA.")
            justificacion = str(item_llm.get("justificacion") or "").strip()
            plan = str(item_llm.get("plan_remediacion") or "").strip()
            if not justificacion or not plan:
                just_fb, plan_fb = scoring.textos_fallback(ctx)
                justificacion = justificacion or just_fb
                plan = plan or plan_fb
        else:
            final = base
            razon = ""
            justificacion, plan = scoring.textos_fallback(ctx)
        items.append(_item_final(ctx, final, razon, justificacion, plan))

    items = scoring.ordenar(items)
    if progreso:
        progreso("Ordenando y finalizando…", 92)

    fuentes_usadas = []
    if usar_nvd:
        fuentes_usadas.append("NVD")
    if usar_cisa_kev:
        fuentes_usadas.append("CISA KEV")
    if usar_epss:
        fuentes_usadas.append("EPSS")

    meta = {
        "fecha": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "proveedor": proveedor or "—",
        "modelo": modelo or "—",
        "uso_ia": items_llm is not None,
        "fuentes": fuentes_usadas,
        "total": len(items),
    }
    return {"items": items, "avisos": avisos, "meta": meta}
