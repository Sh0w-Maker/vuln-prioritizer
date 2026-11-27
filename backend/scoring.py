"""Capa 1: motor determinista de priorización.

Calcula un score y una prioridad base por vulnerabilidad combinando severidad
(CVSS), explotación activa (KEV), probabilidad (EPSS), exposición a internet,
criticidad y rol del activo. Todo es puro (sin red ni IA) para que el resultado
sea reproducible, explicable y testeable.

Los pesos y umbrales son constantes ajustables al inicio de este archivo.
"""
from __future__ import annotations

# --- Constantes ajustables ---------------------------------------------------
PESO_KEV = 25
PESO_EPSS_ALTO = 15
PESO_EPSS_MEDIO = 8
PESO_EXPUESTO = 12
PESO_CRITICIDAD_ALTA = 10
PESO_CRITICIDAD_MEDIA = 5
PESO_ROL_NO_PRODUCTIVO = -10
PESO_SIN_VERIFICACION = -8

UMBRAL_CRITICA = 85
UMBRAL_ALTA = 65
UMBRAL_MEDIA = 45

PALABRAS_NO_PRODUCTIVO = (
    "prueba", "pruebas", "test", "dev", "desarrollo", "sandbox", "staging",
    "qa", "legacy", "fuera de uso", "archivado", "sin uso", "deprecado",
    "deprecated",
)

PALABRAS_FUERA_DE_USO = (
    "legacy", "fuera de uso", "archivado", "sin uso", "deprecado", "deprecated",
)

PRIORIDADES = {"CRITICA": 4, "ALTA": 3, "MEDIA": 2, "BAJA": 1}


def rol_no_productivo(rol: str) -> bool:
    """True si el rol indica un activo de pruebas/dev/legacy/sandbox."""
    texto = (rol or "").lower()
    return any(p in texto for p in PALABRAS_NO_PRODUCTIVO)


def rol_fuera_de_uso(rol: str) -> bool:
    """True si el rol indica un activo fuera de uso o archivado."""
    texto = (rol or "").lower()
    return any(p in texto for p in PALABRAS_FUERA_DE_USO)


def calcular_score(ctx: dict) -> tuple[int, list[str]]:
    """Calcula el score (0-100+) y el desglose de puntos para un contexto.

    Usa el CVSS oficial de NVD cuando está disponible; si no, el del escáner
    (indicándolo en el desglose).
    """
    puntos = 0
    desglose: list[str] = []

    cvss = ctx.get("cvss_nvd")
    if cvss is not None:
        origen = f"CVSS oficial NVD {cvss}"
    else:
        cvss = ctx.get("cvss_escaner") or 0.0
        origen = f"CVSS del escáner {cvss}"
    aporte = int(round(float(cvss) * 5))
    puntos += aporte
    desglose.append(f"{origen} → +{aporte}")

    if ctx.get("en_cisa_kev") is True:
        puntos += PESO_KEV
        desglose.append(f"CISA KEV (explotación activa confirmada) → +{PESO_KEV}")

    epss = ctx.get("epss_score")
    if epss is not None:
        if epss >= 0.5:
            puntos += PESO_EPSS_ALTO
            desglose.append(f"EPSS {epss:.2f} → +{PESO_EPSS_ALTO}")
        elif epss >= 0.1:
            puntos += PESO_EPSS_MEDIO
            desglose.append(f"EPSS {epss:.2f} → +{PESO_EPSS_MEDIO}")
        else:
            desglose.append(f"EPSS {epss:.2f} → +0")

    if ctx.get("expuesto_internet"):
        puntos += PESO_EXPUESTO
        desglose.append(f"Expuesto a internet → +{PESO_EXPUESTO}")

    criticidad = (ctx.get("criticidad_activo") or "").lower()
    if criticidad == "alta":
        puntos += PESO_CRITICIDAD_ALTA
        desglose.append(f"Criticidad del activo: alta → +{PESO_CRITICIDAD_ALTA}")
    elif criticidad == "media":
        puntos += PESO_CRITICIDAD_MEDIA
        desglose.append(f"Criticidad del activo: media → +{PESO_CRITICIDAD_MEDIA}")

    if rol_no_productivo(ctx.get("rol_activo", "")):
        puntos += PESO_ROL_NO_PRODUCTIVO
        desglose.append(f"Rol no productivo (pruebas/dev/legacy) → {PESO_ROL_NO_PRODUCTIVO}")

    if ctx.get("sin_verificacion_externa"):
        puntos += PESO_SIN_VERIFICACION
        desglose.append(f"Sin verificación externa → {PESO_SIN_VERIFICACION}")

    desglose.append(f"Total → {puntos}")
    return puntos, desglose


def score_a_prioridad(score: int) -> str:
    """Convierte el score en una prioridad con los umbrales definidos."""
    if score >= UMBRAL_CRITICA:
        return "CRITICA"
    if score >= UMBRAL_ALTA:
        return "ALTA"
    if score >= UMBRAL_MEDIA:
        return "MEDIA"
    return "BAJA"


def enriquecer(ctx: dict) -> dict:
    """Calcula score, desglose y prioridad base y los agrega al contexto.

    Aplica la regla dura: activo fuera de uso y sin exposición a internet →
    prioridad máxima MEDIA (el riesgo es residual).
    """
    score, desglose = calcular_score(ctx)
    prioridad = score_a_prioridad(score)
    nota_tope: str | None = None
    if (
        rol_fuera_de_uso(ctx.get("rol_activo", ""))
        and not ctx.get("expuesto_internet")
        and prioridad in ("CRITICA", "ALTA")
    ):
        nota_tope = "Tope aplicado: activo fuera de uso y sin exposición a internet → máximo MEDIA."
        prioridad = "MEDIA"
        desglose = desglose + [nota_tope]
    ctx["score_base"] = score
    ctx["desglose_base"] = desglose
    ctx["prioridad_base"] = prioridad
    ctx["nota_tope"] = nota_tope
    return ctx


def textos_fallback(ctx: dict) -> tuple[str, str]:
    """Justificación y plan por plantilla, usados cuando la IA no responde."""
    prioridad = ctx.get("prioridad_base", "BAJA")
    cvss = ctx.get("cvss_nvd") if ctx.get("cvss_nvd") is not None else ctx.get("cvss_escaner")
    origen = "CVSS oficial NVD" if ctx.get("nvd_encontrado") else "CVSS del escáner"
    partes = [f"Prioridad {prioridad}: {origen} {cvss}"]
    if ctx.get("en_cisa_kev") is True:
        partes.append("explotación activa confirmada (CISA KEV)")
    if ctx.get("epss_score") is not None:
        partes.append(f"EPSS {ctx['epss_score']:.0%}")
    if ctx.get("expuesto_internet"):
        partes.append("expuesto a internet")
    partes.append(f"criticidad del activo: {ctx.get('criticidad_activo', '?')}")
    if ctx.get("sin_verificacion_externa"):
        partes.append("sin verificación externa: confirmar manualmente con el fabricante")
    justificacion = "; ".join(partes) + "."

    activo = ctx.get("activo", "el activo")
    if rol_fuera_de_uso(ctx.get("rol_activo", "")):
        plan = (
            f"{activo} está fuera de uso: candidato a apagado definitivo en lugar de "
            f"parche; confirmar con el dueño del activo."
        )
    elif ctx.get("expuesto_internet") and ctx.get("criticidad_activo") == "alta":
        plan = (
            f"Parchar {activo} en ventana de mantenimiento prioritaria; mientras tanto, "
            f"restringir el acceso de red a los puertos afectados y monitorear intentos de explotación."
        )
    elif ctx.get("criticidad_activo") == "alta":
        plan = (
            f"Parchar {activo} en la siguiente ventana de mantenimiento y verificar la "
            f"actualización antes de liberar a producción."
        )
    else:
        plan = (
            f"Parchar {activo} dentro del ciclo regular de actualizaciones y re-escanear "
            f"hasta confirmar el parche."
        )
    if ctx.get("sin_verificacion_externa"):
        plan += " Antes de asignar recursos, confirmar manualmente el CVE con el fabricante."
    return justificacion, plan


def ordenar(items: list[dict]) -> list[dict]:
    """Ordena de mayor a menor prioridad final; desempata por score base."""
    return sorted(
        items,
        key=lambda i: (PRIORIDADES.get(i.get("prioridad_final", "BAJA"), 0), i.get("score_base", 0)),
        reverse=True,
    )
