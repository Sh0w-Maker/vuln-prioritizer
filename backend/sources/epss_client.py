"""Fuente verificada: EPSS (Exploit Prediction Scoring System, FIRST.org).

Devuelve la probabilidad estimada de explotación en los próximos 30 días.
"""
from __future__ import annotations

import time

import requests

from backend.sources.base import USER_AGENT, FuenteVerificada

URL_EPSS = "https://api.first.org/data/v1/epss"
TIMEOUT = 15


class EpssClient(FuenteVerificada):
    """Consulta el score EPSS y el percentil para un CVE."""

    nombre = "EPSS"

    def consultar(self, cve_id: str) -> dict:
        cve = cve_id.strip().upper()
        resp = None
        for intento in range(2):  # un reintento ante error de red
            try:
                resp = requests.get(
                    URL_EPSS, params={"cve": cve}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT
                )
                break
            except requests.RequestException:
                if intento == 0:
                    time.sleep(1.0)
                    continue
                return {"encontrado": False, "no_disponible": True, "motivo": "error de red tras reintento"}
        if resp.status_code != 200:
            return {"encontrado": False, "no_disponible": True, "motivo": f"HTTP {resp.status_code}"}
        try:
            datos = resp.json()
        except ValueError:
            return {"encontrado": False, "no_disponible": True, "motivo": "respuesta no JSON"}
        filas = datos.get("data") or []
        if not filas:
            return {"encontrado": False}
        try:
            epss = float(filas[0]["epss"])
            percentil = float(filas[0].get("percentile") or 0.0)
        except (KeyError, TypeError, ValueError):
            return {"encontrado": False, "no_disponible": True, "motivo": "respuesta sin datos de score"}
        return {"encontrado": True, "epss_score": epss, "percentil": percentil}
