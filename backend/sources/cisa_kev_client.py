"""Fuente verificada: CISA KEV (Known Exploited Vulnerabilities).

El catálogo completo se descarga UNA vez por corrida (no hay endpoint por CVE)
y se cachea en memoria para buscar cada CVE.
"""
from __future__ import annotations

import time

import requests

from backend.sources.base import USER_AGENT, FuenteVerificada

URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TIMEOUT = 30


class CisaKevClient(FuenteVerificada):
    """Indica si el CVE está en el catálogo de explotación activa de CISA."""

    nombre = "CISA KEV"

    def __init__(self) -> None:
        self._catalogo: dict[str, dict] | None = None
        self._error: str | None = None

    def _descargar(self) -> None:
        """Descarga el catálogo completo una única vez por corrida."""
        for intento in range(2):  # un reintento ante error de red
            try:
                resp = requests.get(URL_KEV, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
                resp.raise_for_status()
                datos = resp.json()
                self._catalogo = {
                    str(v.get("cveID", "")).upper(): v for v in datos.get("vulnerabilities", [])
                }
                return
            except (requests.RequestException, ValueError) as exc:
                if intento == 0:
                    time.sleep(1.0)
                    continue
                self._error = f"no se pudo descargar el catálogo: {exc}"
                self._catalogo = {}

    def consultar(self, cve_id: str) -> dict:
        """Busca el CVE en el catálogo descargado (cacheado en memoria)."""
        if self._catalogo is None:
            self._descargar()
        cve = cve_id.strip().upper()
        if self._error:
            return {"encontrado": False, "no_disponible": True, "motivo": self._error}
        item = self._catalogo.get(cve)
        if item:
            return {
                "encontrado": True,
                "en_kev": True,
                "fecha_agregado": item.get("dateAdded"),
                "accion_requerida": item.get("requiredAction"),
                "nombre_vulnerabilidad": item.get("vulnerabilityName"),
            }
        # El catálogo respondió, pero ese CVE no está en la lista de explotación activa.
        return {"encontrado": True, "en_kev": False}
