"""Fuente verificada: NVD (National Vulnerability Database, NIST).

Usa el API REST 2.0 de NVD. Sin API key el límite es de 5 requests/30s; con la
key gratuita (variable de entorno ``NVD_API_KEY``) sube a 50 requests/30s.
"""
from __future__ import annotations

import os
import time

import requests

from backend.sources.base import USER_AGENT, FuenteVerificada

URL_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = 15
ESPERA_SIN_KEY = 6.2  # segundos entre consultas sin API key (límite: 5 req/30s)

_PREFERENCIA_METRICAS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


class NvdClient(FuenteVerificada):
    """Devuelve CVSS oficial, severidad, descripción y referencias del CVE."""

    nombre = "NVD"

    def __init__(self) -> None:
        self._api_key = os.environ.get("NVD_API_KEY", "").strip()
        self._cache: dict[str, dict] = {}
        self._ultima_consulta = 0.0

    def consultar(self, cve_id: str) -> dict:
        """Consulta NVD para un CVE. Cachea respuestas por corrida."""
        cve = cve_id.strip().upper()
        if cve in self._cache:
            return self._cache[cve]
        self._respetar_limite()
        headers = {"User-Agent": USER_AGENT}
        if self._api_key:
            headers["apiKey"] = self._api_key
        resp = None
        for intento in range(2):  # un reintento ante error de red
            try:
                resp = requests.get(URL_NVD, params={"cveId": cve}, headers=headers, timeout=TIMEOUT)
                break
            except requests.RequestException:
                if intento == 0:
                    time.sleep(1.0)
                    continue
                resultado: dict = {"encontrado": False, "no_disponible": True, "motivo": "error de red tras reintento"}
                self._cache[cve] = resultado
                return resultado
        if resp.status_code == 404:
            resultado = {"encontrado": False}
        elif resp.status_code != 200:
            resultado = {"encontrado": False, "no_disponible": True, "motivo": f"HTTP {resp.status_code}"}
        else:
            try:
                datos = resp.json()
            except ValueError:
                datos = {}
            vulnerabilidades = datos.get("vulnerabilities") or []
            if not vulnerabilidades:
                resultado = {"encontrado": False}
            else:
                cve_info = vulnerabilidades[0].get("cve", {})
                cvss, severidad = self._extraer_cvss(cve_info)
                resultado = {
                    "encontrado": True,
                    "cvss_v3_score": cvss,
                    "severidad_oficial": severidad,
                    "descripcion_oficial": self._extraer_descripcion(cve_info),
                    "referencias": self._extraer_referencias(cve_info),
                }
        self._cache[cve] = resultado
        return resultado

    def _respetar_limite(self) -> None:
        """Espacia las consultas cuando no hay API key (5 req/30s)."""
        if self._api_key:
            self._ultima_consulta = time.monotonic()
            return
        espera = ESPERA_SIN_KEY - (time.monotonic() - self._ultima_consulta)
        if espera > 0:
            time.sleep(espera)
        self._ultima_consulta = time.monotonic()

    @staticmethod
    def _extraer_cvss(cve_info: dict) -> tuple[float | None, str | None]:
        metricas = cve_info.get("metrics") or {}
        for clave in _PREFERENCIA_METRICAS:
            entradas = metricas.get(clave) or []
            if entradas:
                cvss_data = entradas[0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                severidad = cvss_data.get("baseSeverity")
                if score is not None:
                    return float(score), severidad
        return None, None

    @staticmethod
    def _extraer_descripcion(cve_info: dict) -> str:
        descripciones = cve_info.get("descriptions") or []
        for d in descripciones:
            if d.get("lang") == "en":
                return d.get("value", "")
        return descripciones[0].get("value", "") if descripciones else ""

    @staticmethod
    def _extraer_referencias(cve_info: dict) -> list[str]:
        referencias = cve_info.get("references") or []
        return [r.get("url") for r in referencias[:3] if r.get("url")]
