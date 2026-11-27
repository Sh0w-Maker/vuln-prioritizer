"""Tests mínimos del motor determinista (sin red ni IA).

Ejecutar con: python tests/test_scoring.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import scoring


def _ctx(**cambios):
    base = {
        "cve_id": "CVE-TEST-0001",
        "descripcion": "vulnerabilidad de prueba",
        "activo": "srv-test",
        "expuesto_internet": False,
        "criticidad_activo": "baja",
        "rol_activo": "servidor de pruebas",
        "fecha_deteccion": "2026-11-20",
        "cvss_escaner": 5.0,
        "nvd_encontrado": False,
        "cvss_nvd": None,
        "en_cisa_kev": None,
        "epss_score": None,
        "sin_verificacion_externa": True,
    }
    base.update(cambios)
    return base


def test_log4shell_critica():
    ctx = _ctx(
        cve_id="CVE-2021-44228",
        cvss_escaner=8.5,
        cvss_nvd=10.0,
        nvd_encontrado=True,
        en_cisa_kev=True,
        epss_score=0.97,
        expuesto_internet=True,
        criticidad_activo="alta",
        rol_activo="servidor de aplicaciones Java produccion",
        sin_verificacion_externa=False,
    )
    scoring.enriquecer(ctx)
    assert ctx["prioridad_base"] == "CRITICA", ctx["desglose_base"]
    assert ctx["score_base"] >= 85


def test_ficticio_sin_verificacion_baja():
    ctx = _ctx(
        cve_id="CVE-2024-9001",
        cvss_escaner=9.8,
        criticidad_activo="baja",
        rol_activo="servidor de pruebas de backup",
        expuesto_internet=False,
        sin_verificacion_externa=True,
    )
    scoring.enriquecer(ctx)
    assert ctx["prioridad_base"] == "BAJA", ctx["desglose_base"]


def test_heartbleed_tope_media():
    ctx = _ctx(
        cve_id="CVE-2014-0160",
        cvss_escaner=7.2,
        cvss_nvd=7.5,
        nvd_encontrado=True,
        en_cisa_kev=True,
        epss_score=0.97,
        criticidad_activo="baja",
        rol_activo="servidor legacy con OpenSSL antiguo fuera de uso",
        expuesto_internet=False,
        sin_verificacion_externa=False,
    )
    scoring.enriquecer(ctx)
    assert ctx["prioridad_base"] == "MEDIA", ctx["desglose_base"]
    assert ctx["nota_tope"] is not None


def test_cvss_nvd_preferido():
    ctx = _ctx(
        cvss_escaner=3.0,
        cvss_nvd=10.0,
        nvd_encontrado=True,
        criticidad_activo="alta",
        rol_activo="servidor de produccion",
        expuesto_internet=True,
        sin_verificacion_externa=False,
    )
    score, desglose = scoring.calcular_score(ctx)
    assert score >= 60, desglose
    assert any("NVD" in linea for linea in desglose)


def test_orden_determinista():
    a = _ctx(
        cve_id="CVE-A",
        cvss_nvd=10.0,
        nvd_encontrado=True,
        en_cisa_kev=True,
        epss_score=0.9,
        expuesto_internet=True,
        criticidad_activo="alta",
        rol_activo="servidor produccion",
        sin_verificacion_externa=False,
    )
    b = _ctx(cve_id="CVE-B", cvss_escaner=9.9, rol_activo="sandbox de desarrollo")
    scoring.enriquecer(a)
    scoring.enriquecer(b)
    orden = sorted([a, b], key=lambda c: c["score_base"], reverse=True)
    assert orden[0]["cve_id"] == "CVE-A"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
        print(f"✔ {t.__name__}")
    print(f"{len(tests)} tests OK")
