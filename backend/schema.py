"""Validación del CSV de entrada con pandas."""
from __future__ import annotations

import io
import re

import pandas as pd

COLUMNAS = [
    "cve_id",
    "descripcion",
    "cvss_score",
    "activo",
    "expuesto_internet",
    "criticidad_activo",
    "rol_activo",
    "fecha_deteccion",
]

_PATRON_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CRITICIDADES = {"alta", "media", "baja"}

_TRUE = {"si", "sí", "yes", "true", "1", "on"}
_FALSE = {"no", "not", "false", "0", "off"}


class SchemaError(ValueError):
    """Error de validación del CSV, con mensaje legible para el usuario."""


def _parse_bool(valor: object) -> bool:
    """Tolera si/sí/yes/true/1 y sus negativos."""
    texto = str(valor).strip().lower()
    if texto in _TRUE:
        return True
    if texto in _FALSE:
        return False
    raise SchemaError(f"valor inválido en 'expuesto_internet': '{valor}' (use si/no)")


def validar_csv_bytes(data: bytes) -> pd.DataFrame:
    """Lee y valida el CSV; lanza SchemaError con detalle si algo falla."""
    for encoding in ("utf-8", "latin-1"):
        try:
            df = pd.read_csv(io.BytesIO(data), encoding=encoding, dtype=str)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise SchemaError("no se pudo decodificar el archivo; use codificación UTF-8")

    df.columns = [str(c).strip() for c in df.columns]
    faltantes = [c for c in COLUMNAS if c not in df.columns]
    if faltantes:
        recibidas = ", ".join(df.columns) if len(df.columns) else "(ninguna)"
        raise SchemaError(
            f"faltan columnas obligatorias: {', '.join(faltantes)}. Recibidas: {recibidas}"
        )

    # cve_id
    df["cve_id"] = df["cve_id"].astype(str).str.strip().str.upper()
    invalidos = df.loc[~df["cve_id"].str.match(_PATRON_CVE), "cve_id"].unique()
    if len(invalidos):
        raise SchemaError(
            f"cve_id inválidos (formato esperado CVE-AAAA-NNNN): {', '.join(invalidos[:5])}"
        )

    # cvss_score
    serie_cvss = df["cvss_score"].str.replace(",", ".", regex=False)
    cvss = pd.to_numeric(serie_cvss, errors="coerce")
    malos = df.loc[cvss.isna() | (cvss < 0) | (cvss > 10), "cvss_score"].unique()
    if len(malos):
        raise SchemaError(
            f"cvss_score debe ser numérico entre 0 y 10; valores inválidos: {', '.join(str(m) for m in malos[:5])}"
        )
    df["cvss_score"] = cvss.astype(float)

    # expuesto_internet
    try:
        df["expuesto_internet"] = df["expuesto_internet"].map(_parse_bool)
    except SchemaError as exc:
        raise SchemaError(str(exc))

    # criticidad_activo
    criticidad = df["criticidad_activo"].astype(str).str.strip().str.lower()
    invalidas = df.loc[~criticidad.isin(_CRITICIDADES), "criticidad_activo"].unique()
    if len(invalidas):
        raise SchemaError(
            f"criticidad_activo debe ser alta/media/baja; valores inválidos: {', '.join(invalidas[:5])}"
        )
    df["criticidad_activo"] = criticidad

    # fecha_deteccion
    fechas = pd.to_datetime(df["fecha_deteccion"], errors="coerce")
    if fechas.isna().any():
        malas = df.loc[fechas.isna(), "fecha_deteccion"].unique()
        raise SchemaError(
            f"fecha_deteccion inválida (use AAAA-MM-DD): {', '.join(str(m) for m in malas[:5])}"
        )
    df["fecha_deteccion"] = fechas.dt.strftime("%Y-%m-%d")

    return df[COLUMNAS]
