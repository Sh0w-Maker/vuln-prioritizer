"""Aplicación FastAPI: sirve el frontend y los endpoints de priorización.

El procesamiento corre en un hilo por request: el POST devuelve un ``job_id``
de inmediato y el frontend consulta ``/api/progress/{job_id}`` para pintar la
barra de progreso con fases reales y, al terminar, el resultado completo.
"""
from __future__ import annotations

import logging
import shutil
import threading
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend import report, schema
from backend.llm_providers import obtener_proveedor
from backend.prioritizer import procesar

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("vuln-prioritizer")

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
OUTPUT_DIR = BASE_DIR / "output"

MEDIA_TYPES = {"html": "text/html", "csv": "text/csv", "md": "text/markdown"}

REPORTES: dict[str, dict] = {}
PROGRESO: dict[str, dict] = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Limpia los reportes temporales de corridas anteriores al arrancar."""
    if OUTPUT_DIR.exists():
        shutil.rmtree(OUTPUT_DIR, ignore_errors=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    log.info("Directorio output/ limpio; aplicación lista.")
    yield


app = FastAPI(title="vuln-prioritizer-web", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _ejecutar_job(
    job_id: str,
    df,
    usar_nvd: bool,
    usar_cisa_kev: bool,
    usar_epss: bool,
    proveedor: str,
    modelo: str,
    api_key: str | None,
) -> None:
    """Corre el pipeline en un hilo y actualiza PROGRESO[job_id] en cada fase."""

    def progreso(fase: str, porcentaje: int) -> None:
        PROGRESO[job_id].update({"fase": fase, "porcentaje": porcentaje})

    try:
        resultado = procesar(
            df,
            usar_nvd=usar_nvd,
            usar_cisa_kev=usar_cisa_kev,
            usar_epss=usar_epss,
            proveedor=proveedor,
            modelo=modelo,
            api_key=api_key,
            progreso=progreso,
        )
    except Exception as exc:
        log.exception("job %s falló", job_id)
        PROGRESO[job_id].update({"estado": "error", "fase": "Error", "mensaje": str(exc)})
        return

    items, avisos, meta = resultado["items"], resultado["avisos"], resultado["meta"]
    progreso("Generando reportes…", 95)
    try:
        carpeta = OUTPUT_DIR / job_id
        carpeta.mkdir(parents=True, exist_ok=True)
        (carpeta / "report.html").write_text(report.generar_html(items, meta, avisos), encoding="utf-8")
        (carpeta / "report.csv").write_text(report.generar_csv(items), encoding="utf-8")
        (carpeta / "report.md").write_text(report.generar_md(items, meta, avisos), encoding="utf-8")
    except Exception as exc:
        log.exception("job %s: error generando reportes", job_id)
        PROGRESO[job_id].update({"estado": "error", "fase": "Error generando reportes", "mensaje": str(exc)})
        return

    REPORTES[job_id] = {"items": items, "avisos": avisos, "meta": meta}
    PROGRESO[job_id].update(
        {
            "estado": "listo",
            "fase": "Completado",
            "porcentaje": 100,
            "resultado": {
                "report_id": job_id,
                "avisos": avisos,
                "meta": meta,
                "priorizacion": items,
            },
        }
    )
    log.info("Reporte %s generado: %d items (%s)", job_id, len(items), "con IA" if meta["uso_ia"] else "fallback determinista")


@app.get("/")
async def index() -> FileResponse:
    """Sirve la aplicación (una sola página)."""
    return FileResponse(FRONTEND_DIR / "index.html")


@app.post("/api/prioritize")
async def prioritize(
    archivo: UploadFile = File(...),
    proveedor: str = Form(...),
    modelo: str = Form(""),
    api_key: str = Form(""),
    usar_nvd: bool = Form(True),
    usar_cisa_kev: bool = Form(True),
    usar_epss: bool = Form(True),
) -> dict:
    """Valida la entrada, lanza el job en un hilo y devuelve el job_id."""
    if obtener_proveedor(proveedor) is None:
        raise HTTPException(status_code=400, detail=f"proveedor desconocido: {proveedor}")
    if not api_key.strip():
        raise HTTPException(status_code=400, detail="se requiere una API key para este proveedor")
    if not modelo.strip():
        raise HTTPException(status_code=400, detail="indica el modelo del proveedor")

    datos = await archivo.read()
    try:
        df = schema.validar_csv_bytes(datos)
    except schema.SchemaError as exc:
        raise HTTPException(status_code=400, detail=f"CSV inválido: {exc}") from exc
    if df.empty:
        raise HTTPException(status_code=400, detail="el CSV no contiene filas")

    job_id = uuid.uuid4().hex[:12]
    PROGRESO[job_id] = {"estado": "procesando", "fase": "Iniciando…", "porcentaje": 0, "resultado": None, "mensaje": None}
    log.info(
        "Job %s: %d filas (%d CVE únicos), proveedor %s, fuentes nvd=%s kev=%s epss=%s",
        job_id, len(df), df["cve_id"].nunique(), proveedor, usar_nvd, usar_cisa_kev, usar_epss,
    )
    threading.Thread(
        target=_ejecutar_job,
        args=(job_id, df, usar_nvd, usar_cisa_kev, usar_epss, proveedor, modelo.strip(), api_key.strip()),
        daemon=True,
    ).start()
    return {"job_id": job_id}


@app.get("/api/progress/{job_id}")
async def progreso_job(job_id: str) -> dict:
    """Estado del job: fase, porcentaje y, si terminó, el resultado completo."""
    estado = PROGRESO.get(job_id)
    if estado is None:
        raise HTTPException(status_code=404, detail="job no encontrado")
    return estado


@app.get("/api/download/{report_id}/{formato}")
async def descargar(report_id: str, formato: str) -> FileResponse:
    """Sirve el reporte generado en HTML, CSV o MD."""
    if report_id not in REPORTES:
        raise HTTPException(status_code=404, detail="reporte no encontrado")
    if formato not in MEDIA_TYPES:
        raise HTTPException(status_code=404, detail="formato no soportado (use html, csv o md)")
    ruta = OUTPUT_DIR / report_id / f"report.{formato}"
    return FileResponse(
        ruta,
        media_type=MEDIA_TYPES[formato],
        filename=f"reporte-vulnerabilidades-{report_id}.{formato}",
    )
