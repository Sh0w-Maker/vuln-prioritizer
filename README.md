# vuln-prioritizer-web

Aplicación web local que convierte un CSV de vulnerabilidades (salida de
escáner) en un **reporte priorizado con orden claro de atención** y un
**plan de remediación contextualizado por activo**, combinando:

- **Severidad** (CVSS del escáner + CVSS oficial de NVD)
- **Explotación activa** (catálogo CISA KEV)
- **Probabilidad de explotación** (EPSS, FIRST.org)
- **Exposición a internet** y **criticidad/rol del activo**

El procesamiento es en **dos capas**:

1. **Motor determinista** (`backend/scoring.py`): calcula un score con
   desglose de puntos y una **prioridad base** reproducible y testeable.
2. **IA evaluadora** (multi-proveedor): recibe la base + el contexto
   específico de cada activo, puede **ajustar la prioridad libremente**
   (siempre con justificación visible en el reporte) y redacta la
   justificación y el plan de remediación contextualizado.

Si la IA no responde, la corrida **nunca se cae**: se usa la prioridad base
con textos por plantilla (fallback determinista).

## Características

- Proveedores IA pluggables: **Anthropic, OpenAI, Google AI Studio (Gemini)
  y DeepSeek**. Una sola implementación cubre todos los OpenAI-compatibles
  (Gemini usa el endpoint compatible con OpenAI de Google).
- Fuentes verificadas pluggables (NVD, CISA KEV, EPSS), activables con
  checkboxes desde la UI sin tocar código.
- Salidas descargables en **HTML** (para proyectar), **CSV** (para datos) y
  **Markdown** (para el informe).
- La API key nunca se escribe a disco ni se loguea (solo vive en memoria
  durante el request).
- Errores de red de las fuentes degradan con gracia (fuente marcada como no
  disponible, el proceso continúa).

## Requisitos

- Python 3.11+
- Acceso a internet para NVD / CISA KEV / EPSS y para el proveedor IA
  (opcional si usas Ollama local para la IA; las fuentes siempre requieren red)

## Instalación y ejecución (Arch Linux)

```bash
cd vuln-prioritizer
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Abre `http://localhost:8000`, elige proveedor de IA y modelo, pega tu API
key, deja las fuentes marcadas y sube `data/sample_vulns.csv`.

### Google AI Studio (Gemini)

La key gratuita de Google AI Studio funciona directo: elige el proveedor
**Google AI Studio (Gemini)** en la UI, modelo `gemini-3.8-flash` y pega la key
tal cual (la app usa el endpoint compatible con OpenAI de Google, autenticado
con `Authorization: Bearer`). Si el modelo estuviera saturado o descontinuado,
cámbialo en el campo Modelo (es editable).

### Sin IA disponible: fallback determinista

Si la IA no responde (key inválida, proveedor saturado o sin internet), la
corrida **no se cae**: la prioridad base del motor determinista + textos por
plantilla generan el reporte completo igual. En la sustentación eso demuestra
que la priorización no depende de la IA.

### API key de NVD (opcional, recomendada para la demo)

Sin key, NVD permite ~5 requests/30s: la app espacia las consultas 6.2s
(12 CVE ≈ 75s). Con la key gratuita de
https://nvd.nist.gov/developers/request-an-api-key sube a 50/30s y la corrida
es inmediata:

```bash
export NVD_API_KEY=tu-key
```

### Sobre el dataset de demo

`data/sample_vulns.csv` mezcla CVE reales (`CVE-2021-44228`, `CVE-2019-11510`,
`CVE-2014-0160`, `CVE-2024-9003`…`9011`) con CVE **ficticios a propósito**
(`CVE-2024-99991`, `99997`, `99992`) que ninguna fuente externa reconocerá, para
demostrar el camino "❓ sin verificación externa" y los ajustes de la IA.

## Esquema del CSV de entrada

| columna | tipo | ejemplo |
|---|---|---|
| `cve_id` | string | CVE-2021-44228 |
| `descripcion` | string | Ejecución remota de código en biblioteca de logging Java |
| `cvss_score` | float 0-10 (reportado por el escáner) | 8.5 |
| `activo` | string | srv-app-java-01 |
| `expuesto_internet` | si/no | si |
| `criticidad_activo` | alta/media/baja | alta |
| `rol_activo` | string | servidor de aplicaciones Java en producción |
| `fecha_deteccion` | AAAA-MM-DD | 2026-11-20 |

## Cómo funciona la priorización base

Score = CVSS×5 (oficial NVD si existe, si no el del escáner) + señales:

| Señal | Puntos |
|---|---|
| En CISA KEV (explotación activa) | +25 |
| EPSS ≥ 0.5 / 0.1–0.5 | +15 / +8 |
| Expuesto a internet | +12 |
| Criticidad alta / media | +10 / +5 |
| Rol no productivo (pruebas/dev/legacy) | −10 |
| Sin verificación externa | −8 |

Umbrales: ≥85 CRÍTICA · ≥65 ALTA · ≥45 MEDIA · resto BAJA.
Regla dura: activo **fuera de uso** y sin exposición → máximo MEDIA.
Los pesos son constantes ajustables al inicio de `backend/scoring.py`.

## Estructura

```
vuln-prioritizer/
├── backend/
│   ├── main.py                 # FastAPI: rutas y endpoints
│   ├── scoring.py              # motor determinista (prioridad base)
│   ├── prioritizer.py          # orquestador: fuentes → base → IA → fallback
│   ├── schema.py               # validación del CSV
│   ├── report.py               # salidas HTML / CSV / MD
│   ├── sources/                # NVD, CISA KEV, EPSS (interfaz común)
│   └── llm_providers/          # Anthropic + OpenAI-compatibles (interfaz común)
├── frontend/                   # index.html, style.css, app.js (vanilla)
├── templates/report_template.html
├── data/sample_vulns.csv       # dataset de demo (CVE reales y ficticios)
├── tests/test_scoring.py       # tests del motor determinista
└── output/                     # reportes temporales (se limpian al arrancar)
```

## Tests

```bash
python tests/test_scoring.py
```

## Notas de seguridad y limitaciones

- La app corre en `127.0.0.1`, sin autenticación: **solo para uso local/demo**.
- Los datos de vulnerabilidades (nombres de activos incluidos) se envían al
  proveedor IA elegido. Para datos sensibles usa Ollama local.
- Los reportes viven en `output/` y se borran al reiniciar el servidor.
- Con CSVs muy grandes el prompt puede exceder el contexto del modelo; pensado
  para corridas de decenas de filas.
- Las respuestas de la IA se validan: JSON inválido → un reintento → fallback
  determinista. Los cambios de prioridad sin justificación se marcan en los
  avisos del reporte.
