# Especificación técnica: vuln-prioritizer-web

## 1. Resumen del proyecto

Aplicación web local (corre en `localhost`) que permite:
1. Pegar/ingresar una API key de un proveedor LLM (Anthropic) desde la interfaz.
2. Subir un CSV con vulnerabilidades detectadas (estilo salida de escáner interno).
3. Elegir, con checkboxes en la misma página, cuáles **fuentes externas
   verificadas** consultar para cada CVE (NVD, CISA KEV, EPSS — ver sección 5).
4. Procesar las vulnerabilidades con un LLM, que combina: severidad reportada por
   el escáner, datos de las fuentes externas habilitadas, exposición a internet,
   criticidad del activo, y genera además un **plan de remediación** concreto por
   cada ítem.
5. Ver el resultado en una tabla en el navegador.
6. Descargar el reporte final en HTML y en CSV.

No requiere login ni base de datos. Todo vive en la sesión del navegador y el
procesamiento es por request (sin persistencia de API keys en el servidor).

## 2. Stack técnico

- **Backend:** Python 3.11+, FastAPI, Uvicorn
- **Frontend:** HTML + CSS + JavaScript vanilla (sin frameworks). Una sola página
  (`index.html`) servida por FastAPI como estático.
- **LLM:** SDK oficial `anthropic`, cliente instanciado por request con la key que
  envía el usuario desde el formulario (nunca hardcodeada, nunca guardada en disco).
- **Datos:** `pandas` para leer/validar CSV.
- **Fuentes externas verificadas** (cada una un módulo aislado, ver sección 5):
  - NVD (National Vulnerability Database, NIST) — severidad oficial
  - CISA KEV (Known Exploited Vulnerabilities) — ¿se explota activamente?
  - EPSS (Exploit Prediction Scoring System, FIRST.org) — probabilidad de explotación
- **Reportes:** `jinja2` para generar el HTML final descargable.

### requirements.txt
```
fastapi
uvicorn[standard]
anthropic
pandas
jinja2
python-multipart
requests
```

## 3. Estructura de archivos

```
vuln-prioritizer-web/
├── requirements.txt
├── README.md
├── data/
│   └── sample_vulns.csv
├── backend/
│   ├── main.py                # FastAPI app, rutas, sirve el frontend
│   ├── llm_client.py          # cliente LLM, recibe api_key por parámetro
│   ├── sources/
│   │   ├── base.py            # interfaz común: toda fuente implementa consultar(cve_id) -> dict
│   │   ├── nvd_client.py       # fuente: NVD
│   │   ├── cisa_kev_client.py  # fuente: CISA KEV
│   │   └── epss_client.py      # fuente: EPSS
│   ├── prioritizer.py         # arma prompt (CSV + fuentes habilitadas), llama LLM, parsea respuesta JSON
│   ├── schema.py              # validación de columnas del CSV con pandas
│   └── report.py              # genera HTML y CSV de salida con jinja2
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── app.js
├── templates/
│   └── report_template.html
└── output/
    └── (reportes generados temporalmente, se limpian o se sirven para descarga)
```

## 4. Esquema del CSV de entrada

Columnas obligatorias — validar con pandas y devolver error 400 con mensaje claro
si falta alguna o el tipo no corresponde:

| columna | tipo | ejemplo |
|---|---|---|
| `cve_id` | string | CVE-2021-44228 |
| `descripcion` | string | Ejecución remota de código en biblioteca de logging Java |
| `cvss_score` | float (0-10) — **CVSS reportado por el escáner interno**, puede diferir del oficial | 8.5 |
| `activo` | string | srv-app-java-01 |
| `expuesto_internet` | bool (sí/no) | sí |
| `criticidad_activo` | enum (alta/media/baja) | alta |
| `rol_activo` | string | servidor de aplicaciones Java en producción |
| `fecha_deteccion` | date | 2026-11-20 |

## 5. Arquitectura de fuentes externas (plug-in)

Cada fuente vive en `backend/sources/` e implementa la misma interfaz:

```python
# backend/sources/base.py
from abc import ABC, abstractmethod

class FuenteVerificada(ABC):
    nombre: str  # nombre a mostrar en la UI, ej. "NVD"

    @abstractmethod
    def consultar(self, cve_id: str) -> dict:
        """Devuelve siempre un dict con al menos {"encontrado": bool, ...}.
        Nunca lanza excepción hacia afuera: errores de red se capturan y
        devuelven {"encontrado": false, "motivo": "..."}"""
        ...
```

### 5.1 NVD (`nvd_client.py`)
- `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}` (timeout 5s)
- Si existe: devuelve `cvss_v3_score`, `descripcion_oficial`, hasta 3 `referencias`.
- Si no existe (404 o ficticio): `{"encontrado": false}`.
- Variable de entorno opcional `NVD_API_KEY` para subir el límite de tasa
  (5 req/30s sin key, 50 req/30s con key gratuita).
- Espaciar llamadas ~0.5s entre requests sin key.

### 5.2 CISA KEV (`cisa_kev_client.py`)
- El catálogo completo se descarga UNA vez por corrida (no hay endpoint por CVE):
  `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- Se cachea en memoria y se busca el CVE en la lista descargada.
- Devuelve `{"encontrado": true, "en_kev": true, "fecha_agregado": "...",
  "accion_requerida": "..."}` si está en el catálogo (= se explota activamente
  ahora mismo), o `{"encontrado": true, "en_kev": false}` si no está (el catálogo
  sí respondió, pero ese CVE no está en la lista de explotación activa), o
  `{"encontrado": false}` si el catálogo no pudo descargarse.

### 5.3 EPSS (`epss_client.py`)
- `GET https://api.first.org/data/v1/epss?cve={cve_id}` (timeout 5s)
- Devuelve `{"encontrado": true, "epss_score": 0.0-1.0, "percentil": 0.0-1.0}`
  (probabilidad de explotación en los próximos 30 días).
- Si no hay datos para ese CVE: `{"encontrado": false}`.

**Por qué este diseño responde a la pregunta de "agregar/quitar fuentes":**
- **Activar/desactivar una fuente ya integrada en una corrida puntual**: se hace
  100% desde la UI con checkboxes (sección 7), sin tocar código — el backend
  simplemente no llama esa función si el checkbox llega desmarcado.
- **Agregar un tipo de fuente nuevo** (ej. un boletín de un fabricante): requiere
  crear un archivo nuevo en `sources/` que implemente `FuenteVerificada` y
  registrarlo en una lista en `main.py`. Es la única parte que sí pide escribir
  código, pero es mínima porque sigue el mismo patrón que las tres ya hechas.

## 6. Dataset de ejemplo (`data/sample_vulns.csv`)

Mezcla intencional de CVE reales y ficticios, para que se demuestren todos los
caminos: fuente encontrada con discrepancia, fuente encontrada en KEV (explotación
activa), y fuente no disponible.

```csv
cve_id,descripcion,cvss_score,activo,expuesto_internet,criticidad_activo,rol_activo,fecha_deteccion
CVE-2021-44228,Ejecucion remota de codigo en biblioteca de logging Java,8.5,srv-app-java-01,si,alta,servidor de aplicaciones Java produccion,2026-11-20
CVE-2024-9001,Vulnerabilidad en libreria de logging interna,9.8,srv-backup-test,no,baja,servidor de pruebas de backup,2026-11-18
CVE-2024-9003,Cross-site scripting reflejado,6.1,srv-web-prod-02,si,alta,servidor web produccion,2026-11-22
CVE-2024-9004,Denegacion de servicio en servicio de impresion,7.5,srv-print-oficina,no,baja,impresora de red oficina,2026-11-15
CVE-2024-9005,Escalada de privilegios local,8.4,srv-bd-prod,no,alta,base de datos produccion,2026-11-19
CVE-2024-9006,Exposicion de informacion en API interna,5.3,srv-api-interna,no,media,api de uso interno,2026-11-21
CVE-2024-9007,RCE en panel de administracion,9.9,srv-admin-panel,si,alta,panel de administracion produccion,2026-11-23
CVE-2024-9008,Vulnerabilidad en componente deprecado sin uso activo,8.1,srv-legacy-archivado,no,baja,servidor legacy fuera de uso,2026-11-10
CVE-2019-11510,Lectura arbitraria de archivos en VPN SSL,8.9,vpn-gateway-01,si,alta,gateway VPN corporativo,2026-11-24
CVE-2014-0160,Fuga de memoria en biblioteca de cifrado OpenSSL,7.2,srv-legacy-ssl,no,baja,servidor legacy con OpenSSL antiguo fuera de uso,2026-11-25
CVE-2024-9011,Configuracion debil de cifrado TLS,6.8,srv-mail-prod,si,media,servidor de correo produccion,2026-11-17
CVE-2024-9012,Vulnerabilidad critica en libreria sin parche disponible,9.5,srv-dev-sandbox,no,baja,entorno de desarrollo sandbox,2026-11-16
```

Casos clave que el modelo debe manejar bien:
- **CVE-2021-44228 (Log4Shell)** y **CVE-2019-11510 (Pulse Secure VPN)**: ambos
  reales y conocidos por estar en el catálogo CISA KEV (explotación activa
  confirmada) → deben subir de prioridad por esa señal, más allá del CVSS solo.
- **CVE-2014-0160 (Heartbleed)**: real, CVSS alto, pero activo legacy sin
  exposición y baja criticidad → prioridad debe bajar pese al score.
- **CVE-2024-9001**: CVSS más alto reportado (9.8) pero activo de prueba sin
  exposición, y **ninguna fuente externa lo reconoce** (ficticio) → prioridad
  baja, justificación debe mencionar la falta de verificación externa.
- **CVE-2024-9007**: CVSS alto + expuesto + panel admin producción → top 1-2.

## 7. Prompt exacto para el LLM (usar tal cual en `prioritizer.py`)

El backend arma, por cada vulnerabilidad, un bloque con los datos del escáner más
lo que devolvió cada fuente externa habilitada, y se lo pasa al LLM así:

```
Eres un analista de seguridad encargado de priorizar vulnerabilidades para remediación
y proponer un plan de acción concreto.

Para cada vulnerabilidad recibirás:
- Datos del escáner interno: CVE, descripción, CVSS reportado, activo afectado,
  si está expuesto a internet, criticidad del activo para el negocio, rol del
  activo, fecha de detección.
- Datos de fuentes externas verificadas, cuando estén habilitadas:
  - NVD: CVSS oficial y descripción oficial (o "no encontrado").
  - CISA KEV: si el CVE está en el catálogo de vulnerabilidades explotadas
    activamente (o "no encontrado"/"no está en el catálogo").
  - EPSS: probabilidad estimada de explotación en los próximos 30 días (o "no
    encontrado").

Tu tarea:
1. Asigna a cada vulnerabilidad una prioridad: CRÍTICA, ALTA, MEDIA o BAJA.
2. NO te bases únicamente en el puntaje CVSS. Combina:
   - Severidad técnica (usa el CVSS de NVD como referencia principal cuando esté
     disponible; si no está disponible, usa el del escáner y dilo explícitamente)
   - Si está en el catálogo CISA KEV: esto es una señal fuerte para subir
     prioridad, sin importar el CVSS, porque significa explotación activa conocida.
   - El score EPSS, si está disponible, como señal adicional de probabilidad.
   - Exposición a internet.
   - Criticidad del activo para el negocio.
   - Rol del activo (producción pesa más que pruebas/desarrollo/legacy sin uso).
3. Si el CVSS del escáner interno difiere del CVSS oficial de NVD, señálalo
   explícitamente en la justificación.
4. Si una fuente externa no encontró el CVE, dilo explícitamente y recomienda
   verificación manual adicional antes de confiar solo en el dato del escáner.
5. Para cada vulnerabilidad, da una justificación breve (máximo 2 líneas)
   explicando POR QUÉ llegó a esa prioridad.
6. Propón un plan de remediación concreto y accionable (máximo 2 líneas): qué
   hacer (parchar, aislar, restringir acceso, rotar credenciales, monitorear,
   etc.), no genérico tipo "corregir la vulnerabilidad".
7. No inventes impacto, explotabilidad ni contexto que no esté en los datos
   recibidos (ni del escáner ni de las fuentes externas).
8. Ordena la lista final de mayor a menor prioridad.

Devuelve la respuesta ÚNICAMENTE en este formato JSON (sin texto adicional antes o después):

{
  "priorizacion": [
    {
      "cve_id": "string",
      "prioridad": "CRITICA|ALTA|MEDIA|BAJA",
      "justificacion": "string",
      "plan_remediacion": "string",
      "cvss_vs_prioridad_difiere": true/false,
      "nvd_encontrado": true/false,
      "cvss_escaner_vs_nvd_difiere": true/false/null,
      "en_cisa_kev": true/false/null,
      "epss_score": float/null
    }
  ]
}

Datos de entrada (CSV + datos de las fuentes externas habilitadas, por CVE):
{{DATOS_CSV_Y_FUENTES_EN_JSON}}
```

## 8. Endpoints del backend (FastAPI)

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/` | Sirve `index.html` (la app) |
| `POST` | `/api/prioritize` | Recibe `multipart/form-data`: archivo CSV, `api_key`, y tres booleanos `usar_nvd`, `usar_cisa_kev`, `usar_epss`. Valida CSV, consulta solo las fuentes marcadas como `true` para cada CVE único, llama al LLM, devuelve JSON con la priorización y un `report_id`. |
| `GET` | `/api/download/{report_id}/html` | Devuelve el reporte HTML generado para ese `report_id`. |
| `GET` | `/api/download/{report_id}/csv` | Devuelve el reporte en CSV con todas las columnas del JSON de priorización. |

Los reportes se guardan temporalmente en `output/{report_id}/` y pueden limpiarse
al reiniciar el servidor (no es necesaria persistencia a largo plazo).

## 9. Requisitos de la interfaz web (`frontend/index.html` + `app.js`)

La página debe tener, en este orden:

1. **Input de API key**: campo tipo `password` con label "API Key de Anthropic".
   Un ojito para mostrar/ocultar. Texto de ayuda: "Tu key no se guarda, solo se usa
   para esta solicitud."
2. **Sección "Fuentes de verificación externa"**: tres checkboxes, todos marcados
   por defecto:
   - ☑ NVD (severidad oficial)
   - ☑ CISA KEV (¿explotación activa conocida?)
   - ☑ EPSS (probabilidad de explotación)
   Cada uno con un tooltip o texto pequeño explicando qué hace.
3. **Input de archivo**: `<input type="file" accept=".csv">`.
4. **Botón "Procesar"**: deshabilitado hasta que haya API key + archivo cargados.
   Mientras procesa, mostrar un spinner con texto que cambie de fase según las
   fuentes habilitadas: "Consultando NVD..." → "Consultando CISA KEV..." →
   "Consultando EPSS..." → "Analizando con IA...".
5. **Tabla de resultados**: columnas CVE, Prioridad (color: rojo=CRÍTICA,
   naranja=ALTA, amarillo=MEDIA, verde=BAJA), Justificación, Plan de remediación,
   y badges:
   - "⚠ CVSS no coincide con prioridad final" si `cvss_vs_prioridad_difiere`
   - "🔍 NVD" con link a `https://nvd.nist.gov/vuln/detail/{cve_id}` si `nvd_encontrado`
   - "🔥 Explotación activa (CISA KEV)" si `en_cisa_kev`
   - "📊 EPSS: {epss_score}%" si hay valor
   - "❓ Sin verificación externa" si ninguna fuente lo encontró
6. **Botones de descarga**: "Descargar HTML" y "Descargar CSV", visibles solo
   después de procesar.
7. **Manejo de errores visible**: si el CSV tiene columnas faltantes, si la API
   key es inválida, si el LLM no responde, o si alguna fuente externa no responde
   (debe degradar con gracia, mostrando esa fuente como no disponible sin tumbar
   el proceso completo), mostrar un mensaje de error claro en rojo arriba de la
   tabla (no solo en consola).

Diseño: limpio, oscuro o claro (a elección del que implemente), responsive no es
prioritario ya que es para demo local, pero debe verse profesional para una
sustentación (tipografía legible, buen espaciado, nada de Bootstrap genérico sin
personalizar).

## 10. Requisitos no funcionales

- La API key de Anthropic nunca se escribe a disco ni se loguea. Solo vive en
  memoria durante el request.
- Las consultas a NVD, CISA KEV y EPSS son de solo lectura y no requieren
  credenciales para el uso básico; `NVD_API_KEY` es opcional vía variable de
  entorno para subir el límite de tasa de NVD.
- CORS no es necesario (frontend y backend sirven desde el mismo origen).
- Manejo de errores: CSV mal formado → 400 con detalle de qué columna falta;
  respuesta del LLM que no sea JSON válido → reintentar una vez, luego devolver
  error 502 con mensaje claro; cualquier fuente externa no disponible →
  continuar sin bloquear, marcando esa fuente como no encontrada para esos CVE.
- Logging a stdout con niveles info/error (sin loguear la API key ni el
  contenido completo del CSV).
- Código con type hints y docstrings cortos en el backend.
- Debe levantar con un solo comando.

## 11. Prompt de implementación para DeepSeek/OpenCode

Copia esto como instrucción inicial:

> Implementa la aplicación web `vuln-prioritizer-web` en Python 3.11 con FastAPI
> (backend) y HTML/CSS/JS vanilla (frontend), siguiendo exactamente esta
> estructura de carpetas, este esquema de CSV, esta arquitectura de fuentes
> externas verificadas en plug-in (NVD, CISA KEV, EPSS, cada una en su propio
> archivo bajo `backend/sources/` implementando la misma interfaz), este prompt
> de LLM, estos endpoints y estos requisitos de interfaz y no funcionales
> descritos en este documento. Los checkboxes de la UI para habilitar/deshabilitar
> cada fuente deben controlar, sin tocar código, cuáles de las tres se consultan
> en cada corrida. Usa el SDK oficial de `anthropic` para el cliente LLM,
> instanciado con la API key que llega en cada request desde el formulario —
> nunca la guardes en disco ni la loguees. Usa `requests` para consultar las
> fuentes externas, con manejo de "no encontrado" y de errores de red sin tumbar
> el proceso. Genera también el `README.md` con instrucciones de instalación y
> ejecución en Arch Linux. Al terminar, levanta el servidor y confírmame que
> responde en `http://localhost:8000`.

## 12. Comandos para correrlo en Arch Linux

```bash
git clone <repo-o-carpeta-del-proyecto>
cd vuln-prioritizer-web
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Luego abrir `http://localhost:8000` en el navegador, pegar la API key, elegir las
fuentes externas a usar, subir `data/sample_vulns.csv` y procesar.
