# INFORME TÉCNICO — vuln-prioritizer-web

**Priorización de vulnerabilidades con fuentes verificadas, motor determinista e IA evaluadora**

> Asignatura: Seguridad · 2026-2
> Autor: Miguel Angel Gallego
> Stack: Python 3.11 + FastAPI + HTML/CSS/JS vanilla · ejecución local en `localhost:8000`

---

## 1. Resumen ejecutivo

`vuln-prioritizer-web` es una aplicación web local que toma un CSV de
vulnerabilidades (salida típica de un escáner) y produce un **reporte con un
orden claro de atención** y un **plan de remediación contextualizado por
activo**, sin depender únicamente del puntaje de severidad (CVSS).

El procesamiento ocurre en **dos capas**:

1. **Motor determinista** (`scoring.py`): calcula un *score* ponderado con
   desglose de puntos y una **prioridad base** reproducible y auditable.
2. **IA evaluadora multi-proveedor**: recibe la prioridad base más todo el
   contexto específico del activo, puede **ajustarla con justificación
   obligatoria y visible**, y redacta la justificación y el plan de
   remediación contextualizado.

Las señales se enriquecen con **tres fuentes externas verificadas** (NVD,
CISA KEV, EPSS) seleccionables desde la interfaz. Si la IA no responde, la
corrida **nunca falla**: se usa la prioridad base con textos por plantilla
(fallback determinista).

## 2. Problema abordado (enunciado)

1. Reportes extensos de vulnerabilidades **sin un orden claro de atención**.
2. Necesidad de **combinar resultados de exposición, criticidad del activo y
   fuentes verificadas** (no solo lo que dice el escáner).
3. Construir un **plan de remediación contextualizado**, sin depender
   únicamente de la puntuación de severidad.

## 3. Arquitectura general

```
CSV del escáner ──► validación (pandas)
                      │
        ┌─────────────┴─────────────┐
        │  Fuentes externas (plug-in) │   NVD · CISA KEV · EPSS
        └─────────────┬─────────────┘
                      ▼
        Contexto por CVE (escáner + fuentes + activo)
                      │
        ┌─────────────┴─────────────┐
        │ CAPA 1: motor determinista │   score ponderado + desglose
        │          → prioridad base  │   + reglas duras (topes)
        └─────────────┬─────────────┘
                      ▼
        ┌─────────────┴─────────────┐
        │ CAPA 2: IA evaluadora      │   ajusta la base (con justificación
        │  (Anthropic/OpenAI/Gemini/ │   obligatoria) + redacta plan
        │   DeepSeek, pluggable)     │   contextualizado
        └─────────────┬─────────────┘
                      ▼
        Reportes: tabla web + HTML + CSV + MD
```

## 4. Capa 1 — Motor determinista

### 4.1 Señales y pesos

El score combina severidad, explotabilidad e impacto contextual. Usa el CVSS
**oficial de NVD** cuando está disponible; si no, el del escáner (indicándolo
en el desglose).

| Señal | Puntos |
|---|---|
| CVSS (NVD oficial, o escáner si NVD no lo tiene) | score × 5 → 0–50 |
| En CISA KEV (explotación activa confirmada) | +25 |
| EPSS ≥ 0.5 / entre 0.1 y 0.5 | +15 / +8 |
| Expuesto a internet | +12 |
| Criticidad del activo alta / media | +10 / +5 |
| Rol no productivo (pruebas, dev, sandbox, legacy) | −10 |
| Sin verificación externa (ninguna fuente lo reconoció) | −8 |

### 4.2 Umbrales y reglas duras

| Score | Prioridad |
|---|---|
| ≥ 85 | CRÍTICA |
| ≥ 65 | ALTA |
| ≥ 45 | MEDIA |
| < 45 | BAJA |

**Regla dura:** un activo **fuera de uso y sin exposición a internet** tiene
tope máximo **MEDIA**, sin importar el score (el riesgo es residual).

### 4.3 Por qué determinista

- **Reproducibilidad**: misma entrada → misma salida, siempre.
- **Auditabilidad**: cada punto del score queda en el desglose; ninguna
  prioridad es una caja negra.
- **Testeabilidad**: el módulo es puro (sin red ni IA) y cuenta con tests
  unitarios (`tests/test_scoring.py`).
- **Disponibilidad**: no depende de APIs de IA ni de cuota; sostiene la
  corrida completa si la IA falla.

### 4.4 Fundamento teórico

El motor es una implementación del espíritu de **SSVC** (*Stakeholder-Specific
Vulnerability Categorization*, de CISA): SSVC existe porque el CVSS mide
severidad técnica, **no riesgo**. La priorización por riesgo cruza estado de
explotación (KEV), exposición y misión del activo — exactamente lo que hace la
fórmula ponderada de este proyecto.

## 5. Capa 2 — IA evaluadora

- La IA recibe por cada CVE: datos del escáner, resultados de las fuentes
  habilitadas, y la **prioridad base con su desglose de puntos**.
- Puede **confirmar o ajustar libremente** la prioridad. Todo cambio exige
  `razon_ajuste` **obligatoria**, visible en la tabla y en los tres reportes.
- Redacta la justificación (≤ 2 líneas) y el **plan de remediación
  contextualizado** (≤ 3 líneas) que debe **nombrar el activo** y usar su rol,
  exposición y criticidad (prohibido el texto genérico "corregir la
  vulnerabilidad").
- **Proveedores pluggable** (sin SDKs, vía `requests`): Anthropic, OpenAI,
  Google AI Studio (Gemini, endpoint compatible con OpenAI) y DeepSeek.
- **Fallback determinista**: si la IA no responde, devuelve JSON inválido (con
  un reintento) o tarda más de lo aceptable, se usa la prioridad base con
  textos por plantilla y un aviso visible. La corrida nunca se cae.

## 6. Fuentes externas verificadas

**Criterios de selección:** abiertas y gratuitas, con API pública, emitidas
por organismos de autoridad (NIST, CISA, FIRST) y **complementarias**: cada
una responde una pregunta distinta sin redundancia.

| Fuente | Emisor | Pregunta que responde | Datos que aporta |
|---|---|---|---|
| **NVD** | NIST (EE.UU.) | ¿Qué tan grave es **técnicamente**? | CVSS oficial, descripción oficial, referencias. *Ground truth* para detectar discrepancias del escáner. |
| **CISA KEV** | CISA | ¿**Alguien ya la explota** en la vida real? | Catálogo de explotación activa observada y documentada (BOD 22-01). Señal de riesgo más fuerte. |
| **EPSS** | FIRST.org | ¿Qué **probabilidad** hay de explotación a 30 días? | Score 0–1 + percentil, modelo estadístico sobre datos históricos. Cubre todos los CVEs (KEV solo ~1000). |

**Por qué estas y no otras:** VulnDB y feeds de Mandiant/Recorded Future son
comerciales; VPR de Tenable es de caja negra; OSV es excelente pero cubre solo
ecosistemas open source. NVD + KEV + EPSS cubren las tres dimensiones
(severidad, explotación observada, explotabilidad predicha) gratis y con API.

**Arquitectura plug-in:** cada fuente implementa la interfaz
`FuenteVerificada.consultar(cve_id) -> dict`; se activan con checkboxes desde
la UI sin tocar código, y agregar una fuente nueva es crear un archivo.

## 7. Dataset de demostración

`data/sample_vulns.csv` mezcla CVE reales con CVE ficticios a propósito
(`CVE-2024-99991`, `99992`, `99997`) para exhibir todos los caminos:

| Caso | Señales | Resultado esperado |
|---|---|---|
| CVE-2021-44228 (Log4Shell) | NVD 10 + KEV + EPSS 0.97 + expuesto + crítico | CRÍTICA (top) |
| CVE-2019-11510 (Pulse Secure VPN) | NVD 10 + KEV + EPSS + expuesto + crítico | CRÍTICA (top) |
| CVE-2014-0160 (Heartbleed) | CVSS alto + KEV, pero activo legacy sin exposición | Tope → MEDIA ("baja pese al score") |
| CVE-2024-99991 (ficticio) | Escáner 9.8, sin verificación, activo de pruebas | BAJA + bandera "sin verificación externa" |
| CVE-2024-99997 (ficticio) | Sin verificación, pero panel admin expuesto en producción | Base MEDIA → **la IA puede promoverlo** |

## 8. Resultados verificados en vivo

La corrida final de demostración se ejecutó con **DeepSeek (deepseek-chat)**
y la fuente NVD activa. La IA evaluó la prioridad base del motor determinista
y **ajustó 5 de las 12 vulnerabilidades**, cada una con justificación
registrada y visible en el reporte:

| CVE | Base (score) | Final | Ajuste de la IA |
|---|---|---|---|
| CVE-2021-44228 | ALTA (72) | CRÍTICA | NVD 10.0 + servidor de producción expuesto |
| CVE-2019-11510 | ALTA (72) | CRÍTICA | VPN corporativo expuesto, criticidad alta |
| CVE-2024-99997 | MEDIA (64) | ALTA | RCE en panel admin expuesto (sin verificación externa) |
| CVE-2024-9005 | MEDIA (52) | ALTA | Base de datos de producción |
| CVE-2024-9003 | BAJA (44) | MEDIA | Web de producción |
| CVE-2014-0160 | BAJA (28) | BAJA | Sin cambio: legacy fuera de uso |
| CVE-2024-99991 | BAJA (31) | BAJA | Sin cambio: pruebas, sin verificación |

Los cinco tests unitarios del motor pasan; los tres formatos de reporte
(HTML, CSV, MD) se generan y descargan correctamente. Durante el desarrollo se
verificó además el fallback determinista con fallos provocados (key inválida,
proveedor saturado con HTTP 503, timeouts de fuentes): en todos los casos la
corrida terminó y produjo reporte.

## 9. Interfaz y experiencia de usuario

- Formulario: proveedor IA + modelo + API key (campo password con ojito),
  checkboxes de fuentes, carga de CSV.
- **Progreso real en vivo**: el backend corre el pipeline como *job* y expone
  `/api/progress/{job_id}`; la UI muestra barra de porcentaje y fase actual
  ("Consultando NVD… 3/12", "Evaluando con IA…", "Generando reportes…").
- Tabla de resultados: prioridad base vs final (con flecha ↑/↓ cuando la IA
  ajusta), **razón del ajuste visible**, justificación, plan de remediación y
  badges (🔍 NVD, 🔥 KEV, 📊 EPSS, ❓ sin verificación, ⚠ CVSS escáner ≠ NVD).
- Descargas: **HTML** (proyectable), **CSV** (datos) y **Markdown** (informe).

## 10. Robustez y seguridad

- **Presupuesto de 120 s para fuentes**: si una fuente no responde, se avanza
  con los datos disponibles; la corrida siempre termina.
- Timeouts sensatos (NVD/EPSS 15 s, KEV 30 s) + **un reintento** ante error de
  red; respuestas NVD cacheadas en memoria por corrida.
- Reintentos automáticos de la IA ante saturación temporal (HTTP 429/503/529,
  3 intentos con backoff).
- La **API key nunca se escribe a disco ni se loguea**: solo vive en memoria
  durante el request.
- Logs sin contenido sensible; app ligada a `127.0.0.1` (uso local/demo).

## 11. Conclusiones

1. La priorización **no depende del CVSS**: combina severidad oficial (NVD),
   explotación observada (KEV), probabilidad (EPSS), exposición y criticidad
   del activo — el enfoque SSVC.
2. El **motor determinista aporta reproducibilidad y auditabilidad**; la **IA
   aporta matiz contextual y lenguaje natural**, con reglas que le impiden
   ser una caja negra (ajuste con justificación obligatoria y visible).
3. El sistema es **resiliente**: la saturación de la IA o la caída de una
   fuente degradan con gracia; la corrida siempre produce reporte.
4. La arquitectura **plug-in** (fuentes y proveedores) hace el sistema
   extensible sin reescribir nada.

## 12. Referencias

- NVD API 2.0: https://nvd.nist.gov/developers/vulnerabilities
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- EPSS (FIRST.org): https://www.first.org/epss/
- SSVC (CISA/CERT): https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc
- BOD 22-01: https://www.cisa.gov/binding-operational-directive-22-01
