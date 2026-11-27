---
marp: true
paginate: true
size: 16:9
theme: default
style: |
  section {
    font-family: 'Segoe UI', system-ui, sans-serif;
    background: #0b1220;
    color: #e5ecf7;
    padding: 50px 70px;
  }
  h1 { color: #38bdf8; font-size: 1.6em; }
  h2 { color: #38bdf8; border-bottom: 2px solid #1f2b45; padding-bottom: 6px; }
  h3 { color: #7dd3fc; }
  strong { color: #7dd3fc; }
  code { background: #1e293b; color: #7dd3fc; padding: 2px 6px; border-radius: 4px; }
  table { font-size: 0.68em; background: #ffffff; }
  table th, table td { color: #111827; border-color: #cbd5e1; }
  table th { background: #e5e7eb; color: #0f172a; font-weight: 700; }
  table strong { color: #1d4ed8; }
  table code { background: #e5e7eb; color: #111827; }
  table .critica { color: #dc2626; }
  table .alta { color: #ea580c; }
  table .media { color: #ca8a04; }
  table .baja { color: #16a34a; }
  a { color: #7dd3fc; }
  section::after { color: #64748b; }
  .critica { color: #f87171; font-weight: 800; }
  .alta { color: #fb923c; font-weight: 800; }
  .media { color: #facc15; font-weight: 800; }
  .baja { color: #4ade80; font-weight: 800; }
  .sub { color: #64748b; font-size: 0.8em; }
---

<!-- _class: lead -->
# 🛡️ vuln-prioritizer

## Priorización de vulnerabilidades con fuentes verificadas, motor determinista e IA evaluadora

**Autor:** Miguel Angel Gallego · Seguridad 2026-2
<span class="sub">Python 3.11 + FastAPI · HTML/CSS/JS vanilla · corre en localhost:8000</span>

---

# El problema

Reportes extensos de vulnerabilidades **sin un orden claro de atención**.

Necesitamos:

1. **Combinar** exposición, criticidad del activo y **fuentes verificadas** (no solo lo que dice el escáner).
2. Un **orden claro de prioridad** de atención.
3. Un **plan de remediación contextualizado**, **sin depender únicamente del CVSS**.

> "La severidad técnica no es riesgo" — por eso existe SSVC (CISA).

---

# Solución: dos capas + fuentes verificadas

```
CSV del escáner
   │
   ├─► Fuentes externas (plug-in):  NVD · CISA KEV · EPSS
   │
   ▼
CAPA 1 · Motor determinista ──► prioridad BASE + desglose de puntos
   │
   ▼
CAPA 2 · IA evaluadora ──► evalúa con contexto, ajusta (con justificación
   │                       obligatoria y visible) y redacta el plan
   ▼
Reportes: HTML · CSV · MD   (+ tabla interactiva en la web)
```

<span class="sub">Si la IA falla → fallback determinista. La corrida nunca se cae.</span>

---

# Las 3 fuentes verificadas (¿por qué estas?)

Criterios: **abiertas · API pública · organismos de autoridad · complementarias**

| Fuente | Emisor | Pregunta que responde | Dato clave |
|---|---|---|---|
| **NVD** | NIST (EE.UU.) | ¿Qué tan grave es **técnicamente**? | CVSS oficial (*ground truth* vs. el escáner) |
| **CISA KEV** | CISA | ¿**Alguien ya la explota** en la vida real? | Catálogo de explotación activa observada (BOD 22-01) |
| **EPSS** | FIRST.org | ¿Qué **probabilidad** de explotación a 30 días? | Score 0–1 + percentil, cubre todos los CVEs |

**Descartadas:** VulnDB / Mandiant / Recorded Future (comerciales) · VPR Tenable (caja negra) · OSV (solo open source).

<span class="sub">Severidad + explotación observada + explotabilidad predicha = tres dimensiones complementarias.</span>

---

# CAPA 1 · Motor determinista (score ponderado)

| Señal | Puntos |
|---|---|
| CVSS oficial NVD (o escáner si no hay) | × 5 → 0–50 |
| En CISA KEV (explotación activa) | **+25** |
| EPSS ≥ 0.5 / 0.1–0.5 | +15 / +8 |
| Expuesto a internet | +12 |
| Criticidad alta / media | +10 / +5 |
| Rol no productivo (pruebas/dev/legacy) | −10 |
| Sin verificación externa | −8 |

**Umbrales:** <span class="critica">≥85 CRÍTICA</span> · <span class="alta">≥65 ALTA</span> · <span class="media">≥45 MEDIA</span> · <span class="baja">resto BAJA</span>

**Regla dura:** activo fuera de uso y sin exposición → **máximo MEDIA**.

✅ Reproducible · auditable (desglose de puntos) · testeable · sin IA no se cae

---

# CAPA 2 · IA evaluadora multi-proveedor

- Recibe la **prioridad base + desglose + contexto completo** del activo.
- **Puede ajustarla libremente**, pero con `razon_ajuste` **obligatoria y visible** en el reporte.
- Redacta la justificación y el **plan de remediación contextualizado** (nombra el activo, su rol y exposición).

**Proveedores pluggable (sin SDKs):**

| Proveedor | Modelo |
|---|---|
| Anthropic | claude-3-5-haiku-latest |
| OpenAI | gpt-4o-mini |
| Google AI Studio (Gemini) | gemini-3.8-flash |
| DeepSeek | deepseek-chat ✅ usado en la demo |

**Fallback determinista** si la IA falla (error, saturación o JSON roto) → prioridad base + textos por plantilla.

---

# Demo en vivo: los casos estrella

| Caso | Qué demuestra |
|---|---|
| **Log4Shell** (CVE-2021-44228) | NVD 10 + KEV + EPSS 0.97 + expuesto → <span class="critica">CRÍTICA</span> sin importar el CVSS del escáner |
| **Heartbleed** (CVE-2014-0160) | CVSS alto + KEV, pero legacy sin uso → <span class="media">tope MEDIA</span> ("baja pese al score") |
| **CVE-2024-99997** (ficticio) | Sin verificación, pero panel admin expuesto → base MEDIA, <span class="alta">la IA lo promueve</span> con justificación |
| **CVE-2024-99991** (ficticio) | Escáner 9.8, activo de pruebas, sin fuentes → <span class="baja">BAJA</span> + "❓ sin verificación externa" |

---

# Resultados: corrida final con DeepSeek

**IA:** deepseek-chat · **Fuente activa:** NVD · La IA evaluó la base determinista y **ajustó 5 de 12** prioridades (cada una con justificación visible en el reporte):

| CVE | Base | Final | Ajuste de la IA |
|---|---|---|---|
| CVE-2021-44228 | ALTA (72) | <span class="critica">CRÍTICA ↑</span> | NVD 10.0 + servidor de producción expuesto |
| CVE-2019-11510 | ALTA (72) | <span class="critica">CRÍTICA ↑</span> | VPN corporativo expuesto, criticidad alta |
| CVE-2024-99997 | MEDIA (64) | <span class="alta">ALTA ↑</span> | RCE en panel admin expuesto (sin verificación externa) |
| CVE-2024-9005 | MEDIA (52) | <span class="alta">ALTA ↑</span> | Base de datos de producción |
| CVE-2024-9003 | BAJA (44) | <span class="media">MEDIA ↑</span> | Web de producción |
| CVE-2014-0160 | BAJA (28) | <span class="baja">BAJA</span> | Sin cambio: legacy fuera de uso |
| CVE-2024-99991 | BAJA (31) | <span class="baja">BAJA</span> | Sin cambio: pruebas, sin verificación |

✅ 5 tests unitarios del motor · la IA **sí modificó prioridades** con base en el contexto, y cada ajuste quedó documentado

---

# Interfaz y salidas

- **Progreso real en vivo**: barra con porcentaje y fase ("Consultando NVD… 3/12" → "Evaluando con IA…" → "Generando reportes…").
- **Tabla interactiva**: prioridad base vs final con flecha ↑/↓, **razón del ajuste visible**, badges:
  🔍 NVD · 🔥 KEV · 📊 EPSS · ❓ sin verificación · ⚠ CVSS escáner ≠ NVD
- **Descargas**: **HTML** (proyectar) · **CSV** (datos) · **MD** (informe)
- Checkboxes para activar/desactivar fuentes **sin tocar código** (plug-in).

---

# Robustez y seguridad

| Aspecto | Solución |
|---|---|
| IA saturada (503/429) | Reintentos automáticos + fallback determinista |
| Fuente caída / red lenta | Timeouts 15–30 s + reintento + **presupuesto de 120 s** → siempre termina |
| Rate limit de NVD | Espaciado 6.2 s sin key · `NVD_API_KEY` opcional lo elimina |
| API keys | **Nunca a disco ni a logs** — solo en memoria durante el request |
| Despliegue | Local (`127.0.0.1`), sin login ni base de datos |

---

<!-- _class: lead -->
# Conclusiones

1. La prioridad **no depende del CVSS**: severidad + explotación observada + probabilidad + contexto del activo (espíritu **SSVC**).
2. **Motor determinista** = reproducibilidad y auditoría; **IA** = matiz y lenguaje, con reglas que impiden la caja negra.
3. **Resiliencia total**: pase lo que pase, la corrida produce reporte.

### 🛡️ Gracias — ¿preguntas?
