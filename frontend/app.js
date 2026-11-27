/* vuln-prioritizer — lógica del frontend (vanilla JS) */

const PROVIDERS = {
  anthropic: { label: "Anthropic",                 model: "claude-3-5-haiku-latest", keyless: false },
  openai:    { label: "OpenAI",                    model: "gpt-4o-mini",             keyless: false },
  gemini:    { label: "Google AI Studio (Gemini)", model: "gemini-3.8-flash",        keyless: false },
  deepseek:  { label: "DeepSeek",                  model: "deepseek-chat",           keyless: false },
};

const RANGO = { CRITICA: 4, ALTA: 3, MEDIA: 2, BAJA: 1 };
const NOMBRE_PRIO = { CRITICA: "CRÍTICA", ALTA: "ALTA", MEDIA: "MEDIA", BAJA: "BAJA" };
const POLL_MS = 900;

const $ = (id) => document.getElementById(id);
const proveedorEl = $("proveedor");
const modeloEl = $("modelo");
const apiKeyEl = $("api_key");
const btnOjo = $("btn-ojo");
const archivoEl = $("archivo");
const nombreArchivo = $("nombre-archivo");
const btnProcesar = $("procesar");
const estadoEl = $("estado");
const faseEl = $("fase");
const pctEl = $("pct");
const barraEl = $("barra");
const avisosEl = $("avisos");
const errorEl = $("error");
const resultadosEl = $("resultados");

let reportId = null;

function esc(texto) {
  const div = document.createElement("div");
  div.textContent = String(texto ?? "");
  return div.innerHTML;
}

function actualizarProveedor() {
  const config = PROVIDERS[proveedorEl.value] || PROVIDERS.anthropic;
  modeloEl.value = config.model;
  validarFormulario();
}

function validarFormulario() {
  const tieneArchivo = archivoEl.files && archivoEl.files.length > 0;
  const tieneKey = apiKeyEl.value.trim().length > 0;
  btnProcesar.disabled = !(tieneArchivo && tieneKey);
}

function setProgreso(porcentaje, fase) {
  barraEl.style.width = `${Math.max(2, Math.min(100, porcentaje))}%`;
  faseEl.textContent = fase;
  pctEl.textContent = `${porcentaje}%`;
}

function mostrarError(mensaje) {
  errorEl.hidden = false;
  errorEl.textContent = "✖ " + mensaje;
  avisosEl.hidden = true;
}

function mostrarAvisos(avisos) {
  if (!avisos || avisos.length === 0) return;
  avisosEl.hidden = false;
  avisosEl.innerHTML = "⚠ " + avisos.map(esc).join("<br>⚠ ");
}

function badgesDe(item) {
  const badges = [];
  if (item.cvss_escaner_vs_nvd_difiere) {
    badges.push('<span class="badge badge-dif">⚠ CVSS escáner ≠ NVD</span>');
  }
  if (item.nvd_encontrado) {
    badges.push(
      `<span class="badge"><a href="https://nvd.nist.gov/vuln/detail/${esc(item.cve_id)}" target="_blank" rel="noopener">🔍 NVD</a></span>`
    );
  }
  if (item.en_cisa_kev) {
    badges.push('<span class="badge badge-kev">🔥 Explotación activa (KEV)</span>');
  }
  if (item.epss_score !== null && item.epss_score !== undefined) {
    badges.push(`<span class="badge badge-epss">📊 EPSS ${(item.epss_score * 100).toFixed(1)}%</span>`);
  }
  if (item.sin_verificacion_externa) {
    badges.push('<span class="badge badge-sin">❓ Sin verificación externa</span>');
  }
  return badges.join("");
}

function renderResultados(datos) {
  const items = datos.priorizacion || [];
  const meta = datos.meta || {};
  const conteo = { CRITICA: 0, ALTA: 0, MEDIA: 0, BAJA: 0 };
  let ajustes = 0;
  items.forEach((item) => {
    conteo[item.prioridad_final] = (conteo[item.prioridad_final] || 0) + 1;
    if (item.razon_ajuste) ajustes++;
  });

  const ia = meta.uso_ia
    ? `${meta.proveedor} / ${meta.modelo}`
    : "fallback determinista (sin IA)";
  $("meta").innerHTML =
    `Generado: ${esc(meta.fecha)} · IA: ${esc(ia)} · ` +
    `Fuentes: ${esc((meta.fuentes || []).join(", ") || "ninguna")} · ` +
    `Total: ${items.length} · Ajustes de la IA: ${ajustes}`;

  const chips = [];
  for (const [clave, nombre] of Object.entries(NOMBRE_PRIO)) {
    chips.push(`<span class="chip chip-${clave.toLowerCase()}">${nombre}: ${conteo[clave] || 0}</span>`);
  }
  $("chips").innerHTML = chips.join("");

  const cuerpo = $("tabla").querySelector("tbody");
  cuerpo.innerHTML = items
    .map((item) => {
      const finalClase = item.prioridad_final.toLowerCase();
      let flecha = "";
      if (RANGO[item.prioridad_final] > RANGO[item.prioridad_base]) {
        flecha = ' <span class="flecha-arriba">↑</span>';
      } else if (RANGO[item.prioridad_final] < RANGO[item.prioridad_base]) {
        flecha = ' <span class="flecha-abajo">↓</span>';
      }
      return `<tr>
        <td class="cve">${esc(item.cve_id)}</td>
        <td>${esc(item.activo)}</td>
        <td>
          <span class="prio prio-base" title="${esc(item.desglose_base)}">${esc(item.prioridad_base)}</span>
          <div class="score">${item.score_base} pts</div>
        </td>
        <td><span class="prio prio-${finalClase}">${NOMBRE_PRIO[item.prioridad_final] || esc(item.prioridad_final)}${flecha}</span></td>
        <td class="ajuste">${item.razon_ajuste ? esc(item.razon_ajuste) : "—"}</td>
        <td>${esc(item.justificacion)}</td>
        <td>${esc(item.plan_remediacion)}</td>
        <td>${badgesDe(item)}</td>
      </tr>`;
    })
    .join("");

  reportId = datos.report_id;
  $("btn-html").href = `/api/download/${reportId}/html`;
  $("btn-csv").href = `/api/download/${reportId}/csv`;
  $("btn-md").href = `/api/download/${reportId}/md`;

  resultadosEl.hidden = false;
  resultadosEl.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function esperarJob(jobId) {
  while (true) {
    await new Promise((r) => setTimeout(r, POLL_MS));
    let datos;
    try {
      const resp = await fetch(`/api/progress/${jobId}`);
      datos = await resp.json();
      if (!resp.ok) throw new Error(datos.detail || "error consultando progreso");
    } catch (err) {
      continue; // fallo transitorio de red hacia el backend: reintentar
    }
    if (datos.estado === "error") {
      throw new Error(datos.mensaje || "Error en el procesamiento");
    }
    setProgreso(datos.porcentaje ?? 0, datos.fase ?? "Procesando…");
    if (datos.estado === "listo") {
      mostrarAvisos(datos.resultado.avisos);
      renderResultados(datos.resultado);
      return;
    }
  }
}

async function procesar() {
  errorEl.hidden = true;
  avisosEl.hidden = true;
  resultadosEl.hidden = true;

  const fd = new FormData();
  fd.append("archivo", archivoEl.files[0]);
  fd.append("proveedor", proveedorEl.value);
  fd.append("modelo", modeloEl.value.trim());
  fd.append("api_key", apiKeyEl.value.trim());
  fd.append("usar_nvd", $("usar_nvd").checked ? "true" : "false");
  fd.append("usar_cisa_kev", $("usar_cisa_kev").checked ? "true" : "false");
  fd.append("usar_epss", $("usar_epss").checked ? "true" : "false");

  btnProcesar.disabled = true;
  estadoEl.hidden = false;
  setProgreso(1, "Enviando archivo…");

  try {
    const resp = await fetch("/api/prioritize", { method: "POST", body: fd });
    const datos = await resp.json();
    if (!resp.ok) {
      throw new Error(datos.detail || `Error HTTP ${resp.status}`);
    }
    await esperarJob(datos.job_id);
  } catch (err) {
    mostrarError(err.message || "Error inesperado al procesar.");
  } finally {
    estadoEl.hidden = true;
    btnProcesar.disabled = false;
    validarFormulario();
  }
}

proveedorEl.addEventListener("change", actualizarProveedor);
modeloEl.addEventListener("input", validarFormulario);
apiKeyEl.addEventListener("input", validarFormulario);
archivoEl.addEventListener("change", () => {
  nombreArchivo.textContent = archivoEl.files[0]?.name || "Seleccionar CSV con vulnerabilidades";
  validarFormulario();
});
btnOjo.addEventListener("click", () => {
  apiKeyEl.type = apiKeyEl.type === "password" ? "text" : "password";
});
btnProcesar.addEventListener("click", procesar);

actualizarProveedor();
