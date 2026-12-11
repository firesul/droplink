/**
 * DropLink: Plataforma Web de Transferencia Efímera Zero-Knowledge
 * Cifrado simétrico real en cliente mediante Web Crypto API (AES-GCM 256 bits)
 * + Persistencia remota real mediante API Serverless (/api/*) y Vercel Blob privado.
 */

const MAX_FILE_BYTES = 4 * 1024 * 1024; // 4 MB
const LOCAL_KEYS_STORAGE = "droplink_local_aes_keys_v2";
const ALLOWED_STATES = new Set(["activo", "agotado", "expirado", "revocado"]);

let transferencias = [];
let archivoSeleccionado = null;
let currentModalItem = null;
let modalTriggerEl = null;
let receiverMeta = null;
let receiverKeyFromUrl = "";
let pendingRevokeCode = null;
let dragDepth = 0;
let copyToastTimer = null;

const feedbackTimers = new WeakMap();

// Referencias DOM
const brandHomeLink = document.getElementById("brandHomeLink");
const btnBackHome = document.getElementById("btnBackHome");
const cryptoStatus = document.getElementById("cryptoStatus");
const cryptoStatusText = document.getElementById("cryptoStatusText");
const cryptoBanner = document.getElementById("cryptoBanner");

const mainGrid = document.getElementById("mainGrid");
const receiverView = document.getElementById("receiverView");
const receiverLoading = document.getElementById("receiverLoading");
const receiverContent = document.getElementById("receiverContent");
const rxFileName = document.getElementById("rxFileName");
const rxFileMeta = document.getElementById("rxFileMeta");
const rxStatusPill = document.getElementById("rxStatusPill");
const rxUnavailable = document.getElementById("rxUnavailable");
const receiverForm = document.getElementById("receiverForm");
const rxPasswordGroup = document.getElementById("rxPasswordGroup");
const rxInputPassword = document.getElementById("rxInputPassword");
const rxKeyMissingGroup = document.getElementById("rxKeyMissingGroup");
const rxInputKey = document.getElementById("rxInputKey");
const rxError = document.getElementById("rxError");
const rxSuccess = document.getElementById("rxSuccess");
const btnRxDownload = document.getElementById("btnRxDownload");
const btnRxDownloadLabel = document.getElementById("btnRxDownloadLabel");

const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");
const fileSelectedBox = document.getElementById("fileSelectedBox");
const selectedFileName = document.getElementById("selectedFileName");
const selectedFileSize = document.getElementById("selectedFileSize");
const btnRemoveFile = document.getElementById("btnRemoveFile");

const uploadForm = document.getElementById("uploadForm");
const selectDownloads = document.getElementById("selectDownloads");
const selectExpiration = document.getElementById("selectExpiration");
const inputPassword = document.getElementById("inputPassword");
const btnGenPassword = document.getElementById("btnGenPassword");
const uploadError = document.getElementById("uploadError");
const btnEncryptAndSend = document.getElementById("btnEncryptAndSend");
const btnEncryptLabel = document.getElementById("btnEncryptLabel");

const resultCard = document.getElementById("resultCard");
const generatedLinkInput = document.getElementById("generatedLinkInput");
const btnCopyLink = document.getElementById("btnCopyLink");
const btnCopyLinkLabel = document.getElementById("btnCopyLinkLabel");
const copyToast = document.getElementById("copyToast");

const transfersCount = document.getElementById("transfersCount");
const transfersTableBody = document.getElementById("transfersTableBody");
const btnReloadTable = document.getElementById("btnReloadTable");
const filterInput = document.getElementById("filterInput");
const btnClearFilter = document.getElementById("btnClearFilter");

const downloadModal = document.getElementById("downloadModal");
const modalDownloadForm = document.getElementById("modalDownloadForm");
const btnCloseModal = document.getElementById("btnCloseModal");
const btnCancelDownload = document.getElementById("btnCancelDownload");
const btnConfirmDownload = document.getElementById("btnConfirmDownload");
const btnConfirmDownloadLabel = document.getElementById("btnConfirmDownloadLabel");
const modalFileName = document.getElementById("modalFileName");
const modalFileMeta = document.getElementById("modalFileMeta");
const modalInputPassword = document.getElementById("modalInputPassword");
const modalPasswordGroup = document.getElementById("modalPasswordGroup");
const modalInputKey = document.getElementById("modalInputKey");
const modalKeyGroup = document.getElementById("modalKeyGroup");
const modalError = document.getElementById("modalError");

const toastRegion = document.getElementById("toastRegion");

const ICON_EYE_OPEN = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
const ICON_EYE_OFF = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;
const ICON_LOCK_SM = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;

class HttpError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }
}

// ============================================================
// 1. UTILIDADES CRIPTOGRÁFICAS (Web Crypto API AES-GCM 256)
// ============================================================
function tieneWebCrypto() {
  return Boolean(window.crypto && window.crypto.subtle);
}

function bytesToBase64Url(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    const chunk = arr.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64url) {
  const clean = b64url.trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error("Formato de clave AES inválido.");
  }
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  const binary = atob(clean + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function normalizarClaveInput(raw) {
  const value = String(raw || "").trim();
  if (!value) return "";

  const hashIndex = value.indexOf("#");
  if (hashIndex !== -1) {
    const hashParams = new URLSearchParams(value.slice(hashIndex + 1));
    if (hashParams.get("k")) return hashParams.get("k").trim();
  }

  if (value.startsWith("k=")) {
    const params = new URLSearchParams(value);
    if (params.get("k")) return params.get("k").trim();
  }

  return value;
}

async function importarClaveAES(keyB64Url) {
  if (!tieneWebCrypto()) {
    throw new Error("Web Crypto API no está disponible en este navegador.");
  }

  const normalized = normalizarClaveInput(keyB64Url);
  if (!normalized) {
    throw new Error("Falta la clave AES de descifrado (#k=...). Usa el enlace completo que generó el emisor.");
  }

  let rawKeyBytes;
  try {
    rawKeyBytes = base64UrlToBytes(normalized);
  } catch (_) {
    throw new Error("Formato de clave AES inválido. Verifica que el fragmento #k= esté completo.");
  }

  if (rawKeyBytes.length !== 32) {
    throw new Error("La clave de descifrado AES-256 no tiene la longitud esperada (256 bits).");
  }

  return crypto.subtle.importKey(
    "raw",
    rawKeyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
}

async function cifrarArchivoAESGCM(file) {
  if (!tieneWebCrypto()) {
    throw new Error("Este navegador o contexto inseguro no soporta Web Crypto API (requiere HTTPS o localhost).");
  }

  let plainBuffer;
  try {
    plainBuffer = await file.arrayBuffer();
  } catch (_) {
    throw new Error("No se pudo leer el archivo seleccionado. Verifica que no sea una carpeta ni esté bloqueado.");
  }

  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    plainBuffer
  );

  // Empaquetar IV (12 bytes) + ciphertext AES-GCM
  const cipherBytes = new Uint8Array(cipherBuffer);
  const payload = new Uint8Array(12 + cipherBytes.length);
  payload.set(iv, 0);
  payload.set(cipherBytes, 12);

  const rawKey = await crypto.subtle.exportKey("raw", key);
  const keyB64Url = bytesToBase64Url(new Uint8Array(rawKey));

  return { payload, keyB64Url };
}

async function descifrarArchivoConClave(encryptedBuffer, cryptoKey) {
  const data = new Uint8Array(encryptedBuffer);
  if (data.length <= 28) {
    // 12 bytes IV + 16 bytes GCM auth tag mínimo
    throw new Error("El archivo cifrado está incompleto o corrupto.");
  }

  const iv = data.slice(0, 12);
  const ciphertext = data.slice(12);

  try {
    return await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      cryptoKey,
      ciphertext
    );
  } catch (_) {
    throw new Error("No se pudo descifrar el archivo: clave AES incorrecta o archivo alterado.");
  }
}

// ============================================================
// 2. GESTIÓN LOCAL DE LLAVES DEL EMISOR (nunca salen al servidor)
// ============================================================
function leerLlavesLocales() {
  try {
    const raw = localStorage.getItem(LOCAL_KEYS_STORAGE);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch (_) {
    return {};
  }
}

function guardarLlaveLocal(codigo, keyB64Url) {
  try {
    const mapa = leerLlavesLocales();
    mapa[codigo] = keyB64Url;
    localStorage.setItem(LOCAL_KEYS_STORAGE, JSON.stringify(mapa));
  } catch (_) {}
}

function obtenerLlaveLocal(codigo) {
  return leerLlavesLocales()[codigo] || "";
}

function eliminarLlaveLocal(codigo) {
  try {
    const mapa = leerLlavesLocales();
    if (mapa[codigo]) {
      delete mapa[codigo];
      localStorage.setItem(LOCAL_KEYS_STORAGE, JSON.stringify(mapa));
    }
  } catch (_) {}
}

function limpiarLlavesInactivas(lista) {
  try {
    const mapa = leerLlavesLocales();
    let changed = false;
    lista.forEach((item) => {
      if (item.estado !== "activo" && mapa[item.codigo]) {
        delete mapa[item.codigo];
        changed = true;
      }
    });
    if (changed) {
      localStorage.setItem(LOCAL_KEYS_STORAGE, JSON.stringify(mapa));
    }
  } catch (_) {}
}

function construirEnlaceSeguro(codigo, keyB64Url) {
  const base = `${window.location.origin}${window.location.pathname}`;
  return keyB64Url
    ? `${base}?t=${encodeURIComponent(codigo)}#k=${encodeURIComponent(keyB64Url)}`
    : `${base}?t=${encodeURIComponent(codigo)}`;
}

// ============================================================
// 3. FORMATO DE FECHAS LOCALES, TAMAÑOS Y FEEDBACK UI
// ============================================================
function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
  const val = bytes / Math.pow(k, i);
  return `${val >= 100 || i === 0 ? Math.round(val) : parseFloat(val.toFixed(1))} ${sizes[i]}`;
}

function parseExpirationDate(item) {
  if (item?.expira_iso) {
    const d = new Date(item.expira_iso);
    if (!Number.isNaN(d.getTime())) return d;
  }
  if (item?.expira) {
    const isoLike = String(item.expira).includes("T")
      ? item.expira
      : `${String(item.expira).replace(" ", "T")}Z`;
    const d = new Date(isoLike);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return null;
}

function formatExpiration(item) {
  const date = parseExpirationDate(item);
  if (!date) {
    return { primary: "—", secondary: "", full: "" };
  }

  const diffMs = date.getTime() - Date.now();
  const localShort = new Intl.DateTimeFormat("es-MX", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false
  }).format(date);

  const fullLocal = new Intl.DateTimeFormat("es-MX", {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(date);

  if (diffMs <= 0) {
    return { primary: "Expirado", secondary: localShort, full: fullLocal };
  }

  const diffMin = Math.ceil(diffMs / 60000);
  let relative;
  if (diffMin < 60) {
    relative = `en ${diffMin} min`;
  } else if (diffMin < 60 * 24) {
    const hrs = Math.round(diffMin / 60);
    relative = `en ${hrs} h`;
  } else {
    const days = Math.round(diffMin / (60 * 24));
    relative = `en ${days} d`;
  }

  return { primary: relative, secondary: localShort, full: fullLocal };
}

function setAlert(el, message) {
  if (!message) {
    el.textContent = "";
    el.hidden = true;
    return;
  }
  el.textContent = message;
  el.hidden = false;
}

function mostrarToast(message, variant = "info") {
  const item = document.createElement("div");
  item.className = `toast-item${variant === "error" ? " is-error" : variant === "success" ? " is-success" : ""}`;

  const text = document.createElement("span");
  text.textContent = message;

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "toast-close";
  closeBtn.setAttribute("aria-label", "Cerrar notificación");
  closeBtn.textContent = "×";

  const dismiss = () => {
    if (item.parentNode) item.parentNode.removeChild(item);
  };

  closeBtn.addEventListener("click", dismiss);
  item.appendChild(text);
  item.appendChild(closeBtn);
  toastRegion.appendChild(item);

  setTimeout(dismiss, 3600);
}

async function safeJson(resp) {
  const text = await resp.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch (_) {
    return null;
  }
}

function generarContrasenaCriptografica(length = 16) {
  const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%-_";
  const maxValid = Math.floor(256 / chars.length) * chars.length;
  const out = [];
  const buf = new Uint8Array(32);

  while (out.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < length; i++) {
      if (buf[i] < maxValid) {
        out.push(chars[buf[i] % chars.length]);
      }
    }
  }
  return out.join("");
}

function setPasswordVisibility(inputEl, toggleBtn, visible) {
  inputEl.type = visible ? "text" : "password";
  toggleBtn.setAttribute("aria-pressed", String(visible));
  toggleBtn.setAttribute("aria-label", visible ? "Ocultar contraseña" : "Mostrar contraseña");
  toggleBtn.innerHTML = visible ? ICON_EYE_OFF : ICON_EYE_OPEN;
}

// ============================================================
// 4. INICIALIZACIÓN Y ENRUTAMIENTO (?t=dl-xxxx#k=...)
// ============================================================
function leerRutaActual() {
  const params = new URLSearchParams(window.location.search);
  let tokenParam = params.get("t") || "";
  let keyParam = "";

  if (window.location.hash) {
    const hashStr = window.location.hash.replace(/^#/, "");
    const hashParams = new URLSearchParams(hashStr);
    if (hashParams.get("k")) keyParam = hashParams.get("k");
    if (!tokenParam && hashParams.get("token")) tokenParam = hashParams.get("token");
  }

  return { tokenParam: tokenParam.trim(), keyParam: keyParam.trim() };
}

function sincronizarVistaConUrl() {
  const { tokenParam, keyParam } = leerRutaActual();
  if (tokenParam) {
    abrirVistaReceptor(tokenParam, keyParam);
  } else {
    mostrarPanelPrincipal();
  }
}

function mostrarPanelPrincipal() {
  receiverMeta = null;
  receiverKeyFromUrl = "";
  rxInputPassword.value = "";
  rxInputKey.value = "";
  setAlert(rxError, "");
  setAlert(rxSuccess, "");
  setAlert(rxUnavailable, "");

  receiverView.hidden = true;
  mainGrid.hidden = false;
  cargarTransferencias();
}

function navegarAlPanel(e) {
  if (e && (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0)) {
    return;
  }
  if (e) e.preventDefault();

  const cleanPath = window.location.pathname || "/";
  if (window.location.search || window.location.hash) {
    history.pushState({}, "", cleanPath);
  }
  mostrarPanelPrincipal();
}

document.addEventListener("DOMContentLoaded", () => {
  if (!tieneWebCrypto()) {
    cryptoStatus.classList.add("is-unavailable");
    cryptoStatusText.textContent = "Crypto no disponible";
    cryptoBanner.hidden = false;
  }

  configurarEventos();
  sincronizarVistaConUrl();
});

// ============================================================
// 5. VISTA DE RECEPTOR
// ============================================================
function actualizarResumenReceptor(meta, remainingOverride = null) {
  const estado = ALLOWED_STATES.has(meta.estado) ? meta.estado : "revocado";
  const restantes = remainingOverride !== null
    ? Math.max(0, remainingOverride)
    : Math.max(0, meta.descargas_max - meta.descargas_hechas);

  const exp = formatExpiration(meta);
  rxFileName.textContent = meta.nombre;
  rxFileName.title = meta.nombre;

  const expSegment = estado === "activo"
    ? `Expira ${exp.primary} (${exp.secondary})`
    : `Expiración: ${exp.secondary || "—"}`;
  rxFileMeta.textContent = `${formatBytes(meta.tamano)} · ${restantes}/${meta.descargas_max} descargas restantes · ${expSegment}`;
  rxFileMeta.title = exp.full;

  rxStatusPill.className = `pill-status ${estado}`;
  rxStatusPill.textContent = estado.toUpperCase();
  rxStatusPill.hidden = false;
}

async function abrirVistaReceptor(codigo, keyFromHash) {
  mainGrid.hidden = true;
  receiverView.hidden = false;
  receiverLoading.hidden = false;
  receiverContent.hidden = true;
  rxStatusPill.hidden = true;
  setAlert(rxError, "");
  setAlert(rxSuccess, "");
  setAlert(rxUnavailable, "");
  rxInputPassword.value = "";
  rxInputKey.value = "";

  receiverKeyFromUrl = normalizarClaveInput(keyFromHash) || obtenerLlaveLocal(codigo) || "";

  try {
    const resp = await fetch(`/api/transfers?codigo=${encodeURIComponent(codigo)}`);
    const json = await safeJson(resp);

    receiverLoading.hidden = true;
    receiverContent.hidden = false;

    if (!resp.ok || !json || json.status !== "success") {
      receiverMeta = null;
      rxFileName.textContent = codigo;
      rxFileMeta.textContent = "Transferencia no encontrada";
      setAlert(rxUnavailable, (json && json.mensaje) || "Este enlace no existe o ya fue eliminado.");
      receiverForm.hidden = true;
      return;
    }

    receiverMeta = json.data;
    const restantes = Math.max(0, receiverMeta.descargas_max - receiverMeta.descargas_hechas);
    actualizarResumenReceptor(receiverMeta, restantes);

    if (receiverMeta.estado !== "activo" || restantes <= 0) {
      const motivo = receiverMeta.estado === "revocado"
        ? "El emisor revocó este enlace y destruyó el archivo cifrado."
        : receiverMeta.estado === "expirado"
          ? "Este enlace expiró y el archivo cifrado fue eliminado."
          : "Este enlace alcanzó su límite de descargas y el archivo fue destruido.";
      setAlert(rxUnavailable, `${motivo} (Estado: ${receiverMeta.estado.toUpperCase()})`);
      receiverForm.hidden = true;
      return;
    }

    setAlert(rxUnavailable, "");
    receiverForm.hidden = false;
    rxPasswordGroup.hidden = !receiverMeta.requiere_password;
    rxKeyMissingGroup.hidden = Boolean(receiverKeyFromUrl);

    if (receiverMeta.requiere_password) {
      rxInputPassword.focus();
    } else if (!receiverKeyFromUrl) {
      rxInputKey.focus();
    }
  } catch (_) {
    receiverLoading.hidden = true;
    receiverContent.hidden = false;
    rxFileName.textContent = codigo;
    rxFileMeta.textContent = "Sin conexión con el servidor";
    setAlert(rxUnavailable, "Error de red al consultar la transferencia. Intenta recargar la página.");
    receiverForm.hidden = true;
  }
}

async function ejecutarDescargaDesdeServidor({
  codigo,
  password,
  keyB64Url,
  nombreFallback,
  tipoFallback,
  onPhase
}) {
  // Validar e importar la clave AES antes de consumir una descarga en el servidor
  const cryptoKey = await importarClaveAES(keyB64Url);

  if (onPhase) onPhase("Descargando cifrado...");

  let resp;
  try {
    resp = await fetch("/api/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ codigo, password })
    });
  } catch (_) {
    throw new HttpError("Error de red al conectar con el servidor.", 0);
  }

  if (!resp.ok) {
    const errJson = await safeJson(resp);
    let errMsg = (errJson && errJson.mensaje) || `Error del servidor (HTTP ${resp.status}).`;
    if (resp.status === 401 && !(errJson && errJson.mensaje)) {
      errMsg = "Contraseña incorrecta.";
    } else if (resp.status === 410 && !(errJson && errJson.mensaje)) {
      errMsg = "Este enlace expiró o alcanzó el límite de descargas.";
    }
    throw new HttpError(errMsg, resp.status);
  }

  const encryptedBuf = await resp.arrayBuffer();
  const filenameHeader = resp.headers.get("X-DropLink-Filename");
  const mimeHeader = resp.headers.get("X-DropLink-Mime");
  const destroyed = resp.headers.get("X-DropLink-Destroyed") === "true";
  const remainingHeader = resp.headers.get("X-DropLink-Remaining");
  const remaining = remainingHeader !== null && !Number.isNaN(Number(remainingHeader))
    ? Number(remainingHeader)
    : null;

  if (onPhase) onPhase("Descifrando AES-256...");
  const plainBuffer = await descifrarArchivoConClave(encryptedBuf, cryptoKey);

  let fileName = nombreFallback || "archivo.bin";
  if (filenameHeader) {
    try {
      fileName = decodeURIComponent(filenameHeader);
    } catch (_) {
      fileName = filenameHeader;
    }
  }
  const mime = mimeHeader || tipoFallback || "application/octet-stream";

  const blob = new Blob([plainBuffer], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1500);

  if (destroyed) {
    eliminarLlaveLocal(codigo);
  }

  return { fileName, destroyed, remaining };
}

// ============================================================
// 6. EVENTOS DE INTERFAZ
// ============================================================
function configurarEventos() {
  // Navegación limpia sin recargar estado obsoleto
  brandHomeLink.addEventListener("click", navegarAlPanel);
  btnBackHome.addEventListener("click", navegarAlPanel);

  window.addEventListener("popstate", () => {
    cerrarModal();
    sincronizarVistaConUrl();
  });

  window.addEventListener("hashchange", () => {
    if (receiverView.hidden) return;
    const { keyParam } = leerRutaActual();
    if (keyParam) {
      receiverKeyFromUrl = normalizarClaveInput(keyParam);
      rxKeyMissingGroup.hidden = true;
      setAlert(rxError, "");
    }
  });

  // Toggle mostrar/ocultar contraseñas
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      setPasswordVisibility(input, btn, input.type === "password");
    });
  });

  // Dropzone: clic y teclado
  dropzone.addEventListener("click", () => {
    fileInput.click();
  });

  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });

  // Drag and Drop sin parpadeo y con detección de carpetas/múltiples archivos
  dropzone.addEventListener("dragenter", (e) => {
    e.preventDefault();
    dragDepth += 1;
    dropzone.classList.add("dragover");
  });

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    dropzone.classList.add("dragover");
  });

  dropzone.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
      dropzone.classList.remove("dragover");
    }
  });

  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dragDepth = 0;
    dropzone.classList.remove("dragover");

    const items = e.dataTransfer?.items;
    if (items && items.length > 0) {
      for (let i = 0; i < items.length; i++) {
        const entry = typeof items[i].webkitGetAsEntry === "function"
          ? items[i].webkitGetAsEntry()
          : null;
        if (entry && entry.isDirectory) {
          setAlert(uploadError, "Las carpetas no son compatibles. Comprímela en un archivo ZIP primero.");
          return;
        }
      }
    }

    const files = e.dataTransfer?.files;
    if (!files || files.length === 0) return;
    if (files.length > 1) {
      setAlert(uploadError, "Solo se puede cifrar un archivo a la vez.");
      return;
    }

    asignarArchivo(files[0]);
  });

  fileInput.addEventListener("change", (e) => {
    const files = e.target.files;
    if (files && files[0]) {
      asignarArchivo(files[0]);
    }
    // Resetear siempre para permitir volver a elegir exactamente el mismo archivo
    fileInput.value = "";
  });

  btnRemoveFile.addEventListener("click", () => {
    quitarArchivo();
    setAlert(uploadError, "");
  });

  // Generador criptográfico de contraseña
  btnGenPassword.addEventListener("click", () => {
    if (!window.crypto || !window.crypto.getRandomValues) {
      setAlert(uploadError, "El navegador no soporta generación criptográfica.");
      return;
    }
    inputPassword.value = generarContrasenaCriptografica(16);
    const toggleBtn = document.querySelector('[data-toggle-password="inputPassword"]');
    if (toggleBtn) {
      setPasswordVisibility(inputPassword, toggleBtn, true);
    } else {
      inputPassword.type = "text";
    }
    inputPassword.focus();
    inputPassword.select();
  });

  // Envío y cifrado
  uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setAlert(uploadError, "");

    if (!archivoSeleccionado) {
      setAlert(uploadError, "Selecciona o arrastra un archivo para continuar.");
      return;
    }
    if (archivoSeleccionado.size === 0) {
      setAlert(uploadError, "El archivo está vacío (0 bytes) y no se puede subir.");
      return;
    }
    if (archivoSeleccionado.size > MAX_FILE_BYTES) {
      setAlert(uploadError, `El archivo supera el límite de 4 MB (${formatBytes(archivoSeleccionado.size)}).`);
      return;
    }

    await cifrarYSubir();
  });

  // Copiar enlace generado
  btnCopyLink.addEventListener("click", () => {
    copiarTextoConFeedback(generatedLinkInput.value, () => {
      mostrarFeedbackElemento(btnCopyLinkLabel, "Copiado");
      copyToast.hidden = false;
      clearTimeout(copyToastTimer);
      copyToastTimer = setTimeout(() => {
        copyToast.hidden = true;
      }, 2200);
    });
  });

  // Filtro y recarga de tabla
  filterInput.addEventListener("input", () => {
    const val = filterInput.value;
    btnClearFilter.hidden = val.length === 0;
    renderTabla(val.trim().toLowerCase());
  });

  btnClearFilter.addEventListener("click", () => {
    filterInput.value = "";
    btnClearFilter.hidden = true;
    renderTabla("");
    filterInput.focus();
  });

  btnReloadTable.addEventListener("click", () => {
    cargarTransferencias();
  });

  // Delegación de eventos en la tabla (sin inline onclick)
  transfersTableBody.addEventListener("click", (e) => {
    const target = e.target.closest("[data-action]");
    if (!target) return;

    const action = target.getAttribute("data-action");
    const codigo = target.getAttribute("data-codigo");
    if (!codigo) return;

    switch (action) {
      case "copy-code":
        copiarTextoConFeedback(codigo, () => mostrarFeedbackElemento(target, "Copiado"));
        break;
      case "copy-link":
        copiarEnlaceTransferencia(codigo, target);
        break;
      case "download":
        abrirModalDescarga(codigo, target);
        break;
      case "revoke-ask":
        pendingRevokeCode = codigo;
        renderTabla(filterInput.value.trim().toLowerCase());
        requestAnimationFrame(() => {
          const confirmBtn = transfersTableBody.querySelector(
            `[data-action="revoke-confirm"][data-codigo="${CSS.escape(codigo)}"]`
          );
          if (confirmBtn) confirmBtn.focus();
        });
        break;
      case "revoke-cancel":
        pendingRevokeCode = null;
        renderTabla(filterInput.value.trim().toLowerCase());
        break;
      case "revoke-confirm":
        revocarTransferencia(codigo, target);
        break;
      default:
        break;
    }
  });

  // Modal de descarga: submit con Enter, cierre con Escape o clic fuera
  btnCloseModal.addEventListener("click", cerrarModal);
  btnCancelDownload.addEventListener("click", cerrarModal);
  downloadModal.addEventListener("click", (e) => {
    if (e.target === downloadModal) {
      cerrarModal();
    }
  });

  modalDownloadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    await confirmarDescargaModal();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (!downloadModal.hidden) {
      e.preventDefault();
      cerrarModal();
    } else if (pendingRevokeCode) {
      pendingRevokeCode = null;
      renderTabla(filterInput.value.trim().toLowerCase());
    }
  });

  // Formulario de vista receptor
  receiverForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!receiverMeta) return;

    setAlert(rxError, "");
    setAlert(rxSuccess, "");

    if (receiverMeta.requiere_password && !rxInputPassword.value) {
      setAlert(rxError, "Ingresa la contraseña de acceso para continuar.");
      rxInputPassword.focus();
      return;
    }

    const keyToUse = receiverKeyFromUrl || normalizarClaveInput(rxInputKey.value);
    btnRxDownload.disabled = true;

    try {
      const { fileName, destroyed, remaining } = await ejecutarDescargaDesdeServidor({
        codigo: receiverMeta.codigo,
        password: rxInputPassword.value,
        keyB64Url: keyToUse,
        nombreFallback: receiverMeta.nombre,
        tipoFallback: receiverMeta.tipo,
        onPhase: (label) => {
          btnRxDownloadLabel.textContent = label;
        }
      });

      rxInputPassword.value = "";

      if (destroyed) {
        receiverMeta.estado = "agotado";
        receiverMeta.descargas_hechas = receiverMeta.descargas_max;
        actualizarResumenReceptor(receiverMeta, 0);
        receiverForm.hidden = true;
        setAlert(rxUnavailable, "Enlace agotado: el archivo cifrado fue eliminado permanentemente del servidor.");
        setAlert(rxSuccess, `Archivo "${fileName}" descifrado y descargado. El enlace alcanzó su límite y fue destruido.`);
      } else {
        const nextRemaining = remaining !== null
          ? remaining
          : Math.max(0, receiverMeta.descargas_max - receiverMeta.descargas_hechas - 1);
        receiverMeta.descargas_hechas = receiverMeta.descargas_max - nextRemaining;
        actualizarResumenReceptor(receiverMeta, nextRemaining);
        setAlert(rxSuccess, `Archivo "${fileName}" descifrado y descargado correctamente.`);
      }
    } catch (err) {
      setAlert(rxError, err.message);
      if (err instanceof HttpError && err.status === 401) {
        rxInputPassword.focus();
        rxInputPassword.select();
      } else if (err instanceof HttpError && err.status === 410) {
        receiverMeta.estado = "agotado";
        actualizarResumenReceptor(receiverMeta, 0);
        receiverForm.hidden = true;
        setAlert(rxUnavailable, err.message);
        setAlert(rxError, "");
      }
    } finally {
      btnRxDownload.disabled = false;
      btnRxDownloadLabel.textContent = "Descifrar y descargar";
    }
  });
}

function asignarArchivo(file) {
  setAlert(uploadError, "");

  if (file.size === 0) {
    setAlert(uploadError, "El archivo está vacío (0 bytes). Selecciona un archivo con contenido.");
    quitarArchivo();
    return;
  }

  if (file.size > MAX_FILE_BYTES) {
    setAlert(uploadError, `El archivo supera el límite de 4 MB (${formatBytes(file.size)}).`);
    quitarArchivo();
    return;
  }

  archivoSeleccionado = file;
  selectedFileName.textContent = file.name;
  selectedFileName.title = file.name;
  selectedFileSize.textContent = `${formatBytes(file.size)}${file.type ? ` · ${file.type}` : ""}`;
  dropzone.hidden = true;
  fileSelectedBox.hidden = false;
}

function quitarArchivo() {
  archivoSeleccionado = null;
  fileInput.value = "";
  dropzone.hidden = false;
  fileSelectedBox.hidden = true;
}

// ============================================================
// 7. OPERACIONES CRUD CONTRA EL BACKEND (/api/*)
// ============================================================
async function cargarTransferencias() {
  btnReloadTable.disabled = true;
  btnReloadTable.classList.add("is-spinning");

  if (transferencias.length === 0) {
    transfersTableBody.innerHTML = `<tr class="is-empty-row"><td colspan="6" class="table-empty-cell">Cargando transferencias...</td></tr>`;
  }

  try {
    const resp = await fetch("/api/transfers");
    const json = await safeJson(resp);
    if (!resp.ok || !json || json.status !== "success") {
      throw new Error((json && json.mensaje) || "No se pudo consultar el listado de transferencias.");
    }
    transferencias = Array.isArray(json.data) ? json.data : [];
    limpiarLlavesInactivas(transferencias);
    pendingRevokeCode = null;
    actualizarContadorTabla();
    renderTabla(filterInput.value.trim().toLowerCase());
  } catch (err) {
    transfersTableBody.innerHTML = `<tr class="is-empty-row"><td colspan="6" class="table-empty-cell is-error">${escapeHtml(err.message || "Error de red al consultar transferencias.")}</td></tr>`;
  } finally {
    btnReloadTable.disabled = false;
    btnReloadTable.classList.remove("is-spinning");
  }
}

function actualizarContadorTabla() {
  if (transferencias.length > 0) {
    transfersCount.textContent = String(transferencias.length);
    transfersCount.hidden = false;
  } else {
    transfersCount.hidden = true;
  }
}

async function cifrarYSubir() {
  btnEncryptAndSend.disabled = true;
  btnEncryptLabel.textContent = "Cifrando AES-256...";
  setAlert(uploadError, "");

  try {
    const { payload, keyB64Url } = await cifrarArchivoAESGCM(archivoSeleccionado);

    btnEncryptLabel.textContent = "Subiendo cifrado...";

    const metaPayload = {
      nombre: archivoSeleccionado.name,
      tipo: archivoSeleccionado.type || "application/octet-stream",
      tamano: archivoSeleccionado.size,
      descargas_max: parseInt(selectDownloads.value, 10),
      duracion: selectExpiration.value,
      password: inputPassword.value
    };

    let resp;
    try {
      resp = await fetch("/api/transfers", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-DropLink-Meta": utf8ToBase64(JSON.stringify(metaPayload))
        },
        body: payload
      });
    } catch (_) {
      throw new Error("Error de red al subir el archivo cifrado.");
    }

    const json = await safeJson(resp);
    if (!resp.ok || !json || json.status !== "success") {
      throw new Error((json && json.mensaje) || `Error al subir (HTTP ${resp.status}).`);
    }

    const creada = json.data;
    guardarLlaveLocal(creada.codigo, keyB64Url);

    const linkSeguro = construirEnlaceSeguro(creada.codigo, keyB64Url);
    generatedLinkInput.value = linkSeguro;
    resultCard.hidden = false;

    inputPassword.value = "";
    const toggleBtn = document.querySelector('[data-toggle-password="inputPassword"]');
    if (toggleBtn) {
      setPasswordVisibility(inputPassword, toggleBtn, false);
    }

    quitarArchivo();
    await cargarTransferencias();
  } catch (err) {
    setAlert(uploadError, err.message);
  } finally {
    btnEncryptAndSend.disabled = false;
    btnEncryptLabel.textContent = "Cifrar y crear enlace";
  }
}

function renderTabla(filtro = "") {
  transfersTableBody.innerHTML = "";

  const filtrados = transferencias.filter((t) => {
    if (!filtro) return true;
    return (
      String(t.codigo || "").toLowerCase().includes(filtro) ||
      String(t.nombre || "").toLowerCase().includes(filtro) ||
      String(t.estado || "").toLowerCase().includes(filtro)
    );
  });

  if (filtrados.length === 0) {
    const emptyText = transferencias.length === 0
      ? "Aún no has creado transferencias desde este dispositivo."
      : "No hay transferencias que coincidan con el filtro.";
    transfersTableBody.innerHTML = `<tr class="is-empty-row"><td colspan="6" class="table-empty-cell">${escapeHtml(emptyText)}</td></tr>`;
    return;
  }

  const fragment = document.createDocumentFragment();

  filtrados.forEach((item) => {
    const estadoSeguro = ALLOWED_STATES.has(item.estado) ? item.estado : "revocado";
    const restantes = Math.max(0, item.descargas_max - item.descargas_hechas);
    const exp = formatExpiration(item);
    const isConfirmingRevoke = pendingRevokeCode === item.codigo;

    const tr = document.createElement("tr");

    // Código
    const tdCode = document.createElement("td");
    tdCode.setAttribute("data-label", "Código");
    const codeBtn = document.createElement("button");
    codeBtn.type = "button";
    codeBtn.className = "code-btn";
    codeBtn.setAttribute("data-action", "copy-code");
    codeBtn.setAttribute("data-codigo", item.codigo);
    codeBtn.title = "Copiar código";
    codeBtn.textContent = item.codigo;
    tdCode.appendChild(codeBtn);
    tr.appendChild(tdCode);

    // Archivo + tamaño + candado
    const tdFile = document.createElement("td");
    tdFile.className = "cell-file";
    const fileMain = document.createElement("div");
    fileMain.className = "file-cell-main";

    const fileNameSpan = document.createElement("span");
    fileNameSpan.className = "file-cell-name";
    fileNameSpan.textContent = item.nombre;
    fileNameSpan.title = item.nombre;
    fileMain.appendChild(fileNameSpan);

    if (item.requiere_password) {
      const lockSpan = document.createElement("span");
      lockSpan.className = "lock-indicator";
      lockSpan.title = "Protegido con contraseña";
      lockSpan.innerHTML = ICON_LOCK_SM;
      fileMain.appendChild(lockSpan);
    }

    const fileSub = document.createElement("span");
    fileSub.className = "file-cell-sub";
    fileSub.textContent = formatBytes(item.tamano);

    tdFile.appendChild(fileMain);
    tdFile.appendChild(fileSub);
    tr.appendChild(tdFile);

    // Descargas
    const tdDownloads = document.createElement("td");
    tdDownloads.className = "cell-numeric";
    tdDownloads.setAttribute("data-label", "Descargas");
    tdDownloads.textContent = `${restantes} / ${item.descargas_max}`;
    tr.appendChild(tdDownloads);

    // Expira (local)
    const tdExp = document.createElement("td");
    tdExp.className = "cell-expiry";
    tdExp.setAttribute("data-label", "Expira");
    tdExp.title = exp.full;
    const expStack = document.createElement("div");
    expStack.className = "expiry-stack";
    const expPrimary = document.createElement("span");
    expPrimary.textContent = estadoSeguro === "activo" ? exp.primary : "—";
    expStack.appendChild(expPrimary);
    if (exp.secondary) {
      const expSub = document.createElement("span");
      expSub.className = "cell-expiry-sub";
      expSub.textContent = exp.secondary;
      expStack.appendChild(expSub);
    }
    tdExp.appendChild(expStack);
    tr.appendChild(tdExp);

    // Estado
    const tdStatus = document.createElement("td");
    tdStatus.setAttribute("data-label", "Estado");
    const pill = document.createElement("span");
    pill.className = `pill-status ${estadoSeguro}`;
    pill.textContent = estadoSeguro.toUpperCase();
    tdStatus.appendChild(pill);
    tr.appendChild(tdStatus);

    // Acciones
    const tdActions = document.createElement("td");
    tdActions.className = "cell-actions";
    const actionsDiv = document.createElement("div");
    actionsDiv.className = "table-actions";

    if (estadoSeguro === "activo") {
      if (isConfirmingRevoke) {
        const btnConfirm = document.createElement("button");
        btnConfirm.type = "button";
        btnConfirm.className = "btn-row btn-row-confirm";
        btnConfirm.setAttribute("data-action", "revoke-confirm");
        btnConfirm.setAttribute("data-codigo", item.codigo);
        btnConfirm.textContent = "Confirmar";

        const btnCancel = document.createElement("button");
        btnCancel.type = "button";
        btnCancel.className = "btn-row";
        btnCancel.setAttribute("data-action", "revoke-cancel");
        btnCancel.setAttribute("data-codigo", item.codigo);
        btnCancel.textContent = "Cancelar";

        actionsDiv.appendChild(btnConfirm);
        actionsDiv.appendChild(btnCancel);
      } else {
        const btnCopy = document.createElement("button");
        btnCopy.type = "button";
        btnCopy.className = "btn-row btn-row-copy";
        btnCopy.setAttribute("data-action", "copy-link");
        btnCopy.setAttribute("data-codigo", item.codigo);
        btnCopy.title = "Copiar enlace completo con clave";
        btnCopy.textContent = "Copiar";

        const btnDownload = document.createElement("button");
        btnDownload.type = "button";
        btnDownload.className = "btn-row";
        btnDownload.setAttribute("data-action", "download");
        btnDownload.setAttribute("data-codigo", item.codigo);
        btnDownload.textContent = "Descargar";

        const btnRevoke = document.createElement("button");
        btnRevoke.type = "button";
        btnRevoke.className = "btn-row btn-row-danger";
        btnRevoke.setAttribute("data-action", "revoke-ask");
        btnRevoke.setAttribute("data-codigo", item.codigo);
        btnRevoke.textContent = "Revocar";

        actionsDiv.appendChild(btnCopy);
        actionsDiv.appendChild(btnDownload);
        actionsDiv.appendChild(btnRevoke);
      }
    } else {
      const destroyedLabel = document.createElement("span");
      destroyedLabel.className = "row-destroyed-label";
      destroyedLabel.textContent = "Destruido";
      actionsDiv.appendChild(destroyedLabel);
    }

    tdActions.appendChild(actionsDiv);
    tr.appendChild(tdActions);
    fragment.appendChild(tr);
  });

  transfersTableBody.appendChild(fragment);
}

// ============================================================
// 8. PORTAPAPELES, MODAL Y REVOCACIÓN
// ============================================================
function copiarEnlaceTransferencia(codigo, btnElement) {
  const key = obtenerLlaveLocal(codigo);
  const link = construirEnlaceSeguro(codigo, key);
  copiarTextoConFeedback(link, () => {
    mostrarFeedbackElemento(btnElement, "Copiado");
    if (!key) {
      mostrarToast("Enlace copiado sin clave #k= (no encontrada en este navegador).", "info");
    }
  });
}

function copiarTextoConFeedback(texto, onSuccess) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard
      .writeText(texto)
      .then(() => {
        if (onSuccess) onSuccess();
      })
      .catch(() => fallbackCopiarTexto(texto, onSuccess));
  } else {
    fallbackCopiarTexto(texto, onSuccess);
  }
}

function mostrarFeedbackElemento(el, textoTemp) {
  const existing = feedbackTimers.get(el);
  const textoOriginal = existing ? existing.originalText : el.textContent;
  if (existing) clearTimeout(existing.timer);

  el.textContent = textoTemp;
  el.classList.add("is-copied");

  const timer = setTimeout(() => {
    el.textContent = textoOriginal;
    el.classList.remove("is-copied");
    feedbackTimers.delete(el);
  }, 1500);

  feedbackTimers.set(el, { originalText: textoOriginal, timer });
}

function fallbackCopiarTexto(texto, onSuccess) {
  const textarea = document.createElement("textarea");
  textarea.value = texto;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  try {
    const ok = document.execCommand("copy");
    if (ok) {
      if (onSuccess) onSuccess();
    } else {
      mostrarToast("No se pudo copiar automáticamente al portapapeles.", "error");
    }
  } catch (_) {
    mostrarToast("No se pudo copiar automáticamente al portapapeles.", "error");
  }
  document.body.removeChild(textarea);
}

function abrirModalDescarga(codigo, triggerEl = null) {
  const item = transferencias.find((t) => t.codigo === codigo);
  if (!item || item.estado !== "activo") return;

  currentModalItem = item;
  modalTriggerEl = triggerEl;
  modalFileName.textContent = item.nombre;
  modalFileName.title = item.nombre;
  modalFileMeta.textContent = `${formatBytes(item.tamano)} · AES-GCM 256`;

  modalInputPassword.value = "";
  modalInputKey.value = "";
  setAlert(modalError, "");

  const toggleBtn = document.querySelector('[data-toggle-password="modalInputPassword"]');
  if (toggleBtn) {
    setPasswordVisibility(modalInputPassword, toggleBtn, false);
  }

  modalPasswordGroup.hidden = !item.requiere_password;
  const localKey = obtenerLlaveLocal(codigo);
  modalKeyGroup.hidden = Boolean(localKey);

  downloadModal.hidden = false;

  requestAnimationFrame(() => {
    if (item.requiere_password) {
      modalInputPassword.focus();
    } else if (!localKey) {
      modalInputKey.focus();
    } else {
      btnConfirmDownload.focus();
    }
  });
}

function cerrarModal() {
  if (downloadModal.hidden) return;
  downloadModal.hidden = true;
  currentModalItem = null;
  modalInputPassword.value = "";
  modalInputKey.value = "";
  setAlert(modalError, "");

  if (modalTriggerEl && document.contains(modalTriggerEl)) {
    modalTriggerEl.focus();
  }
  modalTriggerEl = null;
}

async function confirmarDescargaModal() {
  if (!currentModalItem) return;

  setAlert(modalError, "");

  if (currentModalItem.requiere_password && !modalInputPassword.value) {
    setAlert(modalError, "Ingresa la contraseña para descargar.");
    modalInputPassword.focus();
    return;
  }

  const localKey = obtenerLlaveLocal(currentModalItem.codigo);
  const keyToUse = localKey || normalizarClaveInput(modalInputKey.value);

  btnConfirmDownload.disabled = true;

  try {
    const { destroyed } = await ejecutarDescargaDesdeServidor({
      codigo: currentModalItem.codigo,
      password: modalInputPassword.value,
      keyB64Url: keyToUse,
      nombreFallback: currentModalItem.nombre,
      tipoFallback: currentModalItem.tipo,
      onPhase: (label) => {
        btnConfirmDownloadLabel.textContent = label;
      }
    });

    cerrarModal();
    await cargarTransferencias();
    mostrarToast(
      destroyed
        ? "Archivo descargado. El enlace alcanzó su límite y fue destruido."
        : "Archivo descifrado y descargado correctamente.",
      "success"
    );
  } catch (err) {
    setAlert(modalError, err.message);
    if (err instanceof HttpError && err.status === 401) {
      modalInputPassword.focus();
      modalInputPassword.select();
    } else if (err instanceof HttpError && err.status === 410) {
      await cargarTransferencias();
    }
  } finally {
    btnConfirmDownload.disabled = false;
    btnConfirmDownloadLabel.textContent = "Descargar";
  }
}

async function revocarTransferencia(codigo, btnEl) {
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = "Revocando...";
  }

  try {
    let resp;
    try {
      resp = await fetch("/api/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ codigo })
      });
    } catch (_) {
      throw new HttpError("Error de red al revocar la transferencia.", 0);
    }

    const json = await safeJson(resp);
    if (!resp.ok || !json || json.status !== "success") {
      const msg = (json && json.mensaje) || (
        resp.status === 403
          ? "No tienes permiso para revocar esta transferencia."
          : `No se pudo revocar la transferencia (HTTP ${resp.status}).`
      );
      throw new HttpError(msg, resp.status);
    }

    eliminarLlaveLocal(codigo);
    pendingRevokeCode = null;
    await cargarTransferencias();
    mostrarToast("Transferencia revocada y archivo cifrado destruido.", "success");
  } catch (err) {
    pendingRevokeCode = null;
    if (err instanceof HttpError && err.status === 409) {
      await cargarTransferencias();
    } else {
      renderTabla(filterInput.value.trim().toLowerCase());
    }
    mostrarToast(err.message, "error");
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = String(str ?? "");
  return div.innerHTML;
}
