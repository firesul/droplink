/**
 * DropLink: Plataforma Web de Transferencia Efímera Zero-Knowledge
 * Cifrado simétrico real en cliente mediante Web Crypto API (AES-GCM 256 bits)
 * + Persistencia remota real mediante API Serverless (/api/*) y Vercel Blob privado.
 * Alumno: Carlos Saúl Fuentes Alor (24760489) • Grupo 5SB • TecNM Ensenada
 */

const MAX_FILE_BYTES = 4 * 1024 * 1024; // 4 MB
const LOCAL_KEYS_STORAGE = "droplink_local_aes_keys_v2";

let transferencias = [];
let archivoSeleccionado = null;
let currentModalItem = null;
let receiverMeta = null;
let receiverKeyFromUrl = "";

// Referencias DOM
const mainGrid = document.getElementById("mainGrid");
const receiverView = document.getElementById("receiverView");
const receiverLoading = document.getElementById("receiverLoading");
const receiverContent = document.getElementById("receiverContent");
const rxFileName = document.getElementById("rxFileName");
const rxFileMeta = document.getElementById("rxFileMeta");
const rxUnavailable = document.getElementById("rxUnavailable");
const receiverForm = document.getElementById("receiverForm");
const rxPasswordGroup = document.getElementById("rxPasswordGroup");
const rxInputPassword = document.getElementById("rxInputPassword");
const rxKeyMissingGroup = document.getElementById("rxKeyMissingGroup");
const rxInputKey = document.getElementById("rxInputKey");
const rxError = document.getElementById("rxError");
const rxSuccess = document.getElementById("rxSuccess");
const btnRxDownload = document.getElementById("btnRxDownload");

const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");
const dropzoneContent = document.getElementById("dropzoneContent");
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

const resultCard = document.getElementById("resultCard");
const generatedLinkInput = document.getElementById("generatedLinkInput");
const btnCopyLink = document.getElementById("btnCopyLink");
const copyToast = document.getElementById("copyToast");

const transfersTableBody = document.getElementById("transfersTableBody");
const btnReloadTable = document.getElementById("btnReloadTable");
const filterInput = document.getElementById("filterInput");

const downloadModal = document.getElementById("downloadModal");
const btnCloseModal = document.getElementById("btnCloseModal");
const btnCancelDownload = document.getElementById("btnCancelDownload");
const btnConfirmDownload = document.getElementById("btnConfirmDownload");
const modalFileName = document.getElementById("modalFileName");
const modalFileMeta = document.getElementById("modalFileMeta");
const modalInputPassword = document.getElementById("modalInputPassword");
const modalPasswordGroup = document.getElementById("modalPasswordGroup");
const modalInputKey = document.getElementById("modalInputKey");
const modalKeyGroup = document.getElementById("modalKeyGroup");
const modalError = document.getElementById("modalError");

// ============================================================
// 1. UTILIDADES CRIPTOGRÁFICAS REALES (Web Crypto API AES-GCM 256)
// ============================================================
function bytesToBase64Url(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64url) {
  const clean = b64url.trim().replace(/-/g, "+").replace(/_/g, "/");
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

async function cifrarArchivoAESGCM(file) {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error("Este navegador o contexto inseguro no soporta Web Crypto API (requiere HTTPS o localhost).");
  }

  const plainBuffer = await file.arrayBuffer();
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

async function descifrarArchivoAESGCM(encryptedBuffer, keyB64Url) {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error("Web Crypto API no disponible en este navegador.");
  }

  const data = new Uint8Array(encryptedBuffer);
  if (data.length <= 12) {
    throw new Error("El archivo cifrado está incompleto.");
  }

  const iv = data.slice(0, 12);
  const ciphertext = data.slice(12);

  let rawKeyBytes;
  try {
    rawKeyBytes = base64UrlToBytes(keyB64Url);
  } catch (_) {
    throw new Error("Formato de clave AES inválido.");
  }

  if (rawKeyBytes.length !== 32) {
    throw new Error("La clave de descifrado AES-256 no tiene la longitud esperada.");
  }

  const key = await crypto.subtle.importKey(
    "raw",
    rawKeyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );

  try {
    return await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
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
    return JSON.parse(localStorage.getItem(LOCAL_KEYS_STORAGE) || "{}");
  } catch (_) {
    return {};
  }
}

function guardarLlaveLocal(codigo, keyB64Url) {
  const mapa = leerLlavesLocales();
  mapa[codigo] = keyB64Url;
  localStorage.setItem(LOCAL_KEYS_STORAGE, JSON.stringify(mapa));
}

function obtenerLlaveLocal(codigo) {
  return leerLlavesLocales()[codigo] || "";
}

function eliminarLlaveLocal(codigo) {
  const mapa = leerLlavesLocales();
  if (mapa[codigo]) {
    delete mapa[codigo];
    localStorage.setItem(LOCAL_KEYS_STORAGE, JSON.stringify(mapa));
  }
}

function construirEnlaceSeguro(codigo, keyB64Url) {
  const base = `${window.location.origin}${window.location.pathname}`;
  return keyB64Url ? `${base}?t=${encodeURIComponent(codigo)}#k=${encodeURIComponent(keyB64Url)}` : `${base}?t=${encodeURIComponent(codigo)}`;
}

// ============================================================
// 3. INICIALIZACIÓN Y ENRUTAMIENTO POR URL (?t=dl-xxxx#k=...)
// ============================================================
document.addEventListener("DOMContentLoaded", () => {
  configurarEventos();

  const params = new URLSearchParams(window.location.search);
  let tokenParam = params.get("t");
  let keyParam = "";

  // Extraer #k=... (o compatibilidad con #token=...)
  if (window.location.hash) {
    const hashStr = window.location.hash.replace(/^#/, "");
    const hashParams = new URLSearchParams(hashStr);
    if (hashParams.get("k")) keyParam = hashParams.get("k");
    if (!tokenParam && hashParams.get("token")) tokenParam = hashParams.get("token");
  }

  if (tokenParam) {
    abrirVistaReceptor(tokenParam, keyParam);
  } else {
    cargarTransferencias();
  }
});

async function abrirVistaReceptor(codigo, keyFromHash) {
  mainGrid.hidden = true;
  receiverView.hidden = false;
  receiverLoading.hidden = false;
  receiverContent.hidden = true;
  rxError.textContent = "";
  rxSuccess.hidden = true;

  receiverKeyFromUrl = keyFromHash || obtenerLlaveLocal(codigo) || "";

  try {
    const resp = await fetch(`/api/transfers?codigo=${encodeURIComponent(codigo)}`);
    const json = await resp.json();

    receiverLoading.hidden = true;
    receiverContent.hidden = false;

    if (!resp.ok || json.status !== "success") {
      rxFileName.textContent = codigo;
      rxFileMeta.textContent = "Transferencia no encontrada";
      rxUnavailable.textContent = json.mensaje || "Este enlace no existe o ya fue eliminado.";
      rxUnavailable.hidden = false;
      receiverForm.hidden = true;
      return;
    }

    receiverMeta = json.data;
    const restantes = Math.max(0, receiverMeta.descargas_max - receiverMeta.descargas_hechas);
    rxFileName.textContent = receiverMeta.nombre;
    rxFileMeta.textContent = `${formatBytes(receiverMeta.tamano)} • ${restantes}/${receiverMeta.descargas_max} descargas restantes • Expira ${receiverMeta.expira.substring(5, 16)} UTC`;

    if (receiverMeta.estado !== "activo" || restantes <= 0) {
      rxUnavailable.textContent = `Este archivo ya no está disponible (estado: ${receiverMeta.estado.toUpperCase()}).`;
      rxUnavailable.hidden = false;
      receiverForm.hidden = true;
      return;
    }

    rxUnavailable.hidden = true;
    receiverForm.hidden = false;
    rxPasswordGroup.hidden = !receiverMeta.requiere_password;
    rxKeyMissingGroup.hidden = Boolean(receiverKeyFromUrl);
  } catch (err) {
    receiverLoading.hidden = true;
    receiverContent.hidden = false;
    rxUnavailable.textContent = "Error de red al consultar el servidor.";
    rxUnavailable.hidden = false;
    receiverForm.hidden = true;
  }
}

async function ejecutarDescargaDesdeServidor({ codigo, password, keyB64Url, nombreFallback, tipoFallback }) {
  if (!keyB64Url) {
    throw new Error("Falta la clave AES de descifrado (#k=...). Usa el enlace completo que generó el emisor.");
  }

  const resp = await fetch("/api/download", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ codigo, password })
  });

  if (!resp.ok) {
    let errMsg = `Error HTTP ${resp.status}`;
    try {
      const errJson = await resp.json();
      if (errJson.mensaje) errMsg = errJson.mensaje;
    } catch (_) {}
    throw new Error(errMsg);
  }

  const encryptedBuf = await resp.arrayBuffer();
  const filenameHeader = resp.headers.get("X-DropLink-Filename");
  const mimeHeader = resp.headers.get("X-DropLink-Mime");
  const destroyed = resp.headers.get("X-DropLink-Destroyed") === "true";

  const plainBuffer = await descifrarArchivoAESGCM(encryptedBuf, keyB64Url);

  const fileName = filenameHeader ? decodeURIComponent(filenameHeader) : nombreFallback;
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

  return { fileName, destroyed };
}

// ============================================================
// 4. EVENTOS DEL PANEL PRINCIPAL Y DEL RECEPTOR
// ============================================================
function configurarEventos() {
  // Drag and Drop
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });

  dropzone.addEventListener("dragleave", () => {
    dropzone.classList.remove("dragover");
  });

  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      asignarArchivo(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) {
      asignarArchivo(e.target.files[0]);
    }
  });

  btnRemoveFile.addEventListener("click", (e) => {
    e.stopPropagation();
    quitarArchivo();
  });

  // Generador criptográfico de contraseña
  btnGenPassword.addEventListener("click", () => {
    const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%";
    const rnd = crypto.getRandomValues(new Uint32Array(12));
    let pwd = "";
    for (let i = 0; i < rnd.length; i++) {
      pwd += chars.charAt(rnd[i] % chars.length);
    }
    inputPassword.value = pwd;
    inputPassword.type = "text";
  });

  // Subida y cifrado
  uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    uploadError.textContent = "";

    if (!archivoSeleccionado) {
      uploadError.textContent = "Selecciona o arrastra un archivo para continuar.";
      return;
    }
    if (archivoSeleccionado.size === 0) {
      uploadError.textContent = "El archivo está vacío (0 bytes).";
      return;
    }
    if (archivoSeleccionado.size > MAX_FILE_BYTES) {
      uploadError.textContent = "El archivo supera el límite de 4 MB permitido por el servidor.";
      return;
    }

    await cifrarYSubir();
  });

  // Copiar enlace generado
  btnCopyLink.addEventListener("click", () => {
    copiarTextoConFeedback(generatedLinkInput.value, () => {
      copyToast.hidden = false;
      setTimeout(() => { copyToast.hidden = true; }, 2200);
    });
  });

  // Filtro y recarga de tabla
  filterInput.addEventListener("input", () => {
    renderTabla(filterInput.value.trim().toLowerCase());
  });

  btnReloadTable.addEventListener("click", () => {
    cargarTransferencias();
  });

  // Modal de descarga en el panel
  btnCloseModal.addEventListener("click", cerrarModal);
  btnCancelDownload.addEventListener("click", cerrarModal);
  btnConfirmDownload.addEventListener("click", confirmarDescargaModal);

  // Formulario de vista receptor
  receiverForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!receiverMeta) return;

    rxError.textContent = "";
    rxSuccess.hidden = true;
    const keyToUse = receiverKeyFromUrl || rxInputKey.value.trim();

    btnRxDownload.disabled = true;
    btnRxDownload.textContent = "Descifrando...";

    try {
      const { fileName, destroyed } = await ejecutarDescargaDesdeServidor({
        codigo: receiverMeta.codigo,
        password: rxInputPassword.value,
        keyB64Url: keyToUse,
        nombreFallback: receiverMeta.nombre,
        tipoFallback: receiverMeta.tipo
      });

      rxSuccess.textContent = destroyed
        ? `Archivo "${fileName}" descifrado y descargado. El enlace alcanzó su límite y fue destruido del servidor.`
        : `Archivo "${fileName}" descifrado y descargado correctamente.`;
      rxSuccess.hidden = false;

      if (destroyed) {
        receiverForm.hidden = true;
        rxUnavailable.textContent = "Enlace agotado: el archivo cifrado fue eliminado permanentemente de la nube.";
        rxUnavailable.hidden = false;
      } else {
        await abrirVistaReceptor(receiverMeta.codigo, keyToUse);
        rxSuccess.hidden = false;
      }
    } catch (err) {
      rxError.textContent = err.message;
    } finally {
      btnRxDownload.disabled = false;
      btnRxDownload.textContent = "Descifrar y descargar";
    }
  });
}

function asignarArchivo(file) {
  uploadError.textContent = "";
  if (file.size > MAX_FILE_BYTES) {
    uploadError.textContent = `Archivo demasiado grande (${formatBytes(file.size)}). El máximo es 4 MB.`;
    quitarArchivo();
    return;
  }
  archivoSeleccionado = file;
  selectedFileName.textContent = file.name;
  selectedFileSize.textContent = formatBytes(file.size);
  dropzoneContent.hidden = true;
  fileSelectedBox.hidden = false;
}

function quitarArchivo() {
  archivoSeleccionado = null;
  fileInput.value = "";
  dropzoneContent.hidden = false;
  fileSelectedBox.hidden = true;
}

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

// ============================================================
// 5. OPERACIONES CRUD CONTRA EL BACKEND EN LA NUBE (/api/*)
// ============================================================
async function cargarTransferencias() {
  transfersTableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 1.75rem; color: #6b7280;">Cargando transferencias...</td></tr>`;
  try {
    const resp = await fetch("/api/transfers");
    const json = await resp.json();
    if (!resp.ok || json.status !== "success") {
      throw new Error(json.mensaje || "No se pudo consultar la base de datos.");
    }
    transferencias = json.data || [];
    renderTabla(filterInput.value.trim().toLowerCase());
  } catch (err) {
    transfersTableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 1.75rem; color: #f87171;">${escapeHtml(err.message)}</td></tr>`;
  }
}

async function cifrarYSubir() {
  btnEncryptAndSend.disabled = true;
  btnEncryptAndSend.textContent = "Cifrando AES-256...";
  uploadError.textContent = "";

  try {
    // 1. Cifrado real en memoria del cliente (Zero-Knowledge)
    const { payload, keyB64Url } = await cifrarArchivoAESGCM(archivoSeleccionado);

    btnEncryptAndSend.textContent = "Subiendo cifrado...";

    // 2. Envío de metadatos en header Base64 + bytes cifrados al backend
    const metaPayload = {
      nombre: archivoSeleccionado.name,
      tipo: archivoSeleccionado.type || "application/octet-stream",
      tamano: archivoSeleccionado.size,
      descargas_max: parseInt(selectDownloads.value, 10),
      duracion: selectExpiration.value,
      password: inputPassword.value
    };

    const resp = await fetch("/api/transfers", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-DropLink-Meta": utf8ToBase64(JSON.stringify(metaPayload))
      },
      body: payload
    });

    const json = await resp.json();
    if (!resp.ok || json.status !== "success") {
      throw new Error(json.mensaje || `Error al subir (HTTP ${resp.status})`);
    }

    const creada = json.data;
    // Guardar la llave AES únicamente en este navegador para poder copiar el link completo
    guardarLlaveLocal(creada.codigo, keyB64Url);

    const linkSeguro = construirEnlaceSeguro(creada.codigo, keyB64Url);
    generatedLinkInput.value = linkSeguro;
    resultCard.hidden = false;

    inputPassword.value = "";
    quitarArchivo();
    await cargarTransferencias();
  } catch (err) {
    uploadError.textContent = err.message;
  } finally {
    btnEncryptAndSend.disabled = false;
    btnEncryptAndSend.textContent = "Cifrar y crear enlace";
  }
}

function renderTabla(filtro = "") {
  transfersTableBody.innerHTML = "";

  const filtrados = transferencias.filter((t) => {
    if (!filtro) return true;
    return (
      t.codigo.toLowerCase().includes(filtro) ||
      t.nombre.toLowerCase().includes(filtro) ||
      t.estado.toLowerCase().includes(filtro)
    );
  });

  if (filtrados.length === 0) {
    transfersTableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 2rem; color: #6b7280;">No hay transferencias registradas. Sube un archivo para generar un enlace cifrado.</td></tr>`;
    return;
  }

  filtrados.forEach((item) => {
    const restantes = Math.max(0, item.descargas_max - item.descargas_hechas);
    const tr = document.createElement("tr");
    const lockTag = item.requiere_password ? ' <span class="lock-tag" title="Protegido con contraseña">[clave]</span>' : "";

    tr.innerHTML = `
      <td><code class="clickable-code" onclick="copiarCodigoTransferencia('${item.codigo}', this)" title="Clic para copiar código">${item.codigo}</code></td>
      <td><strong>${escapeHtml(item.nombre)}</strong>${lockTag}</td>
      <td>${formatBytes(item.tamano)}</td>
      <td>${restantes} / ${item.descargas_max}</td>
      <td><small>${escapeHtml((item.expira || "").substring(5, 16))}</small></td>
      <td><span class="pill-status ${item.estado}">${item.estado.toUpperCase()}</span></td>
      <td>
        <div class="table-actions">
          ${item.estado === "activo" ? `
            <button class="btn-action-copy" onclick="copiarEnlaceTransferencia('${item.codigo}', this)" title="Copiar enlace completo">Copiar link</button>
            <button class="btn-action-test" onclick="abrirModalDescarga('${item.codigo}')">Descargar</button>
            <button class="btn-action-revoke" onclick="revocarTransferencia('${item.codigo}')">Revocar</button>
          ` : `
            <span style="color:#6b7280; font-size:0.75rem;">Destruido</span>
          `}
        </div>
      </td>
    `;
    transfersTableBody.appendChild(tr);
  });
}

window.copiarEnlaceTransferencia = function (codigo, btnElement) {
  const key = obtenerLlaveLocal(codigo);
  const link = construirEnlaceSeguro(codigo, key);
  copiarTextoConFeedback(link, () => mostrarFeedbackElemento(btnElement, "Copiado"));
};

window.copiarCodigoTransferencia = function (codigo, codeElement) {
  copiarTextoConFeedback(codigo, () => mostrarFeedbackElemento(codeElement, "Copiado"));
};

function copiarTextoConFeedback(texto, onSuccess) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(texto).then(onSuccess).catch(() => fallbackCopiarTexto(texto, onSuccess));
  } else {
    fallbackCopiarTexto(texto, onSuccess);
  }
}

function mostrarFeedbackElemento(el, textoTemp) {
  const textoOriginal = el.textContent;
  el.textContent = textoTemp;
  el.classList.add("copied");
  setTimeout(() => {
    el.textContent = textoOriginal;
    el.classList.remove("copied");
  }, 1500);
}

function fallbackCopiarTexto(texto, onSuccess) {
  const input = document.createElement("input");
  input.value = texto;
  document.body.appendChild(input);
  input.select();
  try {
    document.execCommand("copy");
    if (onSuccess) onSuccess();
  } catch (_) {
    prompt("Copia este enlace:", texto);
  }
  document.body.removeChild(input);
}

window.abrirModalDescarga = function (codigo) {
  const item = transferencias.find((t) => t.codigo === codigo);
  if (!item || item.estado !== "activo") return;

  currentModalItem = item;
  modalFileName.textContent = item.nombre;
  modalFileMeta.textContent = `Cifrado AES-GCM 256 • Tamaño: ${formatBytes(item.tamano)}`;
  modalInputPassword.value = "";
  modalInputKey.value = "";
  modalError.textContent = "";

  modalPasswordGroup.hidden = !item.requiere_password;
  const localKey = obtenerLlaveLocal(codigo);
  modalKeyGroup.hidden = Boolean(localKey);

  downloadModal.hidden = false;
};

function cerrarModal() {
  downloadModal.hidden = true;
  currentModalItem = null;
}

async function confirmarDescargaModal() {
  if (!currentModalItem) return;

  modalError.textContent = "";
  const localKey = obtenerLlaveLocal(currentModalItem.codigo);
  const keyToUse = localKey || modalInputKey.value.trim();

  btnConfirmDownload.disabled = true;
  btnConfirmDownload.textContent = "Descifrando...";

  try {
    await ejecutarDescargaDesdeServidor({
      codigo: currentModalItem.codigo,
      password: modalInputPassword.value,
      keyB64Url: keyToUse,
      nombreFallback: currentModalItem.nombre,
      tipoFallback: currentModalItem.tipo
    });

    cerrarModal();
    await cargarTransferencias();
  } catch (err) {
    modalError.textContent = err.message;
  } finally {
    btnConfirmDownload.disabled = false;
    btnConfirmDownload.textContent = "Descargar";
  }
}

window.revocarTransferencia = async function (codigo) {
  if (!confirm("¿Revocar y destruir permanentemente este archivo cifrado de la nube?")) {
    return;
  }

  try {
    const resp = await fetch("/api/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ codigo })
    });
    const json = await resp.json();
    if (!resp.ok || json.status !== "success") {
      throw new Error(json.mensaje || "No se pudo revocar la transferencia.");
    }
    eliminarLlaveLocal(codigo);
    await cargarTransferencias();
  } catch (err) {
    alert(err.message);
  }
};

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}
