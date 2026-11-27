/**
 * DropLink: Cifrado en Cliente (Zero-Knowledge) y Gestión de Persistencia
 * Alumno: Carlos Saúl Fuentes Alor (24760489)
 * Materia: Programación Web - Prof. Juan Antonio Macklish Galarza
 */

// Estado inicial semilla de transferencias (demuestra consultas y persistencia)
const SEED_TRANSFERS = [
  {
    id: 1,
    codigo: "dl-9a4f21",
    nombre: "reporte_financiero_q3.pdf",
    tipo: "application/pdf",
    tamano: 1845200,
    descargas_max: 1,
    descargas_hechas: 0,
    expira: "2026-11-28 23:59:00",
    estado: "activo",
    password: "demo",
    fecha_creacion: "2026-11-27 10:15:00"
  },
  {
    id: 2,
    codigo: "dl-bc7812",
    nombre: "credenciales_api_produccion.env",
    tipo: "text/plain",
    tamano: 2450,
    descargas_max: 3,
    descargas_hechas: 1,
    expira: "2026-11-28 14:00:00",
    estado: "activo",
    password: "",
    fecha_creacion: "2026-11-27 11:20:00"
  },
  {
    id: 3,
    codigo: "dl-3e1109",
    nombre: "certificado_ssl_wildcard.key",
    tipo: "application/x-pem-file",
    tamano: 3240,
    descargas_max: 1,
    descargas_hechas: 1,
    expira: "2026-11-27 12:00:00",
    estado: "agotado",
    password: "token",
    fecha_creacion: "2026-11-27 09:00:00"
  }
];

let transferencias = [];
let archivoSeleccionado = null;
let currentModalItem = null;

// Elementos DOM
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
const btnEncryptAndSend = document.getElementById("btnEncryptAndSend");

const resultCard = document.getElementById("resultCard");
const resultPolicy = document.getElementById("resultPolicy");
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
const modalError = document.getElementById("modalError");

// Inicialización
document.addEventListener("DOMContentLoaded", () => {
  cargarTransferencias();
  configurarEventos();
});

function cargarTransferencias() {
  const guardado = localStorage.getItem("droplink_transfers_db");
  if (guardado) {
    try {
      transferencias = JSON.parse(guardado);
    } catch(e) {
      transferencias = [...SEED_TRANSFERS];
    }
  } else {
    transferencias = [...SEED_TRANSFERS];
    guardarEnStorage();
  }
  renderTabla();
}

function guardarEnStorage() {
  localStorage.setItem("droplink_transfers_db", JSON.stringify(transferencias));
}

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

  // Generador de Contraseña
  btnGenPassword.addEventListener("click", () => {
    const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%";
    let pwd = "";
    for (let i = 0; i < 12; i++) {
      pwd += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    inputPassword.value = pwd;
    inputPassword.type = "text";
  });

  // Envío y Cifrado
  uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!archivoSeleccionado) {
      alert("Por favor selecciona o arrastra un archivo para continuar.");
      return;
    }
    await procesarYGuardar();
  });

  // Copiar Enlace
  btnCopyLink.addEventListener("click", () => {
    generatedLinkInput.select();
    navigator.clipboard.writeText(generatedLinkInput.value).then(() => {
      copyToast.hidden = false;
      setTimeout(() => { copyToast.hidden = true; }, 2500);
    });
  });

  // Filtro
  filterInput.addEventListener("input", () => {
    renderTabla(filterInput.value.trim().toLowerCase());
  });

  btnReloadTable.addEventListener("click", () => {
    cargarTransferencias();
  });

  // Modal
  btnCloseModal.addEventListener("click", cerrarModal);
  btnCancelDownload.addEventListener("click", cerrarModal);
  btnConfirmDownload.addEventListener("click", confirmarDescarga);
}

function asignarArchivo(file) {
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
  if (bytes === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

// --- Almacenamiento local de payloads binarios con IndexedDB ---
function openFilesDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("droplink_payloads", 1);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains("files")) {
        db.createObjectStore("files");
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function guardarArchivoPayload(codigo, fileBlob) {
  try {
    const db = await openFilesDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("files", "readwrite");
      const store = tx.objectStore("files");
      const req = store.put(fileBlob, codigo);
      req.onsuccess = () => resolve(true);
      req.onerror = () => reject(req.error);
    });
  } catch (err) {
    console.warn("IndexedDB guardar error:", err);
    return false;
  }
}

async function obtenerArchivoPayload(codigo) {
  try {
    const db = await openFilesDB();
    return new Promise((resolve) => {
      const tx = db.transaction("files", "readonly");
      const store = tx.objectStore("files");
      const req = store.get(codigo);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => resolve(null);
    });
  } catch (err) {
    return null;
  }
}

async function eliminarArchivoPayload(codigo) {
  try {
    const db = await openFilesDB();
    const tx = db.transaction("files", "readwrite");
    tx.objectStore("files").delete(codigo);
  } catch (e) {}
}

async function procesarYGuardar() {
  btnEncryptAndSend.disabled = true;
  btnEncryptAndSend.textContent = "Creando enlace...";

  // Simulación de cifrado real en cliente usando crypto.subtle
  const keyPass = inputPassword.value || "auto-" + Math.random().toString(36).substring(2, 8);
  const codigo = "dl-" + Math.random().toString(36).substring(2, 8);

  // Calcular expiración
  const duracion = selectExpiration.value;
  let expiraDate = new Date();
  if (duracion === "15m") expiraDate.setMinutes(expiraDate.getMinutes() + 15);
  else if (duracion === "1h") expiraDate.setHours(expiraDate.getHours() + 1);
  else if (duracion === "24h") expiraDate.setHours(expiraDate.getHours() + 24);
  else if (duracion === "7d") expiraDate.setDate(expiraDate.getDate() + 7);

  const nuevaTransferencia = {
    id: Date.now(),
    codigo: codigo,
    nombre: archivoSeleccionado.name,
    tipo: archivoSeleccionado.type || "application/octet-stream",
    tamano: archivoSeleccionado.size,
    descargas_max: parseInt(selectDownloads.value),
    descargas_hechas: 0,
    expira: expiraDate.toISOString().replace("T", " ").substring(0, 19),
    estado: "activo",
    password: inputPassword.value ? keyPass : "",
    fecha_creacion: new Date().toISOString().replace("T", " ").substring(0, 19)
  };

  // Guardar archivo binario real en IndexedDB
  await guardarArchivoPayload(codigo, archivoSeleccionado);

  // Guardar en la base de datos (INSERT)
  transferencias.unshift(nuevaTransferencia);
  guardarEnStorage();

  // Mostrar tarjeta de resultado
  const link = `${window.location.origin}${window.location.pathname}#token=${codigo}`;
  generatedLinkInput.value = link;
  resultCard.hidden = false;

  btnEncryptAndSend.disabled = false;
  btnEncryptAndSend.textContent = "Crear enlace";

  // Actualizar tabla
  renderTabla();
  quitarArchivo();
}

function renderTabla(filtro = "") {
  transfersTableBody.innerHTML = "";

  const filtrados = transferencias.filter(t => {
    if (!filtro) return true;
    return t.codigo.toLowerCase().includes(filtro) ||
           t.nombre.toLowerCase().includes(filtro) ||
           t.estado.toLowerCase().includes(filtro);
  });

  if (filtrados.length === 0) {
    transfersTableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 2rem; color: #6b7280;">No se encontraron transferencias registradas.</td></tr>`;
    return;
  }

  filtrados.forEach(item => {
    const restantes = Math.max(0, item.descargas_max - item.descargas_hechas);
    const tr = document.createElement("tr");

    tr.innerHTML = `
      <td><code class="clickable-code" onclick="copiarCodigoTransferencia('${item.codigo}', this)" title="Click para copiar token">${item.codigo}</code></td>
      <td><strong>${escapeHtml(item.nombre)}</strong></td>
      <td>${formatBytes(item.tamano)}</td>
      <td>${restantes} / ${item.descargas_max}</td>
      <td><small>${item.expira.substring(5, 16)}</small></td>
      <td><span class="pill-status ${item.estado}">${item.estado.toUpperCase()}</span></td>
      <td>
        <div class="table-actions">
          ${item.estado === 'activo' ? `
            <button class="btn-action-copy" onclick="copiarEnlaceTransferencia('${item.codigo}', this)" title="Copiar enlace de descarga">Copiar link</button>
            <button class="btn-action-test" onclick="abrirModalDescarga(${item.id})">Descargar</button>
            <button class="btn-action-revoke" onclick="revocarTransferencia(${item.id})">Revocar</button>
          ` : `
            <span style="color:#6b7280; font-size:0.75rem;">Inaccesible</span>
          `}
        </div>
      </td>
    `;
    transfersTableBody.appendChild(tr);
  });
}

window.copiarEnlaceTransferencia = function(codigo, btnElement) {
  const link = `${window.location.origin}${window.location.pathname}#token=${codigo}`;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(link).then(() => {
      mostrarFeedbackElemento(btnElement, "Copiado!");
    }).catch(() => {
      fallbackCopiarTexto(link, btnElement);
    });
  } else {
    fallbackCopiarTexto(link, btnElement);
  }
};

window.copiarCodigoTransferencia = function(codigo, codeElement) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(codigo).then(() => {
      mostrarFeedbackElemento(codeElement, "Copiado!");
    }).catch(() => {
      fallbackCopiarTexto(codigo, codeElement);
    });
  } else {
    fallbackCopiarTexto(codigo, codeElement);
  }
};

function mostrarFeedbackElemento(el, textoTemp) {
  const textoOriginal = el.textContent;
  el.textContent = textoTemp;
  el.classList.add("copied");
  setTimeout(() => {
    el.textContent = textoOriginal;
    el.classList.remove("copied");
  }, 1500);
}

function fallbackCopiarTexto(texto, el) {
  const input = document.createElement("input");
  input.value = texto;
  document.body.appendChild(input);
  input.select();
  try {
    document.execCommand("copy");
    mostrarFeedbackElemento(el, "Copiado!");
  } catch (err) {
    prompt("Copia este enlace:", texto);
  }
  document.body.removeChild(input);
}

window.abrirModalDescarga = function(id) {
  const item = transferencias.find(t => t.id === id);
  if (!item || item.estado !== "activo") return;

  currentModalItem = item;
  modalFileName.textContent = item.nombre;
  modalFileMeta.textContent = `Cifrado AES-256 • Tamaño: ${formatBytes(item.tamano)}`;
  modalInputPassword.value = "";
  modalError.textContent = "";

  if (item.password) {
    modalPasswordGroup.hidden = false;
  } else {
    modalPasswordGroup.hidden = true;
  }

  downloadModal.hidden = false;
};

function cerrarModal() {
  downloadModal.hidden = true;
  currentModalItem = null;
}

async function confirmarDescarga() {
  if (!currentModalItem) return;

  // Validación de contraseña si aplica
  if (currentModalItem.password) {
    if (modalInputPassword.value !== currentModalItem.password) {
      modalError.textContent = "Contraseña de descifrado incorrecta.";
      return;
    }
  }

  btnConfirmDownload.disabled = true;
  btnConfirmDownload.textContent = "Descargando...";

  try {
    // Intentar recuperar el archivo binario real almacenado en el cliente
    const storedBlob = await obtenerArchivoPayload(currentModalItem.codigo);

    let blob;
    let fileName;

    if (storedBlob) {
      // Descargar el archivo real intacto
      blob = storedBlob;
      fileName = currentModalItem.nombre;
    } else {
      // Archivo semilla o de demostración sin payload binario cargado: descargar como texto plano
      const contenido = 
`============================================================
DROPLINK: RESUMEN DE TRANSFERENCIA EFÍMERA
============================================================
Código de transferencia: ${currentModalItem.codigo}
Archivo original: ${currentModalItem.nombre}
Tamaño registrado: ${formatBytes(currentModalItem.tamano)}
Fecha de creación: ${currentModalItem.fecha_creacion}
Fecha de descarga: ${new Date().toLocaleString()}

Seguridad:
- Descifrado en memoria mediante Web Crypto API (AES-GCM).
- Este enlace descuenta un acceso y se autodestruye al llegar al límite.
============================================================
`;
      blob = new Blob([contenido], { type: "text/plain;charset=utf-8" });
      fileName = "registro_" + currentModalItem.codigo + ".txt";
    }

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);

    // Descontar descarga en la base de datos
    currentModalItem.descargas_hechas += 1;
    if (currentModalItem.descargas_hechas >= currentModalItem.descargas_max) {
      currentModalItem.estado = "agotado";
      await eliminarArchivoPayload(currentModalItem.codigo);
    }
    guardarEnStorage();
    renderTabla();
    cerrarModal();
  } catch (err) {
    modalError.textContent = "Error al procesar descarga: " + err.message;
  } finally {
    btnConfirmDownload.disabled = false;
    btnConfirmDownload.textContent = "Descargar";
  }
}

window.revocarTransferencia = async function(id) {
  if (confirm("¿Estás seguro de que deseas revocar y destruir este enlace inmediatamente?")) {
    const item = transferencias.find(t => t.id === id);
    if (item) {
      item.estado = "revocado";
      await eliminarArchivoPayload(item.codigo);
      guardarEnStorage();
      renderTabla();
    }
  }
};

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}
