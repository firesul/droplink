import crypto from "node:crypto";
import { put } from "@vercel/blob";
import {
  HttpError,
  MAX_FILE_BYTES,
  AES_GCM_OVERHEAD,
  MAX_ENCRYPTED_BYTES,
  MAX_PASSWORD_LENGTH,
  VALID_DURATIONS,
  applySecurityHeaders,
  normalizeCode,
  isValidCode,
  sanitizeFilename,
  sanitizeMimeType,
  decodeBase64MetaHeader,
  hashPassword,
  computeExpiration,
  formatSqlDate,
  payloadPathname,
  readMetaWithEtag,
  writeMeta,
  deletePayloadSafely,
  enforceExpiration,
  toPublicMeta,
  listAllMetas,
  readRawBody,
  getOrCreateOwnerHash,
  timingSafeEqualHex
} from "./_store.js";

export const config = {
  api: {
    bodyParser: false
  }
};

function parseStrictPositiveInt(value) {
  if (typeof value === "number") {
    return Number.isInteger(value) ? value : NaN;
  }
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    return Number(value.trim());
  }
  return NaN;
}

export default async function handler(req, res) {
  applySecurityHeaders(res);

  if (req.method === "GET") {
    try {
      const hasCodigoParam =
        req.query && Object.prototype.hasOwnProperty.call(req.query, "codigo");

      if (hasCodigoParam) {
        const rawCodigo = req.query.codigo;
        if (typeof rawCodigo !== "string") {
          return res.status(400).json({ status: "error", mensaje: "Código de transferencia inválido." });
        }
        const codigo = normalizeCode(rawCodigo);
        if (!isValidCode(codigo)) {
          return res.status(400).json({ status: "error", mensaje: "Código de transferencia inválido." });
        }
        const entry = await readMetaWithEtag(codigo);
        if (!entry) {
          return res.status(404).json({ status: "error", mensaje: "Transferencia no encontrada." });
        }
        const meta = await enforceExpiration(entry.meta, entry.etag);
        return res.status(200).json({ status: "success", data: toPublicMeta(meta) });
      }

      const ownerHash = getOrCreateOwnerHash(req, res);
      const metas = await listAllMetas();
      const ownMetas = metas.filter(
        (m) => m.owner_hash && timingSafeEqualHex(m.owner_hash, ownerHash)
      );
      return res.status(200).json({
        status: "success",
        data: ownMetas.map(toPublicMeta)
      });
    } catch (err) {
      if (err instanceof HttpError) {
        return res.status(err.statusCode).json({ status: "error", mensaje: err.message });
      }
      return res.status(500).json({ status: "error", mensaje: "Error al consultar transferencias." });
    }
  }

  if (req.method === "POST") {
    let uploadedPayloadUrl = null;
    let createdCodigo = null;

    try {
      const parsed = decodeBase64MetaHeader(req.headers["x-droplink-meta"]);

      const nombre = sanitizeFilename(parsed.nombre);
      if (!nombre) {
        return res.status(400).json({ status: "error", mensaje: "El nombre del archivo es obligatorio o inválido." });
      }

      const tipo = sanitizeMimeType(parsed.tipo, { rejectControlChars: true });
      const tamano = parseStrictPositiveInt(parsed.tamano);
      const descargasMax = parseStrictPositiveInt(parsed.descargas_max);

      if (!Number.isInteger(tamano) || tamano <= 0 || tamano > MAX_FILE_BYTES) {
        return res.status(400).json({ status: "error", mensaje: "Tamaño de archivo no válido (debe ser entre 1 byte y 4 MB)." });
      }
      if (!Number.isInteger(descargasMax) || descargasMax < 1 || descargasMax > 100) {
        return res.status(400).json({ status: "error", mensaje: "El límite de descargas debe estar entre 1 y 100." });
      }

      let duracion = "24h";
      if (parsed.duracion !== undefined && parsed.duracion !== null && parsed.duracion !== "") {
        if (typeof parsed.duracion !== "string" || !VALID_DURATIONS.has(parsed.duracion)) {
          return res.status(400).json({ status: "error", mensaje: "Duración de expiración inválida (permitidas: 15m, 1h, 24h, 7d)." });
        }
        duracion = parsed.duracion;
      }

      let password = "";
      if (parsed.password !== undefined && parsed.password !== null) {
        if (typeof parsed.password !== "string") {
          return res.status(400).json({ status: "error", mensaje: "Formato de contraseña inválido." });
        }
        if (parsed.password.length > MAX_PASSWORD_LENGTH) {
          return res.status(400).json({ status: "error", mensaje: `La contraseña excede el límite de ${MAX_PASSWORD_LENGTH} caracteres.` });
        }
        password = parsed.password;
      }

      const contentLength = Number(req.headers["content-length"]);
      if (Number.isFinite(contentLength) && contentLength > MAX_ENCRYPTED_BYTES) {
        return res.status(413).json({ status: "error", mensaje: "El archivo excede el límite máximo permitido (4 MB)." });
      }

      const encryptedBytes = await readRawBody(req, MAX_ENCRYPTED_BYTES);
      if (encryptedBytes.length <= AES_GCM_OVERHEAD) {
        return res.status(400).json({ status: "error", mensaje: "Payload cifrado vacío o corrupto." });
      }

      const codigo = "dl-" + crypto.randomBytes(6).toString("hex");
      createdCodigo = codigo;
      const now = new Date();
      const expiraDate = computeExpiration(duracion);

      let passwordSalt = null;
      let passwordHash = null;
      if (password.length > 0) {
        const hashed = hashPassword(password);
        passwordSalt = hashed.salt;
        passwordHash = hashed.hash;
      }

      const uploaded = await put(payloadPathname(codigo), encryptedBytes, {
        access: "private",
        allowOverwrite: false,
        addRandomSuffix: false,
        contentType: "application/octet-stream",
        cacheControlMaxAge: 60
      });
      uploadedPayloadUrl = uploaded.url;

      const ownerHash = getOrCreateOwnerHash(req, res);
      const meta = {
        codigo,
        owner_hash: ownerHash,
        nombre,
        tipo,
        tamano,
        descargas_max: descargasMax,
        descargas_hechas: 0,
        expira: formatSqlDate(expiraDate),
        expira_iso: expiraDate.toISOString(),
        estado: "activo",
        password_salt: passwordSalt,
        password_hash: passwordHash,
        payload_url: uploaded.url,
        fecha_creacion: formatSqlDate(now),
        fecha_creacion_iso: now.toISOString()
      };

      await writeMeta(meta);

      return res.status(201).json({
        status: "success",
        data: toPublicMeta(meta)
      });
    } catch (err) {
      if (uploadedPayloadUrl && createdCodigo) {
        await deletePayloadSafely(createdCodigo, uploadedPayloadUrl);
      }
      if (err instanceof HttpError) {
        return res.status(err.statusCode).json({ status: "error", mensaje: err.message });
      }
      return res.status(500).json({ status: "error", mensaje: "Error al guardar la transferencia." });
    }
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ status: "error", mensaje: "Método no permitido." });
}
