import { get, BlobNotFoundError, BlobPreconditionFailedError } from "@vercel/blob";
import {
  HttpError,
  MAX_PASSWORD_LENGTH,
  applySecurityHeaders,
  normalizeCode,
  isValidCode,
  sanitizeFilename,
  sanitizeMimeType,
  verifyPassword,
  payloadPathname,
  readMetaWithEtag,
  writeMeta,
  deletePayloadSafely,
  enforceExpiration,
  readJsonBody
} from "./_store.js";

const MAX_CONFLICT_RETRIES = 3;

export default async function handler(req, res) {
  applySecurityHeaders(res);

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ status: "error", mensaje: "Método no permitido." });
  }

  try {
    const body = await readJsonBody(req);
    const codigo = normalizeCode(body.codigo);

    if (!isValidCode(codigo)) {
      return res.status(400).json({ status: "error", mensaje: "Código de transferencia inválido." });
    }

    if (body.password !== undefined && body.password !== null && typeof body.password !== "string") {
      return res.status(400).json({ status: "error", mensaje: "Formato de contraseña inválido." });
    }
    const password = typeof body.password === "string" ? body.password : "";

    let encryptedBuffer = null;
    let committedMeta = null;
    let destroyed = false;

    for (let attempt = 0; attempt < MAX_CONFLICT_RETRIES; attempt++) {
      const entry = await readMetaWithEtag(codigo);
      if (!entry) {
        return res.status(404).json({ status: "error", mensaje: "Transferencia no encontrada." });
      }

      const meta = await enforceExpiration(entry.meta, entry.etag);
      if (meta.estado !== "activo" || meta.descargas_hechas >= meta.descargas_max) {
        return res.status(410).json({
          status: "error",
          mensaje: `Este enlace ya no está disponible (estado: ${meta.estado}).`
        });
      }

      if (meta.password_hash) {
        if (
          password.length === 0 ||
          password.length > MAX_PASSWORD_LENGTH ||
          !verifyPassword(password, meta.password_salt, meta.password_hash)
        ) {
          return res.status(401).json({ status: "error", mensaje: "Contraseña de acceso incorrecta." });
        }
      }

      if (!encryptedBuffer) {
        let blobResp = null;
        try {
          blobResp = await get(meta.payload_url || payloadPathname(codigo), {
            access: "private",
            useCache: false
          });
        } catch (err) {
          if (err instanceof BlobNotFoundError) {
            blobResp = null;
          } else {
            throw err;
          }
        }

        if (!blobResp || blobResp.statusCode !== 200 || !blobResp.stream) {
          const oldUrl = meta.payload_url;
          meta.estado = "agotado";
          meta.payload_url = null;
          try {
            await writeMeta(meta, entry.etag);
          } catch (_) {}
          await deletePayloadSafely(codigo, oldUrl);
          return res.status(410).json({ status: "error", mensaje: "El archivo cifrado ya fue destruido." });
        }

        const encryptedArrayBuf = await new Response(blobResp.stream).arrayBuffer();
        encryptedBuffer = Buffer.from(encryptedArrayBuf);
      }

      const oldPayloadUrl = meta.payload_url;
      meta.descargas_hechas = Number(meta.descargas_hechas) + 1;
      destroyed = meta.descargas_hechas >= Number(meta.descargas_max);
      if (destroyed) {
        meta.estado = "agotado";
        meta.payload_url = null;
      }

      try {
        await writeMeta(meta, entry.etag);
        committedMeta = meta;
        if (destroyed) {
          await deletePayloadSafely(codigo, oldPayloadUrl);
        }
        break;
      } catch (err) {
        if (err instanceof BlobPreconditionFailedError && attempt + 1 < MAX_CONFLICT_RETRIES) {
          continue;
        }
        if (err instanceof BlobPreconditionFailedError) {
          return res.status(409).json({
            status: "error",
            mensaje: "Conflicto de descarga concurrente. Intenta nuevamente."
          });
        }
        throw err;
      }
    }

    const remaining = Math.max(0, committedMeta.descargas_max - committedMeta.descargas_hechas);
    const safeName = sanitizeFilename(committedMeta.nombre) || "archivo.bin";
    const safeMime = sanitizeMimeType(committedMeta.tipo);

    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", String(encryptedBuffer.length));
    res.setHeader("Content-Disposition", 'attachment; filename="payload.bin"');
    res.setHeader("X-DropLink-Filename", encodeURIComponent(safeName));
    res.setHeader("X-DropLink-Mime", safeMime);
    res.setHeader("X-DropLink-Destroyed", String(destroyed));
    res.setHeader("X-DropLink-Remaining", String(remaining));
    return res.status(200).send(encryptedBuffer);
  } catch (err) {
    if (err instanceof HttpError) {
      return res.status(err.statusCode).json({ status: "error", mensaje: err.message });
    }
    return res.status(500).json({ status: "error", mensaje: "Error al procesar la descarga." });
  }
}
