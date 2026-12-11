import {
  HttpError,
  applySecurityHeaders,
  normalizeCode,
  isValidCode,
  readMetaWithEtag,
  writeMeta,
  deletePayloadSafely,
  enforceExpiration,
  toPublicMeta,
  readJsonBody,
  getExistingOwnerHash,
  timingSafeEqualHex
} from "./_store.js";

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

    const entry = await readMetaWithEtag(codigo);
    if (!entry) {
      return res.status(404).json({ status: "error", mensaje: "Transferencia no encontrada." });
    }

    const ownerHash = getExistingOwnerHash(req);
    if (!entry.meta.owner_hash || !ownerHash || !timingSafeEqualHex(entry.meta.owner_hash, ownerHash)) {
      return res.status(403).json({ status: "error", mensaje: "No tienes permiso para revocar esta transferencia." });
    }

    const meta = await enforceExpiration(entry.meta, entry.etag);

    if (meta.estado === "revocado") {
      await deletePayloadSafely(codigo, meta.payload_url);
      return res.status(200).json({
        status: "success",
        mensaje: "El enlace ya había sido revocado previamente.",
        data: toPublicMeta(meta)
      });
    }

    if (meta.estado !== "activo") {
      await deletePayloadSafely(codigo, meta.payload_url);
      return res.status(409).json({
        status: "error",
        mensaje: `Esta transferencia ya no está activa (estado: ${meta.estado}).`,
        data: toPublicMeta(meta)
      });
    }

    const oldPayloadUrl = meta.payload_url;
    meta.estado = "revocado";
    meta.payload_url = null;
    await writeMeta(meta);
    await deletePayloadSafely(codigo, oldPayloadUrl);

    return res.status(200).json({
      status: "success",
      mensaje: "Enlace revocado y archivo cifrado destruido permanentemente.",
      data: toPublicMeta(meta)
    });
  } catch (err) {
    if (err instanceof HttpError) {
      return res.status(err.statusCode).json({ status: "error", mensaje: err.message });
    }
    return res.status(500).json({ status: "error", mensaje: "Error al revocar la transferencia." });
  }
}
