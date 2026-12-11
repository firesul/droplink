import { get } from "@vercel/blob";
import {
  isValidCode,
  verifyPassword,
  payloadPathname,
  readMeta,
  writeMeta,
  deletePayloadSafely,
  enforceExpiration,
  readJsonBody
} from "./_store.js";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ status: "error", mensaje: "Método no permitido." });
  }

  try {
    const body = await readJsonBody(req);
    const codigo = String(body.codigo || "").trim();
    const password = typeof body.password === "string" ? body.password : "";

    if (!isValidCode(codigo)) {
      return res.status(400).json({ status: "error", mensaje: "Código de transferencia inválido." });
    }

    const meta = await enforceExpiration(await readMeta(codigo));
    if (!meta) {
      return res.status(404).json({ status: "error", mensaje: "Transferencia no encontrada." });
    }

    if (meta.estado !== "activo" || meta.descargas_hechas >= meta.descargas_max) {
      return res.status(410).json({
        status: "error",
        mensaje: `Este enlace ya no está disponible (estado: ${meta.estado}).`
      });
    }

    if (meta.password_hash) {
      if (!verifyPassword(password, meta.password_salt, meta.password_hash)) {
        return res.status(401).json({ status: "error", mensaje: "Contraseña de acceso incorrecta." });
      }
    }

    const blobResp = await get(meta.payload_url || payloadPathname(codigo), { access: "private" });
    if (!blobResp || blobResp.statusCode !== 200 || !blobResp.stream) {
      meta.estado = "agotado";
      meta.payload_url = null;
      await writeMeta(meta);
      return res.status(410).json({ status: "error", mensaje: "El archivo cifrado ya fue destruido." });
    }

    const encryptedArrayBuf = await new Response(blobResp.stream).arrayBuffer();
    const encryptedBuffer = Buffer.from(encryptedArrayBuf);

    // Actualizar contador y destruir físicamente el payload si se alcanzó el límite
    meta.descargas_hechas += 1;
    let destroyed = false;
    if (meta.descargas_hechas >= meta.descargas_max) {
      meta.estado = "agotado";
      await deletePayloadSafely(meta);
      destroyed = true;
    }
    await writeMeta(meta);

    const remaining = Math.max(0, meta.descargas_max - meta.descargas_hechas);
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("X-DropLink-Filename", encodeURIComponent(meta.nombre));
    res.setHeader("X-DropLink-Mime", meta.tipo || "application/octet-stream");
    res.setHeader("X-DropLink-Destroyed", String(destroyed));
    res.setHeader("X-DropLink-Remaining", String(remaining));
    return res.status(200).send(encryptedBuffer);
  } catch (err) {
    return res.status(500).json({ status: "error", mensaje: "Error al procesar la descarga." });
  }
}
