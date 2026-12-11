import {
  isValidCode,
  readMeta,
  writeMeta,
  deletePayloadSafely,
  toPublicMeta,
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

    if (!isValidCode(codigo)) {
      return res.status(400).json({ status: "error", mensaje: "Código de transferencia inválido." });
    }

    const meta = await readMeta(codigo);
    if (!meta) {
      return res.status(404).json({ status: "error", mensaje: "Transferencia no encontrada." });
    }

    meta.estado = "revocado";
    await deletePayloadSafely(meta);
    await writeMeta(meta);

    return res.status(200).json({
      status: "success",
      mensaje: "Enlace revocado y archivo cifrado destruido permanentemente.",
      data: toPublicMeta(meta)
    });
  } catch (err) {
    return res.status(500).json({ status: "error", mensaje: "Error al revocar la transferencia." });
  }
}
