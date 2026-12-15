// Gera um link temporário para enviar um arquivo direto ao Vercel Blob (só admin).
// O arquivo não passa pela função (que tem limite de 4,5 MB): quem chamou faz o PUT no link devolvido.
//   POST { caminho: "videos/sao-paulo/mascote.mp4", tipo: "video/mp4", tamanho: 12345 }   (ou { caminho, apagar: true })
//   → { url: <link de envio> }  — o Blob é privado; para ver, use /api/midia
import { issueSignedToken, presignUrl, del } from "@vercel/blob";
import { exigirAdmin, corpo, responder, rota } from "../_lib.js";

const TIPOS = ["video/mp4", "video/webm", "image/webp", "image/png", "image/jpeg", "model/gltf-binary", "model/vnd.usdz+zip"];

export default rota(async (req, res) => {
  if (!(await exigirAdmin(req, res))) return;
  if (req.method !== "POST") return responder(res, 405, { erro: "Use POST." });
  const b = corpo(req), caminho = String(b.caminho || "");
  if (!/^[a-z0-9][a-z0-9/_.-]{2,200}$/.test(caminho) || caminho.includes("..")) return responder(res, 400, { erro: "Caminho inválido." });
  if (b.apagar) { await del(caminho); return responder(res, 200, { ok: true, apagado: caminho }); }
  if (!TIPOS.includes(b.tipo)) return responder(res, 400, { erro: "Tipo de arquivo não permitido." });
  const tamanho = Math.min(Number(b.tamanho) || 0, 500 * 1024 * 1024);
  const validUntil = Date.now() + 15 * 60 * 1000;
  const token = await issueSignedToken({ pathname: caminho, operations: ["put"], validUntil, allowedContentTypes: [b.tipo], maximumSizeInBytes: tamanho || undefined });
  const { presignedUrl } = await presignUrl(token, { operation: "put", pathname: caminho, access: "private", allowOverwrite: true, allowedContentTypes: [b.tipo], maximumSizeInBytes: tamanho || undefined, validUntil });
  responder(res, 200, { url: presignedUrl });
});
