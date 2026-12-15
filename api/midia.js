// Link temporário para ver ou baixar um arquivo do Blob (o Blob é privado).
//   GET /api/midia?caminho=videos/sao-paulo/mascote.mp4[&baixar=1]  → { url }
// Só para quem está logado; arquivos em videos/<clube>/ exigem acesso àquele clube.
import { issueSignedToken, presignUrl } from "@vercel/blob";
import { autenticar, responder, rota } from "./_lib.js";

export default rota(async (req, res) => {
  const c = await autenticar(req);
  if (!c) return responder(res, 401, { erro: "Entre no portal para ver este material." });
  const caminho = String(req.query.caminho || "");
  if (!/^[a-z0-9][a-z0-9/_.-]{2,200}$/.test(caminho) || caminho.includes("..")) return responder(res, 400, { erro: "Caminho inválido." });
  const clube = (/^videos\/([a-z0-9-]+)\//.exec(caminho) || [])[1];
  const todos = c.papel === "admin" || c.clubes === "todos";
  if (clube && !todos && !(Array.isArray(c.clubes) && c.clubes.includes(clube))) return responder(res, 403, { erro: "Material de um clube que não está liberado para a sua loja." });
  const validUntil = Date.now() + 6 * 60 * 60 * 1000;
  const token = await issueSignedToken({ pathname: caminho, operations: ["get"], validUntil });
  const { presignedUrl } = await presignUrl(token, { operation: "get", pathname: caminho, access: "private", validUntil });
  let url = presignedUrl;
  if (req.query.baixar) url += (url.includes("?") ? "&" : "?") + "download=1";
  responder(res, 200, { url });
});
