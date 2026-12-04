// GET: confere a sessão salva no navegador (e devolve as chaves atualizadas). DELETE: encerra a sessão.
import { sql, autenticar, tokenDe, sha256, grantDe, publica, responder, rota } from "./_lib.js";

export default rota(async (req, res) => {
  if (req.method === "DELETE") {
    const t = tokenDe(req);
    if (t) await sql`delete from sessoes where hash = ${sha256(t)}`;
    return responder(res, 200, { ok: true });
  }
  if (req.method !== "GET") return responder(res, 405, { erro: "Use GET ou DELETE." });
  const c = await autenticar(req);
  if (!c) return responder(res, 401, { erro: "Sessão encerrada. Entre de novo com o seu usuário e a sua senha." });
  responder(res, 200, { conta: publica(c), grant: await grantDe(c) });
});
