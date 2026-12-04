// Novidades já vistas por cada lojista (vale em qualquer aparelho).
import { sql, autenticar, corpo, responder, rota } from "./_lib.js";

export default rota(async (req, res) => {
  const quem = await autenticar(req);
  if (!quem) return responder(res, 401, { erro: "Não autorizado." });
  if (req.method === "GET") {
    const linhas = await sql`select chave from vistos where usuario = ${quem.id}`;
    return responder(res, 200, { chaves: linhas.map((x) => x.chave) });
  }
  if (req.method === "POST") {
    const chaves = (Array.isArray(corpo(req).chaves) ? corpo(req).chaves : []).map(String).filter((c) => c && c.length <= 200).slice(0, 200);
    for (const c of chaves) await sql`insert into vistos (usuario, chave) values (${quem.id}, ${c}) on conflict do nothing`;
    return responder(res, 200, { ok: true, gravadas: chaves.length });
  }
  responder(res, 405, { erro: "Use GET ou POST." });
});
