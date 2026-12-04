// Migração única: traz as contas e as chaves do arquivo de acessos (formato antigo) para o banco.
// Autenticação: token de API do admin da etapa anterior. Só roda com a tabela de contas vazia.
import { sql, autenticarLegado, corpo, responder, rota } from "../_lib.js";

export default rota(async (req, res) => {
  if (req.method !== "POST") return responder(res, 405, { erro: "Use POST." });
  const quem = await autenticarLegado(req);
  if (!quem || quem.papel !== "admin") return responder(res, 401, { erro: "Não autorizado." });
  const [{ n }] = await sql`select count(*)::int as n from contas`;
  if (n > 0) return responder(res, 409, { erro: "As contas já foram migradas." });
  const b = corpo(req), contas = Array.isArray(b.contas) ? b.contas : [], chaves = b.chaves || {};
  for (const [clube, v] of Object.entries(chaves)) await sql`insert into chaves (clube, ref, k) values (${clube}, ${v.ref}, ${v.k}) on conflict (clube) do nothing`;
  for (const c of contas) {
    await sql`insert into contas (id, usuario, nome, papel, ativo, clubes, v3d, senha)
      values (${c.id}, ${c.usuario}, ${c.nome}, ${c.papel === "admin" ? "admin" : "lojista"}, ${c.ativo !== false}, ${JSON.stringify(c.clubes || "todos")}::jsonb, ${!!c.v3d}, ${JSON.stringify(c.senha)}::jsonb)`;
  }
  responder(res, 200, { ok: true, contas: contas.length, chaves: Object.keys(chaves).length });
});
