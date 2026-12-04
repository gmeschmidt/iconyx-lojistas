// Painel de acessos. GET: lista as contas. POST: aplica as alterações do painel na hora.
//   { alteracoes: [ { id?, usuario, nome, ativo, clubes, v3d, novaSenha?, novo?, removido? } ] }
import { sql, exigirAdmin, contaId, normUser, verificadorSenha, publica, corpo, texto, responder, rota } from "../_lib.js";

function clubesValidos(v) { return v === "todos" ? "todos" : (Array.isArray(v) ? v.map(String).filter((x) => /^[a-z0-9-]{2,40}$/.test(x)) : []); }

async function listar() {
  const linhas = await sql`select * from contas order by (papel = 'admin') desc, nome`;
  return linhas.map(publica);
}

export default rota(async (req, res) => {
  const eu = await exigirAdmin(req, res);
  if (!eu) return;
  if (req.method === "GET") return responder(res, 200, { contas: await listar() });
  if (req.method !== "POST") return responder(res, 405, { erro: "Use GET ou POST." });
  const alt = Array.isArray(corpo(req).alteracoes) ? corpo(req).alteracoes : [];
  const erros = [];
  for (const a of alt) {
    const usuario = normUser(a.usuario), id = a.id || contaId(usuario);
    if (id === eu.id && (a.removido || a.ativo === false)) { erros.push("O admin não pode se desativar nem se remover."); continue; }
    if (a.removido) { await sql`delete from contas where id = ${id} and papel <> 'admin'`; continue; }
    const nome = texto(a.nome, 120), clubes = JSON.stringify(clubesValidos(a.clubes)), ativo = a.ativo !== false, v3d = !!a.v3d;
    if (a.novo) {
      if (!/^[a-z0-9._-]{3,}$/.test(usuario) || !nome || !a.novaSenha) { erros.push("Dados incompletos para " + (usuario || "conta nova") + "."); continue; }
      const [ja] = await sql`select 1 from contas where id = ${id}`;
      if (ja) { erros.push("Já existe o usuário " + usuario + "."); continue; }
      const senha = JSON.stringify(await verificadorSenha(usuario, String(a.novaSenha)));
      await sql`insert into contas (id, usuario, nome, papel, ativo, clubes, v3d, senha)
        values (${id}, ${usuario}, ${nome}, 'lojista', ${ativo}, ${clubes}::jsonb, ${v3d}, ${senha}::jsonb)`;
      continue;
    }
    const [c] = await sql`select * from contas where id = ${id}`;
    if (!c) { erros.push("Conta não encontrada: " + usuario + "."); continue; }
    if (c.papel === "admin") { // do admin, só a senha pode mudar por aqui
      if (a.novaSenha) await sql`update contas set senha = ${JSON.stringify(await verificadorSenha(c.usuario, String(a.novaSenha)))}::jsonb, atualizado = now() where id = ${id}`;
      continue;
    }
    await sql`update contas set nome = ${nome || c.nome}, ativo = ${ativo}, clubes = ${clubes}::jsonb, v3d = ${v3d}, atualizado = now() where id = ${id}`;
    if (a.novaSenha) {
      await sql`update contas set senha = ${JSON.stringify(await verificadorSenha(c.usuario, String(a.novaSenha)))}::jsonb where id = ${id}`;
      await sql`delete from sessoes where conta = ${id}`; // senha nova encerra as sessões abertas
    }
    if (!ativo) await sql`delete from sessoes where conta = ${id}`;
  }
  responder(res, erros.length ? 207 : 200, { ok: !erros.length, erros, contas: await listar() });
});
