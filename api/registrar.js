// Cadastra (ou atualiza) os tokens de API dos acessos. Só o admin pode chamar.
// Exceção: enquanto não existe nenhum admin cadastrado, o próprio admin se cadastra,
// provando que conhece o token (o hash enviado precisa bater com o token do cabeçalho).
import { sql, schema, autenticar, credenciais, hashToken, corpo, texto, responder, rota } from "./_lib.js";

export default rota(async (req, res) => {
  if (req.method !== "POST") return responder(res, 405, { erro: "Use POST." });
  await schema();
  const b = corpo(req), lista = Array.isArray(b.acessos) ? b.acessos : [], remover = Array.isArray(b.remover) ? b.remover : [];
  let quem = await autenticar(req);
  if (!quem) {
    const [{ n }] = await sql`select count(*)::int as n from acessos_api where papel = 'admin'`;
    const c = credenciais(req), eu = c && lista.find((x) => x.id === c.id && x.papel === "admin" && x.hash === hashToken(c.token));
    if (n > 0 || !eu) return responder(res, 401, { erro: "Não autorizado." });
    quem = { papel: "admin" };
  }
  if (quem.papel !== "admin") return responder(res, 403, { erro: "Só o admin pode cadastrar acessos." });
  let n = 0;
  for (const x of lista) {
    if (!/^[0-9a-f]{64}$/.test(x.id || "") || !/^[0-9a-f]{64}$/.test(x.hash || "")) continue;
    const papel = x.papel === "admin" ? "admin" : "lojista";
    await sql`insert into acessos_api (id, hash, papel, nome) values (${x.id}, ${x.hash}, ${papel}, ${texto(x.nome, 120)})
      on conflict (id) do update set hash = excluded.hash, papel = excluded.papel, nome = excluded.nome, atualizado = now()`;
    n++;
  }
  for (const id of remover) if (/^[0-9a-f]{64}$/.test(id)) await sql`delete from acessos_api where id = ${id}`;
  responder(res, 200, { ok: true, cadastrados: n, removidos: remover.length });
});
