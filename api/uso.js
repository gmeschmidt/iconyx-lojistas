// Relatório de uso para o admin: quem entrou, quando e quais materiais tiveram mais procura.
import { sql, autenticar, responder, rota } from "./_lib.js";

export default rota(async (req, res) => {
  const quem = await autenticar(req);
  if (!quem || quem.papel !== "admin") return responder(res, 401, { erro: "Não autorizado." });
  const dias = Math.min(365, Math.max(1, parseInt(req.query.dias, 10) || 30));
  const lojas = await sql`
    select a.id, a.nome,
      (select max(e.criado) from eventos e where e.usuario = a.id and e.tipo = 'acesso') as ultimo_acesso,
      (select count(*)::int from eventos e where e.usuario = a.id and e.tipo = 'acesso' and e.criado > now() - make_interval(days => ${dias})) as acessos,
      (select count(*)::int from eventos e where e.usuario = a.id and e.tipo <> 'acesso' and e.criado > now() - make_interval(days => ${dias})) as acoes
    from acessos_api a where a.papel <> 'admin' order by ultimo_acesso desc nulls last, a.nome`;
  const materiais = await sql`
    select e.clube, e.tipo, e.alvo, count(*)::int as vezes, count(distinct e.usuario)::int as lojas
    from eventos e join acessos_api a on a.id = e.usuario and a.papel <> 'admin'
    where e.tipo <> 'acesso' and e.criado > now() - make_interval(days => ${dias})
    group by 1, 2, 3 order by vezes desc limit 15`;
  const recentes = await sql`
    select e.nome, e.tipo, e.clube, e.alvo, e.criado
    from eventos e join acessos_api a on a.id = e.usuario and a.papel <> 'admin'
    order by e.criado desc limit 25`;
  responder(res, 200, { dias, lojas, materiais, recentes });
});
