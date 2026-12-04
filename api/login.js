// Login do portal: confere usuário e senha no servidor e abre uma sessão.
import { sql, contaId, normUser, conferirSenha, verificadorSenha, criarSessao, grantDe, publica, corpo, responder, rota } from "./_lib.js";

const ERRO = "Usuário ou senha incorretos. Confira e tente de novo.";

export default rota(async (req, res) => {
  if (req.method !== "POST") return responder(res, 405, { erro: "Use POST." });
  const b = corpo(req), usuario = normUser(b.usuario), senha = String(b.senha || "");
  if (!usuario || !senha) return responder(res, 400, { erro: ERRO });
  // Freio contra tentativas repetidas: 10 erros em 15 minutos bloqueiam o usuário por um tempo.
  const [{ n }] = await sql`select count(*)::int as n from tentativas where usuario = ${usuario} and criado > now() - interval '15 minutes'`;
  if (n >= 10) return responder(res, 429, { erro: "Muitas tentativas. Aguarde 15 minutos e tente de novo." });
  const [c] = await sql`select * from contas where id = ${contaId(usuario)}`;
  if (!c || !(await conferirSenha(usuario, senha, c.senha))) {
    await sql`insert into tentativas (usuario) values (${usuario})`;
    await sql`delete from tentativas where criado < now() - interval '1 day'`;
    return responder(res, 401, { erro: ERRO });
  }
  if (!c.ativo) return responder(res, 403, { erro: "Este acesso está desativado. Fale com o seu contato comercial na ICONYX." });
  if (c.senha.tipo !== "pbkdf2") await sql`update contas set senha = ${JSON.stringify(await verificadorSenha(usuario, senha))}::jsonb where id = ${c.id}`;
  await sql`delete from tentativas where usuario = ${usuario}`;
  const token = await criarSessao(c.id);
  responder(res, 200, { token, conta: publica(c), grant: await grantDe(c) });
});
