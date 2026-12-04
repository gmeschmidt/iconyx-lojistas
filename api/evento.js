// Registro de uso: entradas no portal, clubes abertos e materiais usados.
import { sql, autenticar, corpo, texto, responder, rota } from "./_lib.js";

const TIPOS = new Set(["acesso", "clube", "material", "copia", "3d"]);

export default rota(async (req, res) => {
  if (req.method !== "POST") return responder(res, 405, { erro: "Use POST." });
  const quem = await autenticar(req);
  if (!quem) return responder(res, 401, { erro: "Não autorizado." });
  const b = corpo(req);
  if (!TIPOS.has(b.tipo)) return responder(res, 400, { erro: "Tipo de evento desconhecido." });
  await sql`insert into eventos (usuario, nome, tipo, clube, alvo) values (${quem.id}, ${quem.nome}, ${b.tipo}, ${texto(b.clube, 60)}, ${texto(b.alvo, 200)})`;
  responder(res, 200, { ok: true });
});
