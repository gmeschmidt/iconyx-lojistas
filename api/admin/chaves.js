// Chaves de conteúdo por clube (usadas pela ferramenta de linha de comando ao cifrar um clube novo).
//   POST { chaves: { _comum: { ref, k }, <clube>: { ref, k } } }  → acrescenta as que faltam (não troca as existentes)
import { sql, exigirAdmin, corpo, responder, rota } from "../_lib.js";

export default rota(async (req, res) => {
  if (!(await exigirAdmin(req, res))) return;
  if (req.method !== "POST") return responder(res, 405, { erro: "Use POST." });
  const ch = corpo(req).chaves || {};
  let n = 0;
  for (const [clube, v] of Object.entries(ch)) {
    if (!/^[a-z0-9_-]{2,40}$/.test(clube) || !v || !v.ref || !v.k) continue;
    await sql`insert into chaves (clube, ref, k) values (${clube}, ${String(v.ref)}, ${String(v.k)}) on conflict (clube) do nothing`;
    n++;
  }
  responder(res, 200, { ok: true, recebidas: n });
});
