// Verifica se o portal alcança o banco (não devolve dados nem a conexão).
import { neon } from "@neondatabase/serverless";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const nomes = Object.keys(process.env).filter((k) => /^(DATABASE|POSTGRES|PG|NEON|BLOB)/.test(k)).sort();
  const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
  if (!url) return res.status(500).json({ ok: false, erro: "sem variável de conexão", variaveis: nomes });
  try {
    const sql = neon(url);
    const [r] = await sql`select now() as agora, version() as versao`;
    res.json({ ok: true, agora: r.agora, banco: String(r.versao).split(" ").slice(0, 2).join(" "), variaveis: nomes });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message, variaveis: nomes });
  }
}
