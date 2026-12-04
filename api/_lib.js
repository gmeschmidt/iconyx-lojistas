// Base comum das funções do portal: conexão com o banco (Neon/Postgres), tabelas e autenticação.
//
// Autenticação: cada acesso tem um token de API guardado dentro do seu "grant" cifrado
// (só quem entra com usuário e senha consegue lê-lo). O banco guarda apenas o hash do token.
// O navegador envia:  Authorization: Bearer <id do acesso>.<token>
import { neon } from "@neondatabase/serverless";
import { createHash, timingSafeEqual } from "node:crypto";

export const sql = neon(process.env.DATABASE_URL || process.env.POSTGRES_URL);

let pronto;
export function schema() {
  pronto ||= (async () => {
    await sql`create table if not exists acessos_api (
      id text primary key, hash text not null, papel text not null default 'lojista', nome text,
      criado timestamptz not null default now(), atualizado timestamptz not null default now())`;
    await sql`create table if not exists vistos (
      usuario text not null, chave text not null, visto_em timestamptz not null default now(), primary key (usuario, chave))`;
    await sql`create table if not exists eventos (
      id bigserial primary key, usuario text not null, nome text, tipo text not null, clube text, alvo text,
      criado timestamptz not null default now())`;
    await sql`create index if not exists eventos_criado on eventos (criado desc)`;
  })().catch((e) => { pronto = null; throw e; });
  return pronto;
}

export const hashToken = (t) => createHash("sha256").update(String(t)).digest("hex");

export function credenciais(req) {
  const m = /^Bearer ([0-9a-f]{64})\.([A-Za-z0-9_-]{32,})$/.exec(req.headers.authorization || "");
  return m ? { id: m[1], token: m[2] } : null;
}

export async function autenticar(req) {
  const c = credenciais(req);
  if (!c) return null;
  await schema();
  const [r] = await sql`select id, papel, nome, hash from acessos_api where id = ${c.id}`;
  if (!r) return null;
  const a = Buffer.from(r.hash, "hex"), b = Buffer.from(hashToken(c.token), "hex");
  return a.length === b.length && timingSafeEqual(a, b) ? { id: r.id, papel: r.papel, nome: r.nome } : null;
}

export function corpo(req) {
  if (req.body && typeof req.body === "object") return req.body;
  try { return JSON.parse(req.body || "{}"); } catch { return {}; }
}

export function texto(v, max = 200) { return v == null ? null : String(v).slice(0, max); }

export function responder(res, status, obj) {
  res.setHeader("Cache-Control", "no-store");
  res.status(status).json(obj);
}

export function rota(fn) {
  return async (req, res) => {
    try { await fn(req, res); }
    catch (e) { console.error(e); responder(res, 500, { erro: "Falha no servidor." }); }
  };
}
