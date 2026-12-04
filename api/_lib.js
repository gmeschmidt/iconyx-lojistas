// Base comum das funções do portal: conexão com o banco (Neon/Postgres), tabelas, contas e sessões.
//
// Contas: ficam na tabela "contas". A senha nunca é guardada: guardamos um verificador PBKDF2-SHA256
// (tipo "pbkdf2"), ou, para contas trazidas do formato antigo, a "caixa" cifrada com a senha (tipo "caixa"),
// que é trocada por um verificador PBKDF2 no primeiro login certo.
// Sessões: token aleatório entregue ao navegador; o banco guarda só o hash. O navegador envia
//   Authorization: Bearer <token>
// Chaves do conteúdo: o conteúdo segue cifrado no site (repositório público); as chaves de cada clube
// ficam no banco e são entregues só a quem tem acesso ao clube.
import { neon } from "@neondatabase/serverless";
import { createHash, randomBytes, timingSafeEqual, pbkdf2 } from "node:crypto";
import { promisify } from "node:util";

export const sql = neon(process.env.DATABASE_URL || process.env.POSTGRES_URL);
const pbkdf2a = promisify(pbkdf2);
export const ITERS = 250000;
export const ID_SALT = "iconyx-lojistas/id/v1:";
const SESSAO_DIAS = 30;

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
    await sql`create table if not exists contas (
      id text primary key, usuario text not null unique, nome text not null, papel text not null default 'lojista',
      ativo boolean not null default true, clubes jsonb not null default '"todos"', v3d boolean not null default false,
      senha jsonb not null, criado timestamptz not null default now(), atualizado timestamptz not null default now())`;
    await sql`create table if not exists chaves (clube text primary key, ref text not null unique, k text not null)`;
    await sql`create table if not exists sessoes (
      hash text primary key, conta text not null references contas(id) on delete cascade,
      criado timestamptz not null default now(), expira timestamptz not null, ultimo timestamptz not null default now())`;
    await sql`create table if not exists tentativas (usuario text not null, criado timestamptz not null default now())`;
  })().catch((e) => { pronto = null; throw e; });
  return pronto;
}

export const sha256 = (t) => createHash("sha256").update(String(t)).digest("hex");
export const normUser = (u) => String(u || "").trim().toLowerCase();
export const contaId = (u) => sha256(ID_SALT + normUser(u));
export const tokenNovo = () => randomBytes(32).toString("base64url");
const eqHex = (a, b) => { const x = Buffer.from(a, "hex"), y = Buffer.from(b, "hex"); return x.length === y.length && timingSafeEqual(x, y); };

// ---------- senhas ----------
export async function verificadorSenha(usuario, senha) {
  const salt = randomBytes(16);
  const h = await pbkdf2a(normUser(usuario) + "\n" + senha, salt, ITERS, 32, "sha256");
  return { tipo: "pbkdf2", salt: salt.toString("base64"), iters: ITERS, hash: h.toString("hex") };
}
export async function conferirSenha(usuario, senha, v) {
  if (!v || !senha) return false;
  const chave = await pbkdf2a(normUser(usuario) + "\n" + senha, Buffer.from(v.salt, "base64"), v.iters || ITERS, 32, "sha256");
  if (v.tipo === "pbkdf2") return eqHex(chave.toString("hex"), v.hash);
  if (v.tipo === "caixa") { // formato antigo: a senha abre a caixa AES-GCM
    try {
      const k = await crypto.subtle.importKey("raw", chave, "AES-GCM", false, ["decrypt"]);
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(v.iv, "base64") }, k, Buffer.from(v.ct, "base64"));
      return true;
    } catch { return false; }
  }
  return false;
}

// ---------- chaves do conteúdo ----------
export async function grantDe(conta) {
  const linhas = await sql`select clube, ref, k from chaves`;
  const k0 = linhas.find((x) => x.clube === "_comum");
  const todos = conta.papel === "admin" || conta.clubes === "todos";
  const lib = new Set(Array.isArray(conta.clubes) ? conta.clubes : []);
  const clubes = {};
  for (const x of linhas) if (x.clube !== "_comum" && (todos || lib.has(x.clube))) clubes[x.ref] = x.k;
  const g = { k0: k0 && k0.k, todos, clubes, v3d: conta.papel === "admin" || !!conta.v3d };
  if (conta.papel === "admin") g.chaves = Object.fromEntries(linhas.filter((x) => x.clube !== "_comum").map((x) => [x.clube, { ref: x.ref, k: x.k }]));
  return g;
}
export const publica = (c) => ({ id: c.id, usuario: c.usuario, nome: c.nome, papel: c.papel, ativo: c.ativo, clubes: c.clubes, v3d: c.v3d });

// ---------- sessões ----------
export async function criarSessao(conta) {
  const t = tokenNovo();
  await sql`insert into sessoes (hash, conta, expira) values (${sha256(t)}, ${conta}, now() + make_interval(days => ${SESSAO_DIAS}))`;
  await sql`delete from sessoes where expira < now()`;
  return t;
}
export function tokenDe(req) {
  const m = /^Bearer ([A-Za-z0-9_-]{40,})$/.exec(req.headers.authorization || "");
  return m ? m[1] : null;
}
// Devolve a conta da sessão (só se a conta estiver ativa); null se não houver sessão válida.
export async function autenticar(req) {
  const t = tokenDe(req);
  if (!t) return null;
  await schema();
  const [c] = await sql`select c.* from sessoes s join contas c on c.id = s.conta
    where s.hash = ${sha256(t)} and s.expira > now() and c.ativo`;
  if (!c) return null;
  sql`update sessoes set ultimo = now() where hash = ${sha256(t)}`.catch(() => {});
  return c;
}
export async function exigirAdmin(req, res) {
  const c = await autenticar(req);
  if (!c || c.papel !== "admin") { responder(res, 401, { erro: "Não autorizado." }); return null; }
  return c;
}

// Autenticação da etapa anterior (token de API por acesso): só para a migração única das contas.
export async function autenticarLegado(req) {
  const m = /^Bearer ([0-9a-f]{64})\.([A-Za-z0-9_-]{32,})$/.exec(req.headers.authorization || "");
  if (!m) return null;
  await schema();
  const [r] = await sql`select id, papel, nome, hash from acessos_api where id = ${m[1]}`;
  return r && eqHex(r.hash, sha256(m[2])) ? r : null;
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
    try { await schema(); await fn(req, res); }
    catch (e) { console.error(e); responder(res, 500, { erro: "Falha no servidor." }); }
  };
}
