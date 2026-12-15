#!/usr/bin/env node
// Portal do Lojista ICONYX: gestão de acessos, conteúdo e build.
//
// Contas, senhas e chaves dos clubes ficam no banco (Neon), atrás das funções em api/.
// O conteúdo vai para o repositório (público) criptografado (AES-GCM):
//   dados/conteudo.enc.json   "comum" (marca, textos gerais) cifrado com a chave _comum, e cada clube
//                             cifrado com a sua própria chave. O servidor entrega a cada conta só as
//                             chaves dos clubes liberados para ela.
//
// Comandos (credenciais de admin em ADMIN_USER / ADMIN_PASS; servidor em PORTAL_URL, padrão o site no Vercel):
//   node tools/portal.mjs list
//   node tools/portal.mjs add <usuario> "<Nome da loja>" [senha] [--clubes=id1,id2] [--3d]
//   node tools/portal.mjs clubes <usuario> todos|id1,id2      define os clubes liberados
//   node tools/portal.mjs 3d <usuario> sim|nao                 libera ou esconde as embalagens em 3D
//   node tools/portal.mjs desativar|ativar <usuario>
//   node tools/portal.mjs senha <usuario> [nova]               redefine a senha (gera se omitida)
//   node tools/portal.mjs remove <usuario>
//   node tools/portal.mjs export [saida.json]                  decifra o conteúdo (padrão: conteudo.local.json)
//   node tools/portal.mjs import [entrada.json]                cifra de novo (clube novo ganha chave no banco)
//   node tools/portal.mjs enviar <arquivo> <caminho-no-blob>   envia um arquivo ao Blob privado (ex.: videos/sao-paulo/mascote.mp4)
//   node tools/portal.mjs apagar <caminho-no-blob>              apaga um arquivo do Blob
//   node tools/portal.mjs build                                gera dist/ e public/ (não precisa de senha)

import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { subtle } = globalThis.crypto;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const P = (...p) => join(ROOT, ...p);
const CONTEUDO = P("dados", "conteudo.enc.json");
const ID_SALT = "iconyx-lojistas/id/v1:";
const API_BASE = process.env.PORTAL_URL || "https://iconyx-lojistas.vercel.app";

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (u8) => Buffer.from(u8).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const hex = (n) => Buffer.from(rand(n)).toString("hex");
const newKey = () => b64(rand(32));
const normUser = (u) => String(u).trim().toLowerCase();

const rawKey = (raw) => subtle.importKey("raw", unb64(raw), "AES-GCM", false, ["encrypt", "decrypt"]);
async function seal(key, obj) {
  if (typeof key === "string") key = await rawKey(key);
  const iv = rand(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}
async function open(key, box) {
  if (typeof key === "string") key = await rawKey(key);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, key, unb64(box.ct));
  return JSON.parse(dec.decode(pt));
}
const readJSON = (f) => JSON.parse(readFileSync(f, "utf8"));
const writeJSON = (f, o) => { mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, JSON.stringify(o, null, 2) + "\n"); };
function genPass() {
  const abc = "abcdefghjkmnpqrstuvwxyz23456789";
  const r = rand(12);
  let s = "";
  for (let i = 0; i < 12; i++) s += abc[r[i] % abc.length] + (i % 4 === 3 && i < 11 ? "-" : "");
  return s;
}
function parseClubes(s) { return !s || s === "todos" ? "todos" : s.split(",").map((x) => x.trim()).filter(Boolean); }

// ---------- servidor ----------
async function api(path, { token, method = "GET", body } = {}) {
  const r = await fetch(API_BASE + "/api/" + path, { method, headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok && r.status !== 207) throw new Error(j.erro || "o servidor respondeu " + r.status);
  return j;
}
// Entra como admin e devolve o token da sessão e as chaves de conteúdo ({ k0, clubes: { id: { ref, k } } }).
async function entrarAdmin() {
  const { ADMIN_USER: usuario, ADMIN_PASS: senha } = process.env;
  if (!usuario || !senha) throw new Error("Defina ADMIN_USER e ADMIN_PASS.");
  const j = await api("login", { method: "POST", body: { usuario, senha } });
  if (j.conta.papel !== "admin") throw new Error("Esse acesso não é de administrador.");
  return { token: j.token, k0: j.grant.k0, clubes: j.grant.chaves || {} };
}
async function sair(admin) { await api("sessao", { token: admin.token, method: "DELETE" }).catch(() => {}); }
async function contas(admin) { return (await api("admin/contas", { token: admin.token })).contas; }
async function salvar(admin, alteracoes) {
  const j = await api("admin/contas", { token: admin.token, method: "POST", body: { alteracoes } });
  if (j.erros && j.erros.length) throw new Error(j.erros.join(" "));
  return j.contas;
}
const resumo = (c) => `${c.papel === "admin" ? "[admin] " : ""}${c.usuario} · ${c.nome} · ${c.ativo ? "ativo" : "DESATIVADO"} · ${c.clubes === "todos" ? "todos os clubes" : c.clubes.join(", ")} · 3D: ${c.v3d || c.papel === "admin" ? "sim" : "não"}`;

// ---------- conteúdo ----------
async function sealContent(admin, content) {
  const { clubes, ...comum } = content;
  const out = { versao: 2, comum: await seal(admin.k0, comum), clubes: [] };
  const novas = {};
  for (const c of clubes) {
    if (!admin.clubes[c.id]) admin.clubes[c.id] = novas[c.id] = { ref: hex(6), k: newKey() };
    out.clubes.push({ ref: admin.clubes[c.id].ref, ...(await seal(admin.clubes[c.id].k, c)) });
  }
  return { out, novas };
}
async function openContent(admin) {
  const enc2 = readJSON(CONTEUDO);
  const comum = await open(admin.k0, enc2.comum);
  const byRef = Object.fromEntries(Object.values(admin.clubes).map((v) => [v.ref, v.k]));
  const clubes = [];
  for (const b of enc2.clubes) clubes.push(await open(byRef[b.ref], b));
  return { ...comum, clubes };
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  const flags = Object.fromEntries(args.filter((a) => a.startsWith("--")).map((a) => { const [k, ...v] = a.slice(2).split("="); return [k, v.join("=") || true]; }));
  const a = args.filter((x) => !x.startsWith("--"));
  switch (cmd) {
    case "list": {
      const admin = await entrarAdmin();
      for (const c of await contas(admin)) console.log(resumo(c));
      await sair(admin);
      break;
    }
    case "add": {
      const [usuario, nome, senha] = a;
      if (!usuario || !nome) throw new Error('Uso: node tools/portal.mjs add <usuario> "<Nome da loja>" [senha] [--clubes=id1,id2] [--3d]');
      const admin = await entrarAdmin();
      const pass = senha || genPass(), clubes = parseClubes(flags.clubes), v3d = !!flags["3d"];
      await salvar(admin, [{ novo: true, usuario: normUser(usuario), nome, ativo: true, clubes, v3d, novaSenha: pass }]);
      await sair(admin);
      console.log(`Lojista cadastrado\n  loja:    ${nome}\n  usuário: ${normUser(usuario)}\n  senha:   ${pass}\n  clubes:  ${clubes === "todos" ? "todos" : clubes.join(", ")}\n  3D:      ${v3d ? "liberado" : "escondido"}`);
      break;
    }
    case "clubes":
    case "3d":
    case "ativar":
    case "desativar":
    case "senha":
    case "remove": {
      const admin = await entrarAdmin();
      const c = (await contas(admin)).find((x) => x.usuario === normUser(a[0] || ""));
      if (!c) throw new Error("Usuário não encontrado: " + normUser(a[0] || ""));
      const alt = { id: c.id, usuario: c.usuario, nome: c.nome, ativo: c.ativo, clubes: c.clubes, v3d: c.v3d };
      let senha;
      if (cmd === "clubes") alt.clubes = parseClubes(a[1]);
      if (cmd === "3d") { if (!/^(sim|nao|não)$/.test(a[1] || "")) throw new Error("Uso: node tools/portal.mjs 3d <usuario> sim|nao"); alt.v3d = a[1] === "sim"; }
      if (cmd === "ativar") alt.ativo = true;
      if (cmd === "desativar") alt.ativo = false;
      if (cmd === "senha") alt.novaSenha = senha = a[1] || genPass();
      if (cmd === "remove") alt.removido = true;
      const depois = await salvar(admin, [alt]);
      await sair(admin);
      const d = depois.find((x) => x.id === c.id);
      console.log(d ? resumo(d) + (senha ? " · nova senha: " + senha : "") : "Acesso removido: " + c.usuario);
      break;
    }
    case "export": {
      const out = a[0] || P("conteudo.local.json");
      const admin = await entrarAdmin();
      writeJSON(out, await openContent(admin));
      await sair(admin);
      console.log("Conteúdo decifrado em", out, "(não faça commit desse arquivo)");
      break;
    }
    case "import": {
      const src = a[0] || P("conteudo.local.json");
      const admin = await entrarAdmin();
      const { out, novas } = await sealContent(admin, readJSON(src));
      // Chave de clube novo vai para o banco antes de gravar o conteúdo cifrado com ela.
      if (Object.keys(novas).length) {
        await api("admin/chaves", { token: admin.token, method: "POST", body: { chaves: novas } });
        console.log("Clube novo recebeu chave própria no banco:", Object.keys(novas).join(", "));
      }
      writeJSON(CONTEUDO, out);
      await sair(admin);
      console.log("Conteúdo cifrado em dados/conteudo.enc.json");
      break;
    }
    case "enviar": {
      const [arquivo, caminho] = a;
      if (!arquivo || !caminho) throw new Error("Uso: node tools/portal.mjs enviar <arquivo> <caminho-no-blob>");
      const ext = arquivo.split(".").pop().toLowerCase();
      const tipo = { mp4: "video/mp4", webm: "video/webm", webp: "image/webp", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", glb: "model/gltf-binary", usdz: "model/vnd.usdz+zip" }[ext];
      if (!tipo) throw new Error("Tipo de arquivo não suportado: ." + ext);
      const dados = readFileSync(arquivo);
      const admin = await entrarAdmin();
      const { url } = await api("admin/envio", { token: admin.token, method: "POST", body: { caminho, tipo, tamanho: dados.length } });
      const r = await fetch(url, { method: "PUT", headers: { "Content-Type": tipo, "x-content-type": tipo, "x-vercel-blob-access": "private", "x-api-version": "12" }, body: dados });
      await sair(admin);
      if (!r.ok) throw new Error("O Blob recusou o envio (" + r.status + "): " + (await r.text()).slice(0, 200));
      console.log(`Enviado: ${caminho} (${(dados.length / 1048576).toFixed(1)} MB)`);
      break;
    }
    case "apagar": {
      if (!a[0]) throw new Error("Uso: node tools/portal.mjs apagar <caminho-no-blob>");
      const admin = await entrarAdmin();
      await api("admin/envio", { token: admin.token, method: "POST", body: { caminho: a[0], apagar: true } });
      await sair(admin);
      console.log("Apagado:", a[0]);
      break;
    }
    case "build": {
      const tpl = readFileSync(P("src", "portal.html"), "utf8");
      const logo = "data:image/png;base64," + readFileSync(P("src", "logo.png")).toString("base64");
      const logoDark = "data:image/png;base64," + readFileSync(P("src", "logo-dark.png")).toString("base64");
      // Contas e senhas ficam no banco (login pelo servidor); a página leva só o conteúdo cifrado.
      const payload = JSON.stringify({ conteudo: readJSON(CONTEUDO), idSalt: ID_SALT });
      const html = tpl.replaceAll("__LOGO_DARK__", logoDark).replaceAll("__LOGO__", logo).replace("__PAYLOAD__", () => payload.replace(/</g, "\\u003c"));
      mkdirSync(P("dist"), { recursive: true });
      writeFileSync(P("dist", "index.html"), html);
      console.log("dist/index.html gerado (" + Math.round(html.length / 1024) + " KB)");
      // Versão independente (Vercel ou qualquer hospedagem estática): documento HTML completo.
      const cut = html.indexOf("</style>") + "</style>".length;
      const site = [
        "<!doctype html>",
        '<html lang="pt-BR">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">',
        '<meta name="robots" content="noindex, nofollow">',
        '<link rel="icon" type="image/png" href="favicon.png">',
        "<style>:root{color-scheme:light;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}body{margin:0}img{max-width:100%}[hidden]{display:none!important}</style>",
        html.slice(0, cut),
        "</head>",
        "<body>",
        html.slice(cut),
        "</body>",
        "</html>",
        "",
      ].join("\n");
      writeFileSync(P("public", "index.html"), site);
      console.log("public/index.html gerado para hospedagem estática");
      // O Artifact não serve .glb: gera uma cópia em JSON (base64) só para a versão do Artifact.
      const walk = (dir) => (existsSync(dir) ? readdirSync(dir, { withFileTypes: true }) : []).flatMap((e) => e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]);
      for (const f of walk(P("public", "3d")).filter((f) => f.endsWith(".glb"))) {
        const rel = f.slice(P("public").length + 1);
        const out = P("dist", rel + ".json");
        mkdirSync(dirname(out), { recursive: true });
        writeFileSync(out, JSON.stringify({ glb: readFileSync(f).toString("base64") }));
      }
      break;
    }
    default:
      console.log(readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(1, 23).join("\n"));
  }
}
main().catch((e) => { console.error("Erro:", e.message); process.exit(1); });
