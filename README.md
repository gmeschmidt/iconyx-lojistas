# Portal do Lojista ICONYX

Página com login por lojista que reúne as descrições de produto (com botão de copiar), o filtro por clube e o link do banco de imagens no Zoho WorkDrive.

Este repositório é público, então nada fica em texto aberto: o conteúdo (`dados/conteudo.enc.json`) é cifrado com AES-GCM. Contas, senhas (só o verificador) e as chaves de cada clube ficam no banco, atrás das funções em `api/`.

## Como a proteção funciona

O conteúdo comum (marca e textos gerais) tem uma chave, e cada clube tem a sua própria chave. No login, o servidor confere usuário e senha e entrega só as chaves dos clubes liberados para aquela conta. Quem não tem a chave de um clube não consegue ler esse clube, nem pelo código da página. Desativar uma conta encerra as sessões dela na hora.

## Painel de acessos (admin)

Ao entrar com o acesso de administrador, aparece **Gerenciar acessos** no topo. Lá dá para ativar e desativar lojas, escolher os clubes de cada uma, liberar as embalagens em 3D, gerar nova senha, remover e cadastrar lojistas, e ver o uso do portal. **Salvar alterações** grava no banco e vale na hora (não precisa de token do GitHub nem de nova publicação).

## Comandos

As credenciais de administrador vão em `ADMIN_USER` e `ADMIN_PASS`.

```bash
node tools/portal.mjs add <usuario> "<Nome da loja>" [senha] [--clubes=coritiba,palmeiras] [--3d]
node tools/portal.mjs clubes <usuario> todos|coritiba,palmeiras
node tools/portal.mjs 3d <usuario> sim|nao                # libera ou esconde as embalagens em 3D
node tools/portal.mjs desativar|ativar <usuario>
node tools/portal.mjs senha <usuario> [nova]
node tools/portal.mjs remove <usuario>
node tools/portal.mjs list
node tools/portal.mjs export        # decifra para conteudo.local.json (fora do git)
node tools/portal.mjs import        # cifra o conteudo.local.json editado
node tools/portal.mjs build         # gera dist/ e public/ (Vercel)
```

`dist/index.html` é o arquivo publicado como Artifact. `public/` é a versão para hospedagem estática (Vercel): o `build` também gera `public/index.html`, e o `vercel.json` aponta para essa pasta, sem etapa de build.

As fotos dos produtos ficam em `public/img/<clube>/<produto>.webp` (fotos públicas, já exibidas nas landing pages). Ao publicar como Artifact, essas imagens vão junto como arquivos `img/...`.

## Banco de dados (contas, login, novidades e uso)

O portal usa um banco Postgres gratuito (Neon, ligado pelo Vercel como `neon-lojistas-iconyx`). As funções ficam em `api/`:

- `POST /api/login` e `GET|DELETE /api/sessao`: login conferido no servidor; a sessão vale 30 dias.
  A senha nunca é guardada, só um verificador PBKDF2-SHA256. Dez erros em 15 minutos bloqueiam o usuário por um tempo.
- `GET|POST /api/admin/contas`: painel de acessos (só admin). As mudanças valem na hora, sem GitHub.
- `POST /api/admin/chaves`: chave de clube novo (usado pelo `import`).
- `GET|POST /api/vistos`, `POST /api/evento`, `GET /api/uso`: novidades vistas, registro de uso e relatório.
- `GET /api/saude`: teste de conexão.

O conteúdo continua cifrado no site; as chaves de cada clube ficam no banco e o servidor entrega a cada conta
só as dos clubes liberados para ela.

Material novo: inclua `"adicionadoEm": "AAAA-MM-DD"` no recurso, no produto ou em `modelo3d`. Ele aparece como
novidade por 30 dias para quem ainda não viu.
