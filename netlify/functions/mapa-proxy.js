/* mapa-proxy — Netlify Function (escrita à mão, sem IA do Netlify).
 *
 * POR QUE EXISTE: o navegador do paciente/profissional não consegue falar
 * direto com o Supabase — o host ztqtqidrialpajjbmhcz.supabase.co resolve
 * para 198.18.192.34 (faixa 198.18.0.0/15, tratada como bogon por várias
 * redes), e o fetch é recusado na hora, antes de sair do aparelho
 * (diagnóstico confirmado no iPhone e no navegador de teste, 10/dez/2026).
 * O navegador passa a falar SÓ com este proxy, na mesma origem do site
 * (mapa-cyan.netlify.app, IP normal), e o proxy repassa ao Supabase.
 *
 * SEGURANÇA:
 * - Só aceita os caminhos da lista fechada abaixo (nada de SELECT livre,
 *   nada de /auth/v1/admin, nada fora da lista). Qualquer outro caminho
 *   recebe 404 e não chega ao Supabase.
 * - Repassa o corpo como veio, SEM ler e SEM registrar nada (nem corpo,
 *   nem cabeçalhos de autorização, nem senha). Os logs só registram
 *   método, caminho e status — nunca conteúdo.
 * - A ficha continua CIFRADA no navegador (MAPA3): o proxy só vê o
 *   envelope cifrado, nunca respostas ou fotos. A chave anon é pública
 *   por desenho (já está no site público) e só permite guardar a ficha
 *   cifrada e buscar por código exato.
 * - O cadastro do profissional (POST /auth/v1/signup) também passa pelo
 *   proxy: é o botão "Cadastre-se como profissional" do painel. O cadastro
 *   é público desde a v5.2 (decisão do usuário) — qualquer pessoa pode
 *   criar uma conta, mas a conta só dá acesso ao painel e à busca por
 *   código: a ficha só abre com o código de 10 caracteres do paciente.
 *   A senha transita pelo proxy como repasse, sem ser registrada.
 * - O convite do profissional (GET /auth/v1/verify) também passa pelo
 *   proxy: o link do convite aponta direto para o host do Supabase, que
 *   o celular do profissional não alcança. Pelo proxy, a verificação
 *   redireciona para o site com o token na hash (#access_token=...&
 *   type=invite) e o site abre o formulário de criar senha. O proxy NÃO
 *   segue o redirecionamento sozinho (redirect manual) — ele devolve o
 *   302 + Location para o navegador seguir.
 * - Limite de corpo: 5 MB (a ficha com 4 fotos fica abaixo de 1 MB).
 * - Timeout interno de 8s: se o Supabase não responder, devolve 504 e o
 *   navegador tenta de novo (o envio já tem retry próprio).
 * - CORS: o espaço M.A.P.A. (hospedado fora do Netlify) chama este proxy
 *   por outra origem — sem estes cabeçalhos o navegador bloqueia a
 *   resposta (preflight OPTIONS). O proxy já é público e a lista de
 *   caminhos é fechada; o CORS só libera a leitura da resposta por
 *   qualquer origem, sem credenciais nem cookies. A proteção real continua
 *   sendo a lista fechada + RLS/autenticação do Supabase.
 */
"use strict";

var SUPABASE_URL = "https://ztqtqidrialpajjbmhcz.supabase.co";
/* Chave anon (pública por desenho — também está no mapa.js do site). */
var SUPABASE_ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Inp0cXRxaWRyaWFscGFqamJtaGN6Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTY4NTQ4NjIsImV4cCI6MjExMjQzMDg2Mn0.502roUGLxhn0Cxf1rDmhi6hnE4qi5OrsUl3UK14rNRc";

/* método + caminho exatos que o site usa. Nada fora desta lista passa. */
var PERMITIDO = {
  "POST /rest/v1/fichas": true,
  "POST /rest/v1/rpc/buscar_ficha": true,
  "POST /rest/v1/rpc/verificar_bloqueio_login": true,
  "POST /rest/v1/rpc/registrar_falha_login": true,
  "POST /rest/v1/rpc/registrar_login_ok": true,
  "POST /rest/v1/rpc/iniciar_sessao_profissional": true,
  "POST /rest/v1/rpc/sessao_valida": true,
  "POST /auth/v1/token": true,
  "POST /auth/v1/recover": true,
  "POST /auth/v1/signup": true,
  "PUT /auth/v1/user": true,
  "GET /auth/v1/verify": true
};

var MAX_CORPO = 5 * 1024 * 1024;

/* Cabeçalhos CORS (ver o comentário no topo): liberam a leitura da resposta
   por qualquer origem, sem credenciais. O preflight OPTIONS os recebe
   completos; as demais respostas recebem pelo menos o Allow-Origin. */
var CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, apikey, Prefer",
  "Access-Control-Max-Age": "86400"
};
function responder(status, extras, body){
  var h = { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json" };
  if (extras) Object.keys(extras).forEach(function(k){ h[k] = extras[k]; });
  return { statusCode: status, headers: h, body: body };
}

exports.handler = async function(event) {
  var metodo = (event.httpMethod || "GET").toUpperCase();
  var caminhoCompleto = event.path || "";
  var prefixo = "/.netlify/functions/mapa-proxy";
  var alvo = caminhoCompleto.indexOf(prefixo) === 0
    ? caminhoCompleto.slice(prefixo.length)
    : caminhoCompleto;
  if (!alvo) alvo = "/";
  /* A query (ex.: ?grant_type=password no login) vai junto. */
  var query = event.rawQuery ? ("?" + event.rawQuery) : "";
  if (event.queryStringParameters && Object.keys(event.queryStringParameters).length && !event.rawQuery) {
    query = "?" + Object.keys(event.queryStringParameters).map(function(k){
      return encodeURIComponent(k) + "=" + encodeURIComponent(event.queryStringParameters[k]);
    }).join("&");
  }

  if (metodo === "OPTIONS") {
    return { statusCode: 204, headers: Object.assign({}, CORS, { "Content-Type": "application/json" }), body: "" };
  }

  var chave = metodo + " " + alvo;
  if (!PERMITIDO[chave]) {
    return responder(404, null, JSON.stringify({ error: "caminho nao permitido" }));
  }

  var corpo = event.body || "";
  if (event.isBase64Encoded) corpo = Buffer.from(corpo, "base64").toString("utf8");
  if (corpo.length > MAX_CORPO) {
    return responder(413, null, JSON.stringify({ error: "corpo grande demais" }));
  }

  var cabecalhos = {
    "apikey": SUPABASE_ANON_KEY,
    "Content-Type": "application/json"
  };
  var authRecebido = event.headers && (event.headers.authorization || event.headers.Authorization);
  cabecalhos["Authorization"] = authRecebido || ("Bearer " + SUPABASE_ANON_KEY);
  var prefer = event.headers && (event.headers.prefer || event.headers.Prefer);
  if (prefer) cabecalhos["Prefer"] = prefer;

  var ctrl = new AbortController();
  var timer = setTimeout(function(){ ctrl.abort(); }, 8000);
  try {
    var res = await fetch(SUPABASE_URL + alvo + query, {
      method: metodo,
      headers: cabecalhos,
      body: (metodo === "GET" || metodo === "HEAD") ? undefined : corpo,
      signal: ctrl.signal,
      /* manual: o proxy NAO segue redirecionamento sozinho. No convite
         (verify), o Supabase devolve 302 para o site com o token na hash;
         o navegador é quem deve seguir, senão o token se perde. */
      redirect: "manual"
    });
    clearTimeout(timer);
    /* Redirecionamento (só o verify devolve): repassa status + Location
       para o navegador seguir. Nos demais casos, devolve o corpo. */
    var location = res.headers && res.headers.get ? res.headers.get("location") : null;
    if (res.status >= 300 && res.status < 400 && location) {
      return responder(res.status, { "Location": location }, "");
    }
    var texto = await res.text();
    return responder(res.status, null, texto);
  } catch (e) {
    clearTimeout(timer);
    return responder(504, null, JSON.stringify({ error: "supabase sem resposta" }));
  }
};
