(function(){
"use strict";
var $ = function(id){ return document.getElementById(id); };
var $$ = function(sel, root){ return Array.prototype.slice.call((root||document).querySelectorAll(sel)); };

/* ============ MODE TOGGLE ============ */
var modeNotePatient = "<strong>Área do paciente.</strong> Suas respostas ficam apenas neste navegador enquanto você preenche. Ao enviar, a ficha é <strong>criptografada</strong> e guardada no banco por até 30 dias — só o profissional, com o código de 10 caracteres que você enviar, consegue abrir.";
var modeNotePro = "<strong>Área do profissional.</strong> A ficha do paciente é lida apenas neste navegador, enquanto esta página estiver aberta. Fichas cifradas (MAPA3) só abrem com o código de 10 caracteres que o paciente enviou.";
function setMode(pro){
  $("viewPatient").style.display = pro ? "none" : "";
  $("viewPro").style.display = pro ? "" : "none";
  $("modePatient").classList.toggle("on", !pro);
  $("modePro").classList.toggle("on", pro);
  document.querySelector(".progress-card").style.display = pro ? "none" : "";
  $("modeNote").innerHTML = pro ? modeNotePro : modeNotePatient;
  window.scrollTo({top:0, behavior:"smooth"});
}
$("modePatient").addEventListener("click", function(){ setMode(false); });
$("modePro").addEventListener("click", function(){ setMode(true); });

/* ============ STEPS ============ */
var STEP_NAMES = ["Seus dados","História da dor","Fotos / modelo","Corpo e mente","Postura diária","Revisão e envio"];
var currentStep = 1, totalSteps = 6;
var dotsWrap = $("stepsDots");
STEP_NAMES.forEach(function(name, i){
  var b = document.createElement("button");
  b.type = "button"; b.textContent = (i+1) + ". " + name; b.dataset.goto = i+1;
  b.addEventListener("click", function(){ goStep(i+1); });
  dotsWrap.appendChild(b);
});
function goStep(n){
  currentStep = Math.max(1, Math.min(totalSteps, n));
  $$(".step").forEach(function(s){ s.classList.toggle("on", +s.dataset.step === currentStep); });
  $$("#stepsDots button").forEach(function(b, i){
    b.classList.toggle("on", i+1 === currentStep);
    b.classList.toggle("done", i+1 < currentStep);
  });
  $("progressTitle").textContent = "Etapa " + currentStep + " de " + totalSteps + " — " + STEP_NAMES[currentStep-1];
  var pct = Math.round(currentStep/totalSteps*100);
  $("progressPct").textContent = pct + "%";
  $("progressBar").style.width = pct + "%";
  if(currentStep === 6) renderReview();
  window.scrollTo({top:0, behavior:"smooth"});
}
$$("[data-next]").forEach(function(b){ b.addEventListener("click", function(){
  if(currentStep === 1 && !$("f_nome").value.trim()){
    $("f_nome").focus(); $("f_nome").style.borderColor = "var(--pain)";
    return;
  }
  if(currentStep === 2 && !$("d_queixa").value.trim()){
    $("d_queixa").focus(); $("d_queixa").style.borderColor = "var(--pain)";
    return;
  }
  goStep(currentStep+1);
});});
$$("[data-back]").forEach(function(b){ b.addEventListener("click", function(){ goStep(currentStep-1); }); });

/* sliders */
$("d_intensidade").addEventListener("input", function(){ $("dorVal").textContent = this.value; });
$("p_estresse").addEventListener("input", function(){ $("stressVal").textContent = this.value; });

/* ============ HELPERS ============ */
/* Lê o valor aparado de um campo, com teto de segurança (5.000 caracteres):
   nenhum campo livre do questionário precisa de mais que isso, e sem teto
   um texto gigante colado infla o envelope cifrado até o limite do banco. */
function val(id){ var el = $(id); return el ? el.value.trim().slice(0, 5000) : ""; }
/* Idade: só número inteiro de 1 a 110; qualquer outra coisa vira vazio. */
function normalizarIdade(s){
  var n = parseInt(String(s || "").replace(/[^\d]/g, ""), 10);
  return isFinite(n) ? String(Math.max(1, Math.min(110, n))) : "";
}
function chips(name){
  return $$('[data-chips="'+name+'"] input:checked').map(function(i){ return i.value; });
}
function radio(name){
  var el = document.querySelector('[data-radios="'+name+'"] input:checked');
  return el ? el.value : "";
}

/* ============ CRIPTOGRAFIA PONTA A PONTA (v5 — 10/dez/2026) ============
   A ficha é cifrada no navegador do paciente ANTES de virar código/arquivo,
   com uma chave derivada DO CÓDIGO DE 10 CARACTERES que o paciente envia:
   - PBKDF2-HMAC-SHA256 (600.000 iterações) deriva uma chave AES-GCM 256
     a partir do código + um salt aleatório (16 bytes, guardado no envelope);
   - o código é a ÚNICA chave: quem tem os 10 caracteres (e o login do
     profissional, para buscar no banco) abre a ficha. Não há mais chave
     privada .pem, nem chave pública RSA no site.
   - o envelope NÃO contém o código em texto legível: sem os 10 caracteres,
     o envelope é só ruído cifrado. O salt e o IV são públicos por desenho
     (só o código + o salt derivam a chave).
   - o código é gerado com crypto.getRandomValues (alfanumérico, sem
     caracteres confusos como I/l/O/0/1) — ~58 bits de entropia + PBKDF2
     lento tornam a força bruta offline impraticável. Mesmo assim, o
     código é o único segredo: envie SÓ no privado do paciente, nunca
     em grupo, e apague a mensagem depois que o profissional confirmar. */
var MAPA_PBKDF_ITERACOES = 600000;
function b64uEncode(buf){
  var bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
  var s = "";
  for(var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64uDecode(str){
  str = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while(str.length % 4) str += "=";
  var bin = atob(str);
  var bytes = new Uint8Array(bin.length);
  for(var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}
function utf8Encode(s){ return new TextEncoder().encode(s); }
function utf8Decode(buf){ return new TextDecoder().decode(buf); }
async function derivarChaveFicha(codigo, salt){
  if(!window.crypto || !crypto.subtle) throw new Error("crypto-indisponivel");
  var base = await crypto.subtle.importKey("raw", utf8Encode(codigo), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt, iterations: MAPA_PBKDF_ITERACOES, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function encryptFicha(obj, codigo){
  if(!window.crypto || !crypto.subtle) throw new Error("crypto-indisponivel");
  if(!codigo || !/^[A-Za-z0-9]{10}$/.test(codigo)) throw new Error("codigo-invalido");
  var salt = crypto.getRandomValues(new Uint8Array(16));
  var iv = crypto.getRandomValues(new Uint8Array(12));
  var aesKey = await derivarChaveFicha(codigo, salt);
  var data = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, aesKey, utf8Encode(JSON.stringify(obj)));
  var env = { v: 4, salt: b64uEncode(salt), iv: b64uEncode(iv), data: b64uEncode(data) };
  return "MAPA3." + b64uEncode(utf8Encode(JSON.stringify(env)));
}
async function decryptFichaCode(codeStr, codigo){
  if(!codigo || !/^[A-Za-z0-9]{10}$/.test(codigo)) throw new Error("codigo-chave-ausente");
  var env;
  try { env = JSON.parse(utf8Decode(b64uDecode(codeStr.slice(6)))); }
  catch(e) { var err = new Error("codigo-incompleto"); err.codigoIncompleto = true; throw err; }
  if(!env || env.v !== 4 || !env.salt || !env.iv || !env.data) throw new Error("formato-invalido");
  var aesKey = await derivarChaveFicha(codigo, new Uint8Array(b64uDecode(env.salt)));
  var plain;
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(b64uDecode(env.iv)) }, aesKey, b64uDecode(env.data));
  } catch(e) {
    var err2 = new Error("codigo-errado");
    err2.codigoErrado = true;
    throw err2;
  }
  return JSON.parse(utf8Decode(plain));
}


/* ============ MAPA DE CALOR (desenho sobre as fotos) ============ */
/* Desenha o mapa de calor sobre o canvas, POR CIMA do que já está nele.
   NÃO limpa o canvas: quem redesenha o overlay (pré-visualização e painel)
   limpa antes de chamar; quem compõe a foto (gravar marcações e laudo) precisa
   que a foto continue embaixo. O clearRect que havia aqui apagava a foto em
   photoComposite() e no laudo — era a causa da página preta no relatório. */
function drawHeat(ctx, strokes, W, H){
  ctx.globalCompositeOperation = "lighter";
  strokes.forEach(function(st){
    var op = (st.opacity == null ? 1 : st.opacity);
    st.pts.forEach(function(p){
      var r = st.size * (W/400) * 1.6;
      var g = ctx.createRadialGradient(p.x*W, p.y*H, 0, p.x*W, p.y*H, r);
      g.addColorStop(0, "rgba(229,57,53," + (0.16*op) + ")");
      g.addColorStop(0.45, "rgba(255,110,40," + (0.12*op) + ")");
      g.addColorStop(0.75, "rgba(255,190,50," + (0.07*op) + ")");
      g.addColorStop(1, "rgba(255,190,50,0)");
      ctx.fillStyle = g;
      ctx.beginPath(); ctx.arc(p.x*W, p.y*H, r, 0, Math.PI*2); ctx.fill();
    });
  });
  ctx.globalCompositeOperation = "source-over";
}
/* Desenha um alfinete numerado no canvas — o mesmo desenho nos 3 lugares que
   pintam alfinetes (pré-visualização, gravação na foto e painel). */
function desenharAlfinete(ctx, x, y, r, rotulo){
  ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI*2);
  ctx.fillStyle = "#D9481F"; ctx.fill();
  ctx.lineWidth = 2.5; ctx.strokeStyle = "#fff"; ctx.stroke();
  ctx.fillStyle = "#fff"; ctx.font = "700 " + (r*1.05) + "px Archivo, sans-serif";
  ctx.textAlign = "center"; ctx.textBaseline = "middle";
  ctx.fillText(String(rotulo), x, y+1);
}
/* Amostra os pixels e diz se há conteúdo visível: mais de 2% dos pixels
   amostrados mais claros que 14 em algum canal. */
function amostraTemConteudo(d, passo){
  var total = 0, claros = 0;
  for(var i = 0; i < d.length; i += passo){
    total++;
    if(d[i] > 14 || d[i+1] > 14 || d[i+2] > 14) claros++;
  }
  return total > 0 && (claros / total) > 0.02;
}

/* Detecta se um canvas tem conteúdo visível (não é só preto/transparente).
   Protege contra a foto que sai preta: quando o navegador não consegue desenhar
   a imagem original no canvas, o JPEG exportado fica preto — e é melhor não
   gravar nem exibir essa imagem do que mostrar um fundo preto. */
function canvasTemConteudo(cv){
  try{
    var w = cv.width, h = cv.height;
    if(!w || !h) return false;
    var ctx = cv.getContext("2d");
    var d = ctx.getImageData(0, 0, w, h).data;
    var passo = Math.max(4, Math.floor((w*h) / 400)) * 4;
    return amostraTemConteudo(d, passo);
  }catch(e){ return true; /* se não der para verificar, não bloqueia */ }
}
/* Mesma verificação, a partir de uma imagem já carregada. */
function imagemTemConteudo(img, cb){
  try{
    var c = document.createElement("canvas");
    c.width = 48; c.height = 36;
    var ctx = c.getContext("2d");
    ctx.drawImage(img, 0, 0, 48, 36);
    var d = ctx.getImageData(0, 0, 48, 36).data;
    cb(amostraTemConteudo(d, 16));
  }catch(e){ cb(true); }
}

/* ============ PHOTOS ============ */
var PHOTO_SLOTS = [
  { key:"frente",  label:"Foto de frente",  sub:"corpo inteiro, de frente" },
  { key:"costas",  label:"Foto de costas",  sub:"corpo inteiro, de costas" },
  { key:"latDir",  label:"Foto lateral — lado direito", sub:"perfil direito" },
  { key:"latEsq",  label:"Foto lateral — lado esquerdo", sub:"perfil esquerdo" }
];
/* Quadro anatômico: alternativa para quem não quer (ou não pode) enviar
   fotos. As marcações vão para a ficha nos mesmos lugares de frente/costas,
   com origem "modelo", para o painel e o laudo mostrarem de onde vieram. */
var MODEL_SLOTS = [
  { key:"modeloFrente", label:"Modelo anatômico — frente", sub:"marque onde dói", img:"modelo-frente.jpg", destino:"frente" },
  { key:"modeloCostas", label:"Modelo anatômico — costas", sub:"marque onde dói", img:"modelo-costas.jpg", destino:"costas" }
];
/* Rótulos das fotos em dois formatos: curto ("Frente") e longo ("Foto de frente").
   Uma única fonte — antes o mesmo mapa era escrito 4 vezes no arquivo. */
var PHOTO_LABELS = {
  frente:  { curto:"Frente",           longo:"Foto de frente" },
  costas:  { curto:"Costas",           longo:"Foto de costas" },
  latDir:  { curto:"Lateral direita",  longo:"Foto lateral — direita" },
  latEsq:  { curto:"Lateral esquerda", longo:"Foto lateral — esquerda" }
};
function rotuloFoto(k, longo){
  var l = PHOTO_LABELS[k];
  return l ? (longo ? l.longo : l.curto) : k;
}
/* Título completo de uma imagem da ficha, já dizendo se veio do modelo
   anatômico (aluno optou por não enviar foto) ou de foto do paciente. */
function tituloFoto(k, f){
  if(f && f.origem === "modelo") return "Modelo anatômico — " + rotuloFoto(k).toLowerCase();
  return "Foto — " + rotuloFoto(k).toLowerCase();
}
var photos = {}; /* key -> {img: dataURL, strokes:[], pins:[{x,y}]} relative coords */
/* Barra inferior de cada imagem: ferramentas + Ajustes (tamanho/transparência
   do pincel abrindo dentro da própria barra, sem sair da imagem). Os
   controles da barra e os do topo da etapa andam sincronizados. */
function barraFerramentas(key){
  return '<div class="photo-tools">' +
    '<div class="tools-adjust" id="adj_'+key+'">' +
      '<label><span class="adj-nome">Tamanho</span><input type="range" class="brush-size-input" min="14" max="64" value="34" /></label>' +
      '<label><span class="adj-nome">Transparência</span><input type="range" class="brush-opacity-input" min="10" max="100" value="80" /><span class="adj-val brush-opacity-val">80%</span></label>' +
    '</div>' +
    '<div class="tools-row">' +
      '<button type="button" class="tool-btn on" data-ptool="pin"><svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2a5 5 0 0 0-5 5c0 3.9 5 15 5 15s5-11.1 5-15a5 5 0 0 0-5-5zm0 7.2A2.2 2.2 0 1 1 12 4.8a2.2 2.2 0 0 1 0 4.4z"/></svg>Alfinete</button>' +
      '<button type="button" class="tool-btn" data-ptool="brush"><svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor"><path d="M20.7 2.3a1 1 0 0 0-1.4 0l-2 2 4.4 4.4 2-2a1 1 0 0 0 0-1.4l-3-3zM14.9 6.7 4.6 17a4.6 4.6 0 0 0-1.3 3.2L2 22l1.8-1.3A4.6 4.6 0 0 0 7 19.4L17.3 9.1l-2.4-2.4z"/></svg>Pincel</button>' +
      '<button type="button" class="tool-btn" data-ptool="eraser"><svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor"><path d="M15.1 3.9 5 14a2.4 2.4 0 0 0 0 3.4l2.6 2.6H21a1 1 0 0 0 0-2h-9.6l7.1-7.1a2.4 2.4 0 0 0 0-3.4l-3.4-3.6a1 1 0 0 0-1 0z"/></svg>Borracha</button>' +
      '<button type="button" class="tool-btn" data-adjust-toggle="'+key+'"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1"/><circle cx="15" cy="7" r="2.2" fill="currentColor" stroke="none"/><circle cx="9" cy="12" r="2.2" fill="currentColor" stroke="none"/><circle cx="17" cy="17" r="2.2" fill="currentColor" stroke="none"/></svg>Ajustes</button>' +
    '</div>' +
  '</div>';
}
function criarSlot(slot, container, isModel){
  var wrap = document.createElement("div");
  wrap.className = "photo-slot";
  wrap.innerHTML =
    '<header><strong>'+slot.label+'</strong><span>'+slot.sub+'</span></header>' +
    (isModel ? '' :
    '<label class="photo-drop" id="drop_'+slot.key+'">' +
      '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M12 16V4m0 0 4 4m-4-4L8 8"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg>' +
      'Toque para enviar a foto<small>câmera ou galeria do celular</small>' +
      '<input type="file" accept="image/*" id="file_'+slot.key+'" style="display:none;" />' +
    '</label>') +
    '<div class="photo-view" id="view_'+slot.key+'"'+(isModel ? '' : ' style="display:none;"')+'><div class="zoom-layer" id="zoom_'+slot.key+'"><img id="img_'+slot.key+'" alt="'+slot.label+'" /><canvas id="cv_'+slot.key+'" width="800" height="1000"></canvas></div>' +
    '<button type="button" class="zoom-reset" id="zoomreset_'+slot.key+'" aria-label="Voltar o zoom da imagem ao tamanho normal">Zoom 1x</button>' +
    barraFerramentas(slot.key) +
    '</div>' +
    '<div class="photo-actions" id="act_'+slot.key+'">' +
      '<button type="button" class="save" data-photo-save="'+slot.key+'">Salvar marcações</button>' +
      '<button type="button" data-photo-clear="'+slot.key+'">Limpar marcações</button>' +
      (isModel ? '' : '<button type="button" data-photo-remove="'+slot.key+'">Trocar foto</button>') +
    '</div>' +
    '<div class="photo-status" id="status_'+slot.key+'"></div>';
  container.appendChild(wrap);
  if(isModel) return;
  $("file_"+slot.key).addEventListener("change", function(){
    var f = this.files && this.files[0];
    if(!f) return;
    /* só imagem, e com teto de tamanho: sem isso um vídeo ou PDF renomeado
       vira data URL crua na ficha e infla o envelope cifrado */
    if(f.type && f.type.indexOf("image/") !== 0){
      var st = $("status_"+slot.key);
      st.className = "photo-status show"; st.textContent = "Esse arquivo não é uma imagem — escolha uma foto da câmera ou da galeria.";
      this.value = "";
      return;
    }
    if(f.size > 20 * 1024 * 1024){
      var st2 = $("status_"+slot.key);
      st2.className = "photo-status show"; st2.textContent = "Foto muito grande (limite de 20 MB) — escolha uma foto menor.";
      this.value = "";
      return;
    }
    var reader = new FileReader();
    reader.onload = function(){
      downscale(reader.result, 900, function(dataUrl){
        photos[slot.key] = { img: dataUrl, strokes: [], pins: [], saved: false, savedImg: null };
        showPhoto(slot.key);
      });
    };
    reader.readAsDataURL(f);
  });
}
var photoGrid = $("photoGrid");
PHOTO_SLOTS.forEach(function(slot){ criarSlot(slot, photoGrid, false); });
var modelGrid = $("modelGrid");
MODEL_SLOTS.forEach(function(slot){ criarSlot(slot, modelGrid, true); });
function downscale(dataUrl, maxW, cb){
  var img = new Image();
  img.onload = function(){
    var scale = Math.min(1, maxW / img.naturalWidth);
    var c = document.createElement("canvas");
    c.width = Math.round(img.naturalWidth * scale);
    c.height = Math.round(img.naturalHeight * scale);
    c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
    /* se o desenho saiu em branco (o navegador não conseguiu desenhar a imagem),
       devolve a original em vez de uma imagem preta */
    if(canvasTemConteudo(c)) cb(c.toDataURL("image/jpeg", 0.82));
    else cb(dataUrl);
  };
  img.onerror = function(){ cb(dataUrl); };
  img.src = dataUrl;
}
function showPhoto(key){
  var p = photos[key];
  var drop = $("drop_"+key);
  if(drop) drop.style.display = "none";
  var view = $("view_"+key), img = $("img_"+key), cv = $("cv_"+key);
  view.style.display = "";
  img.src = p.img;
  img.onload = function(){
    cv.width = img.naturalWidth; cv.height = img.naturalHeight;
    drawPhotoCanvas(key);
  };
  $("act_"+key).classList.add("show");
  updatePhotoStatus(key);
}
function drawPhotoCanvas(key){
  var p = photos[key]; if(!p) return;
  var cv = $("cv_"+key), ctx = cv.getContext("2d");
  ctx.clearRect(0,0,cv.width,cv.height);
  drawHeat(ctx, p.strokes, cv.width, cv.height);
  p.pins.forEach(function(pin, i){
    desenharAlfinete(ctx, pin.x * cv.width, pin.y * cv.height, cv.width * 0.022 + 6, i+1);
  });
}
/* Ferramentas integradas às imagens (fotos e modelo anatômico).
   Tamanho/transparência moram no estado e todos os controles — os do topo
   da etapa e os de dentro da barra de cada imagem — andam sincronizados. */
var photoState = { tool: "pin", size: 34, opacity: 80 };
function updateBrushPreview(){
  var size = photoState.size;
  var op = photoState.opacity;
  var c = $("brushPreviewCircle");
  c.style.width = size + "px"; c.style.height = size + "px";
  c.style.background = "rgba(217,72,31," + (0.45 * op/100) + ")";
  c.style.borderColor = "rgba(217,72,31," + Math.max(0.25, op/100) + ")";
}
function sincronizarAjustes(){
  document.querySelectorAll(".brush-size-input").forEach(function(el){ el.value = photoState.size; });
  document.querySelectorAll(".brush-opacity-input").forEach(function(el){ el.value = photoState.opacity; });
  document.querySelectorAll(".brush-opacity-val").forEach(function(el){ el.textContent = photoState.opacity + "%"; });
  updateBrushPreview();
}
document.addEventListener("input", function(e){
  if(e.target.classList && e.target.classList.contains("brush-size-input")){
    photoState.size = +e.target.value; sincronizarAjustes();
  } else if(e.target.classList && e.target.classList.contains("brush-opacity-input")){
    photoState.opacity = +e.target.value; sincronizarAjustes();
  }
});
sincronizarAjustes();
$$(".tool-btn[data-ptool]").forEach(function(b){
  b.addEventListener("click", function(){
    photoState.tool = b.dataset.ptool;
    /* o destaque acompanha a ferramenta em todas as barras, não só na clicada */
    $$(".tool-btn[data-ptool]").forEach(function(x){ x.classList.toggle("on", x.dataset.ptool === photoState.tool); });
  });
});
/* Botão Ajustes da barra: abre/fecha tamanho e transparência dentro da
   própria barra da imagem que o aluno está marcando. */
document.addEventListener("click", function(e){
  var tog = e.target.closest("[data-adjust-toggle]");
  if(!tog) return;
  var painel = $("adj_"+tog.dataset.adjustToggle);
  if(!painel) return;
  var aberto = painel.classList.toggle("open");
  tog.classList.toggle("on", aberto);
});
function updatePhotoStatus(key){
  var p = photos[key], el = $("status_"+key);
  if(!el) return;
  if(!p){ el.className = "photo-status"; el.textContent = ""; return; }
  el.classList.add("show");
  if(p.saved){
    el.classList.add("saved");
    el.textContent = "✓ Marcações salvas e registradas nesta imagem.";
  } else {
    el.classList.remove("saved");
    el.textContent = (p.pins.length || p.strokes.length)
      ? "Marcações ainda não salvas — toque em “Salvar marcações” para gravar os desenhos na imagem."
      : "Marque os pontos da dor sobre a imagem e depois toque em “Salvar marcações”.";
  }
}
function touchPhoto(key){
  var p = photos[key]; if(!p) return;
  if(p.saved) p.saved = false;
  updatePhotoStatus(key);
}
/* Trava a rolagem da página enquanto o dedo marca na foto — sem isso o arraste
   do pincel rola a página no celular e atrapalha a marcação. */
function travarRolagem(){ document.body.classList.add("marcando"); }
function destravarRolagem(){ document.body.classList.remove("marcando"); }
window.addEventListener("blur", destravarRolagem);
PHOTO_SLOTS.concat(MODEL_SLOTS).forEach(function(slot){
  setTimeout(function(){
    var cv = $("cv_"+slot.key);
    var viewEl = $("view_"+slot.key);
    var layer = $("zoom_"+slot.key);
    var resetBtn = $("zoomreset_"+slot.key);
    var cursor = document.createElement("div");
    cursor.className = "brush-cursor";
    layer.appendChild(cursor);
    function showCursor(pt){
      if(photoState.tool === "pin"){ cursor.style.display = "none"; return; }
      var largura = viewEl.clientWidth || 340;
      /* diâmetro real da área pintada/apagada na tela: o pincel pinta
         size*0,0128 da largura da imagem e a borracha apaga 12% da largura.
         Antes o círculo era bem menor que a área pintada e enganava o aluno. */
      var d = photoState.tool === "brush" ? photoState.size * 0.0128 * largura : 0.12 * largura;
      cursor.style.width = d + "px"; cursor.style.height = d + "px";
      cursor.style.left = (pt.x * 100) + "%"; cursor.style.top = (pt.y * 100) + "%";
      var op = photoState.tool === "brush" ? photoState.opacity/100 : 0.6;
      cursor.style.background = "rgba(217,72,31," + (0.30 * op) + ")";
      cursor.style.borderColor = "rgba(217,72,31," + Math.max(0.3, op) + ")";
      cursor.style.display = "block";
    }
    function hideCursor(){ cursor.style.display = "none"; }
    var drawingP = false, stroke = null, dragPin = null;
    function pos(e){
      var r = cv.getBoundingClientRect();
      return { x:(e.clientX-r.left)/r.width, y:(e.clientY-r.top)/r.height };
    }
    /* ---- zoom por pinça: dois dedos abrindo ampliam, fechando reduzem;
       arrastar os dois dedos juntos move a imagem ampliada. Um dedo só
       continua marcando, mesmo com zoom. ---- */
    var zoom = { scale:1, tx:0, ty:0 };
    var pointers = {}; /* pointerId -> {x,y} em coordenadas da tela */
    var pinch = null;  /* {dist, midX, midY} do gesto em andamento */
    var lastMark = null; /* marca recém-feita pelo 1º dedo, desfeita se virar pinça */
    function aplicarZoom(){
      var w = viewEl.clientWidth, h = viewEl.clientHeight;
      zoom.scale = Math.max(1, Math.min(4, zoom.scale));
      zoom.tx = Math.max(w - w*zoom.scale, Math.min(0, zoom.tx));
      zoom.ty = Math.max(h - h*zoom.scale, Math.min(0, zoom.ty));
      layer.style.transform = "translate("+zoom.tx+"px,"+zoom.ty+"px) scale("+zoom.scale+")";
      resetBtn.classList.toggle("show", zoom.scale > 1.05);
    }
    function resetZoom(){ zoom = { scale:1, tx:0, ty:0 }; aplicarZoom(); }
    resetBtn.addEventListener("click", resetZoom);
    function doisPontos(){
      var ids = Object.keys(pointers);
      if(ids.length !== 2) return null;
      var a = pointers[ids[0]], b = pointers[ids[1]];
      return { dist: Math.hypot(a.x-b.x, a.y-b.y), midX:(a.x+b.x)/2, midY:(a.y+b.y)/2 };
    }
    function comecarPinca(){
      /* desfaz a marca que o primeiro dedo acabou de fazer: o gesto era
         zoom, não marcação */
      var p = photos[slot.key];
      if(p && lastMark && Date.now() - lastMark.quando < 400){
        if(lastMark.tipo === "pin") p.pins = p.pins.filter(function(q){ return q !== lastMark.ref; });
        if(lastMark.tipo === "stroke") p.strokes = p.strokes.filter(function(s){ return s !== lastMark.ref; });
        touchPhoto(slot.key);
        drawPhotoCanvas(slot.key);
      }
      lastMark = null;
      drawingP = false; stroke = null; dragPin = null;
      hideCursor();
      pinch = doisPontos();
    }
    cv.addEventListener("pointerdown", function(e){
      var p = photos[slot.key]; if(!p) return;
      e.preventDefault();
      travarRolagem();
      pointers[e.pointerId] = { x:e.clientX, y:e.clientY };
      if(Object.keys(pointers).length === 2){ comecarPinca(); return; }
      if(pinch) return;
      var pt = pos(e);
      showCursor(pt);
      if(photoState.tool === "pin"){
        dragPin = null;
        for(var i=0;i<p.pins.length;i++){
          if(Math.hypot(p.pins[i].x-pt.x, p.pins[i].y-pt.y) < 0.055){ dragPin = p.pins[i]; break; }
        }
        if(dragPin){ cv.setPointerCapture(e.pointerId); }
        else { p.pins.push(pt); lastMark = { tipo:"pin", ref:pt, quando:Date.now() }; touchPhoto(slot.key); }
      } else if(photoState.tool === "brush"){
        drawingP = true; stroke = { size: photoState.size * 1.6, opacity: photoState.opacity/100, pts:[pt] };
        p.strokes.push(stroke);
        lastMark = { tipo:"stroke", ref:stroke, quando:Date.now() };
        cv.setPointerCapture(e.pointerId);
        touchPhoto(slot.key);
      } else if(photoState.tool === "eraser"){
        p.pins = p.pins.filter(function(q){ return Math.hypot(q.x-pt.x, q.y-pt.y) > 0.06; });
        p.strokes = p.strokes.filter(function(st){ return !st.pts.some(function(q){ return Math.hypot(q.x-pt.x, q.y-pt.y) < 0.06; }); });
        touchPhoto(slot.key);
      }
      drawPhotoCanvas(slot.key);
    });
    cv.addEventListener("pointermove", function(e){
      e.preventDefault();
      if(pointers[e.pointerId]) pointers[e.pointerId] = { x:e.clientX, y:e.clientY };
      if(pinch){
        var atual = doisPontos();
        if(atual && pinch.dist > 0){
          var r = viewEl.getBoundingClientRect();
          var novaEscala = Math.max(1, Math.min(4, zoom.scale * (atual.dist / pinch.dist)));
          /* o ponto da imagem sob o meio dos dedos fica sob o meio dos dedos */
          var cx = (pinch.midX - r.left - zoom.tx) / zoom.scale;
          var cy = (pinch.midY - r.top - zoom.ty) / zoom.scale;
          zoom.scale = novaEscala;
          zoom.tx = (atual.midX - r.left) - cx * novaEscala;
          zoom.ty = (atual.midY - r.top) - cy * novaEscala;
          aplicarZoom();
        }
        pinch = atual;
        return;
      }
      showCursor(pos(e));
      if(dragPin){
        var pt = pos(e);
        dragPin.x = Math.max(0, Math.min(1, pt.x));
        dragPin.y = Math.max(0, Math.min(1, pt.y));
        touchPhoto(slot.key);
        drawPhotoCanvas(slot.key);
        return;
      }
      if(!drawingP || !stroke) return;
      stroke.pts.push(pos(e));
      drawPhotoCanvas(slot.key);
    });
    ["pointerup","pointercancel"].forEach(function(ev){ cv.addEventListener(ev, function(e){
      delete pointers[e.pointerId];
      if(Object.keys(pointers).length < 2) pinch = null;
      if(zoom.scale < 1.05) resetZoom();
      drawingP = false; stroke = null; dragPin = null; destravarRolagem();
    }); });
    cv.addEventListener("pointerleave", function(){ hideCursor(); destravarRolagem(); });
    /* o arraste do dedo não pode rolar a página: bloqueia o gesto de rolagem
       por toque que começa sobre a foto (o touch-action:none do CSS nem sempre
       basta no iOS quando o dedo escorrega para fora da foto) */
    viewEl.addEventListener("touchmove", function(e){ e.preventDefault(); }, {passive:false});
  }, 0);
});
document.addEventListener("click", function(e){
  var sav = e.target.closest("[data-photo-save]");
  if(sav){
    var skey = sav.dataset.photoSave;
    var sp = photos[skey];
    if(sp){
      sav.textContent = "Salvando…";
      photoComposite(skey, function(url){
        if(url){ sp.savedImg = url; sp.saved = true; }
        sav.textContent = "Salvar marcações";
        updatePhotoStatus(skey);
      });
    }
  }
  var clr = e.target.closest("[data-photo-clear]");
  if(clr){
    var p = photos[clr.dataset.photoClear];
    if(p){ p.strokes = []; p.pins = []; p.savedImg = null; touchPhoto(clr.dataset.photoClear); drawPhotoCanvas(clr.dataset.photoClear); }
  }
  var rem = e.target.closest("[data-photo-remove]");
  if(rem){
    var key = rem.dataset.photoRemove;
    delete photos[key];
    $("view_"+key).style.display = "none";
    $("act_"+key).classList.remove("show");
    $("drop_"+key).style.display = "";
    $("file_"+key).value = "";
    updatePhotoStatus(key);
  }
});

/* ============ MODO DA ETAPA 3: FOTOS OU MODELO ANATÔMICO ============ */
var modoMarcacao = "foto";
var modeloImagens = {}; /* key -> dataURL do modelo já carregado (cache) */
function resetSlotFoto(key){
  delete photos[key];
  $("view_"+key).style.display = "none";
  $("act_"+key).classList.remove("show");
  var drop = $("drop_"+key);
  if(drop) drop.style.display = "";
  var file = $("file_"+key);
  if(file) file.value = "";
  updatePhotoStatus(key);
}
function carregarModelo(){
  MODEL_SLOTS.forEach(function(slot){
    function pronta(dataUrl){
      modeloImagens[slot.key] = dataUrl;
      photos[slot.key] = { img: dataUrl, strokes: [], pins: [], saved: false, savedImg: null, modelo: true };
      showPhoto(slot.key);
    }
    if(modeloImagens[slot.key]){ pronta(modeloImagens[slot.key]); return; }
    var img = new Image();
    img.onload = function(){
      /* vira data URL para a ficha ser autossuficiente, igual a uma foto:
         o painel e o laudo abrem a imagem sem depender deste site */
      var c = document.createElement("canvas");
      c.width = img.naturalWidth; c.height = img.naturalHeight;
      c.getContext("2d").drawImage(img, 0, 0);
      pronta(c.toDataURL("image/jpeg", 0.88));
    };
    img.onerror = function(){
      var st = $("status_"+slot.key);
      st.className = "photo-status show";
      st.textContent = "Não foi possível carregar o modelo anatômico nesta cópia da ferramenta. Envie suas fotos ou abra o link principal do M.A.P.A.";
    };
    img.src = slot.img;
  });
}
function ativarModo(modo){
  if(modo === modoMarcacao) return;
  var temFoto = PHOTO_SLOTS.some(function(s){ return !!photos[s.key]; });
  var temMarcacaoModelo = MODEL_SLOTS.some(function(s){
    var p = photos[s.key];
    return p && (p.pins.length || p.strokes.length);
  });
  if(modo === "modelo" && temFoto &&
     !confirm("Trocar para o modelo anatômico apaga as fotos já enviadas nesta etapa. Continuar?")) return;
  if(modo === "foto" && temMarcacaoModelo &&
     !confirm("Trocar para fotos apaga as marcações feitas no modelo anatômico. Continuar?")) return;
  modoMarcacao = modo;
  $("modeFoto").classList.toggle("on", modo === "foto");
  $("modeModelo").classList.toggle("on", modo === "modelo");
  photoGrid.style.display = modo === "foto" ? "" : "none";
  modelGrid.style.display = modo === "modelo" ? "" : "none";
  $("photoTip").style.display = modo === "foto" ? "" : "none";
  if(modo === "modelo"){
    PHOTO_SLOTS.forEach(function(s){ resetSlotFoto(s.key); });
    carregarModelo();
  } else {
    MODEL_SLOTS.forEach(function(s){ delete photos[s.key]; updatePhotoStatus(s.key); });
  }
}
$("modeFoto").addEventListener("click", function(){ ativarModo("foto"); });
$("modeModelo").addEventListener("click", function(){ ativarModo("modelo"); });

/* ============ CÓDIGO DA FICHA — 10 caracteres alfanuméricos ============ */
/* O código é a CHAVE que cifra e abre a ficha (PBKDF2 + AES-GCM), por isso:
   - só letras e números (nada de símbolos): o paciente digita e o
     profissional digita sem erro, e o código passa limpo por WhatsApp,
     links e pelo banco (restrição codigo_formato: ^[A-Za-z0-9]{10}$);
   - sem caracteres confusos (I, l, O, 0, 1) para não trocar na digitação;
   - gerado com crypto.getRandomValues; garante ao menos 1 letra e 1 número. */
function gerarCodigoProtocolo(){
  var letras = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz";
  var numeros = "23456789";
  var todos = letras + numeros;
  function sorteiaIndice(n){
    if(window.crypto && window.crypto.getRandomValues){
      var b = new Uint32Array(1);
      window.crypto.getRandomValues(b);
      return b[0] % n;
    }
    return Math.floor(Math.random() * n);
  }
  /* garante ao menos 1 letra e 1 número */
  var chars = [letras[sorteiaIndice(letras.length)], numeros[sorteiaIndice(numeros.length)]];
  while(chars.length < 10) chars.push(todos[sorteiaIndice(todos.length)]);
  /* embaralha */
  for(var i = chars.length - 1; i > 0; i--){
    var j = sorteiaIndice(i + 1);
    var t = chars[i]; chars[i] = chars[j]; chars[j] = t;
  }
  return chars.join("");
}
var codigoAtual = gerarCodigoProtocolo();

/* ============ FICHA: COLETA ============ */
function buildFicha(){
  var ficha = {
    app: "MAPA", versao: 4,
    codigo: codigoAtual,
    enviadoEm: new Date().toISOString(),
    paciente: {
      nome: val("f_nome"), whatsapp: val("f_whats"), idade: normalizarIdade(val("f_idade")),
      sexo: val("f_sexo"), profissao: val("f_profissao"), cidade: val("f_cidade"),
      objetivo: val("f_objetivo")
    },
    dor: {
      queixa: val("d_queixa"), tempo: val("d_tempo"), inicio: val("d_inicio"),
      intensidade: +$("d_intensidade").value,
      tipo: chips("d_tipo"), frequencia: radio("d_frequencia"),
      irradia: radio("d_irradia"), irradiaOnde: val("d_irradia_onde"),
      piora: chips("d_piora"), melhora: chips("d_melhora"),
      tratamentos: chips("d_tratamentos"), exames: val("d_exames"),
      historico: val("d_historico"), saude: val("d_saude")
    },
    mapa: { alfinetes: [] }, /* alfinetes do mapa corporal antigo — só lido em fichas legadas */
    fotos: {},
    psicossocial: {
      sono: radio("p_sono"), horasSono: radio("p_horas_sono"),
      estresse: +$("p_estresse").value, medoMovimento: radio("p_medo"),
      impacto: radio("p_impacto"), humor: radio("p_humor"),
      expectativa: radio("p_expectativa"), contexto: val("p_contexto")
    },
    postura: {
      trabalho: radio("t_trabalho"), horasSentado: radio("t_sentado"),
      tela: radio("t_tela"), pausas: radio("t_pausas"), dormir: radio("t_dormir"),
      atividade: radio("t_atividade"), atividades: val("t_atividades"),
      habitos: chips("t_habitos")
    }
  };
  Object.keys(photos).forEach(function(k){
    var p = photos[k];
    var destino = k, origem = null;
    MODEL_SLOTS.forEach(function(s){ if(s.key === k){ destino = s.destino; origem = "modelo"; } });
    /* quadro do modelo sem nenhuma marcação não entra na ficha: não carrega
       informação e só pesaria no envelope cifrado */
    if(origem === "modelo" && !p.pins.length && !p.strokes.length) return;
    var entrada = { img: p.img, strokes: p.strokes, pins: p.pins, imgFinal: p.savedImg || null, marcacoesSalvas: !!p.saved };
    if(origem) entrada.origem = origem;
    ficha.fotos[destino] = entrada;
  });
  return ficha;
}
function lista(arr){ return arr && arr.length ? arr.join("; ") : "—"; }
function linha(rotulo, valor){ return rotulo + ": " + (valor ? valor : "—"); }
function fichaTexto(f){
  var L = [];
  L.push("FICHA M.A.P.A. — MODELO DE AVALIAÇÃO POSTURAL ANALÍTICA");
  if(f.codigo) L.push("Código da ficha: " + f.codigo);
  L.push("Preenchida em: " + new Date(f.enviadoEm).toLocaleString("pt-BR"));
  L.push("");
  L.push("== DADOS DO PACIENTE ==");
  L.push(linha("Nome", f.paciente.nome));
  L.push(linha("WhatsApp", f.paciente.whatsapp));
  L.push(linha("Idade", f.paciente.idade) + "   " + linha("Sexo", f.paciente.sexo));
  L.push(linha("Profissão", f.paciente.profissao));
  L.push(linha("Cidade", f.paciente.cidade));
  L.push(linha("Objetivo", f.paciente.objetivo));
  L.push("");
  L.push("== DESCRIÇÃO E HISTÓRIA DA DOR ==");
  L.push(linha("Queixa principal", f.dor.queixa));
  L.push(linha("Há quanto tempo", f.dor.tempo));
  L.push(linha("Como começou", f.dor.inicio));
  L.push("Intensidade hoje: " + f.dor.intensidade + "/10");
  L.push(linha("Tipo de dor", lista(f.dor.tipo)));
  L.push(linha("Frequência", f.dor.frequencia));
  L.push(linha("Irradiação", f.dor.irradia + (f.dor.irradiaOnde ? " — " + f.dor.irradiaOnde : "")));
  L.push(linha("Piora com", lista(f.dor.piora)));
  L.push(linha("Melhora com", lista(f.dor.melhora)));
  L.push(linha("Tratamentos anteriores", lista(f.dor.tratamentos)));
  L.push(linha("Exames", f.dor.exames));
  L.push(linha("Remédios / cirurgias / lesões", f.dor.historico));
  L.push(linha("Outras condições de saúde", f.dor.saude));
  L.push("");
  L.push("== IMAGENS E MARCAÇÕES ==");
  var nomesFotos = Object.keys(f.fotos).map(function(k){
    return tituloFoto(k, f.fotos[k]);
  });
  L.push("Imagens enviadas: " + (nomesFotos.length ? nomesFotos.join(", ") : "nenhuma"));
  var marcadas = Object.keys(f.fotos).filter(function(k){ return (f.fotos[k].pins && f.fotos[k].pins.length) || (f.fotos[k].strokes && f.fotos[k].strokes.length); });
  L.push("Imagens com pontos ou áreas de dor marcados pelo paciente: " + marcadas.length);
  var salvas = Object.keys(f.fotos).filter(function(k){ return f.fotos[k].imgFinal; }).length;
  if(salvas) L.push("Imagens com marcações salvas e gravadas: " + salvas);
  L.push("");
  L.push("== PSICOFÍSICO E SOCIAL ==");
  L.push(linha("Sono", f.psicossocial.sono));
  L.push(linha("Horas de sono", f.psicossocial.horasSono));
  L.push("Estresse: " + f.psicossocial.estresse + "/10");
  L.push(linha("Medo de movimento", f.psicossocial.medoMovimento));
  L.push(linha("Impacto da dor na vida", f.psicossocial.impacto));
  L.push(linha("Humor", f.psicossocial.humor));
  L.push(linha("Expectativa de melhora", f.psicossocial.expectativa));
  L.push(linha("Contexto", f.psicossocial.contexto));
  L.push("");
  L.push("== PADRÕES POSTURAIS DO DIA A DIA ==");
  L.push(linha("Trabalho", f.postura.trabalho));
  L.push(linha("Horas sentado/dia", f.postura.horasSentado));
  L.push(linha("Tempo de tela (cabeça baixa)", f.postura.tela));
  L.push(linha("Pausas durante o dia", f.postura.pausas));
  L.push(linha("Posição de dormir", f.postura.dormir));
  L.push(linha("Atividade física", f.postura.atividade));
  L.push(linha("Atividades praticadas", f.postura.atividades));
  L.push(linha("Hábitos posturais", lista(f.postura.habitos)));
  return L.join("\n");
}
function renderReview(){
  $("reviewBox").textContent = fichaTexto(buildFicha());
}

/* ============ CODIFICAÇÃO DA FICHA ============ */
/* O código de 10 caracteres é a CHAVE da ficha: ele cifra (no envio) e
   abre (no painel). Com ele, o profissional busca a ficha no banco e
   descriptografa. Sem ele, o envelope é só ruído cifrado. */
function ehSoCodigoCurto(texto){
  var t = (texto || "").trim();
  if(!t || t.length > 20) return false;
  if(t.indexOf("MAPA") >= 0 || t.indexOf("{") >= 0) return false;
  /* 10 caracteres alfanuméricos, com ou sem espaços */
  return /^[A-Za-z0-9]{10}$/.test(t.replace(/\s+/g, ""));
}
/* Extrai o código de 10 caracteres de uma mensagem colada (a mensagem de
   reserva traz o código curto junto com o código longo). */
function extrairCodigoCurto(texto){
  var t = String(texto || "");
  var m = t.match(/c[óo]digo[^:\n]{0,40}:\s*([A-Za-z0-9]{10})/i);
  if(m) return m[1];
  var linhas = t.split(/\n/);
  for(var i = 0; i < linhas.length; i++){
    var s = linhas[i].trim();
    if(/^[A-Za-z0-9]{10}$/.test(s)) return s;
  }
  return null;
}
function extrairCodigoCompleto(texto){
  /* Aceita o código puro, o código quebrado em linhas pelo WhatsApp e a
     mensagem inteira colada pelo paciente (encontra o MAPA.… dentro dela). */
  var t = String(texto || "").replace(/^\uFEFF/, "");
  /* continuações só entram se forem trechos longos (linhas quebradas na cópia),
     para um texto curto depois do código não corromper a leitura */
  var m = t.match(/MAPA[123]\.[A-Za-z0-9+/=_-]+(?:\s*[A-Za-z0-9+/=_-]{20,})*/);
  if(m) return m[0].replace(/\s+/g, "");
  return t.trim();
}
async function decodeFicha(raw, codigoChave){
  var code = extrairCodigoCompleto(raw);
  if(code.indexOf("MAPA3.") === 0){
    var chave = codigoChave || extrairCodigoCurto(raw);
    if(!chave) throw new Error("codigo-chave-ausente");
    return decryptFichaCode(code, chave);
  }
  if(code.indexOf("MAPA2.") === 0){
    var errAntigo = new Error("formato-antigo");
    errAntigo.formatoAntigo = true;
    throw errAntigo;
  }
  if(code.indexOf("MAPA1.") === 0){
    var payload = code.slice(6).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    while(payload.length % 4) payload += "=";
    try {
      var legado = JSON.parse(decodeURIComponent(escape(atob(payload))));
      legado._semCriptografia = true;
      return legado;
    } catch(e){
      var err = new Error("codigo-incompleto");
      err.codigoIncompleto = true;
      throw err;
    }
  }
  /* arquivo .mapa ou JSON colado como texto */
  var parsed = JSON.parse(code);
  if(parsed && typeof parsed === "object" && parsed.v === 4 && parsed.salt){
    /* envelope MAPA3 salvo como JSON: reconstrói o código e descriptografa */
    var chave2 = codigoChave || extrairCodigoCurto(raw);
    if(!chave2) throw new Error("codigo-chave-ausente");
    return decryptFichaCode("MAPA3." + b64uEncode(utf8Encode(JSON.stringify(parsed))), chave2);
  }
  if(parsed && parsed.paciente) parsed._semCriptografia = true;
  return parsed;
}
function downloadBlob(blob, filename){
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a); a.click();
  setTimeout(function(){ URL.revokeObjectURL(a.href); a.remove(); }, 400);
}
/* Nome seguro para arquivo: sem acentos, sem espaços, sem / \ .. etc. */
function slugNome(n){
  return (n || "paciente").normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-zA-Z0-9]+/g,"-").toLowerCase();
}
function nomeArquivo(f){
  return "ficha-mapa-" + slugNome(f.paciente.nome) + ".mapa";
}

/* ============ EXPORTAR IMAGENS DO MAPA / FOTOS ============ */
function photoComposite(key, cb){
  var p = photos[key]; if(!p) return cb(null);
  var img = new Image();
  img.onload = function(){
    var c = document.createElement("canvas");
    c.width = img.naturalWidth; c.height = img.naturalHeight;
    var ctx = c.getContext("2d");
    ctx.drawImage(img, 0, 0);
    if(!canvasTemConteudo(c)){
      /* o desenho da foto saiu em branco: tenta de novo uma vez; se continuar
         em branco, não grava uma imagem preta — devolve null e a ficha mantém
         a foto original + os marcadores, que o painel desenha por cima */
      ctx.clearRect(0, 0, c.width, c.height);
      ctx.drawImage(img, 0, 0);
      if(!canvasTemConteudo(c)) return cb(null);
    }
    drawHeat(ctx, p.strokes, c.width, c.height);
    p.pins.forEach(function(pin, i){
      desenharAlfinete(ctx, pin.x*c.width, pin.y*c.height, c.width*0.022 + 6, i+1);
    });
    cb(c.toDataURL("image/jpeg", 0.85));
  };
  img.onerror = function(){ cb(null); };
  img.src = p.img;
}

/* ============ PDF (paciente) ============ */
function gerarPdfFicha(f, cb){
  if(!window.jspdf || !window.jspdf.jsPDF){ cb(false); return; }
  try {
    var doc = new window.jspdf.jsPDF({ unit:"mm", format:"a4" });
    var W = 210, M = 16, y = 18;
    doc.setFont("helvetica", "bold"); doc.setFontSize(17);
    doc.setTextColor(14,124,116);
    doc.text("Ficha M.A.P.A. — Modelo de Avaliação Postural Analítica", M, y); y += 7;
    doc.setFontSize(10.5); doc.setFont("helvetica", "normal"); doc.setTextColor(60,60,60);
    var lines = doc.splitTextToSize(fichaTexto(f), W - M*2);
    lines.forEach(function(ln){
      if(y > 282){ doc.addPage(); y = 18; }
      doc.text(ln, M, y); y += 5.2;
    });
    var keys = Object.keys(f.fotos);
    function nextPhoto(i){
      if(i >= keys.length){ doc.save(nomeArquivo(f).replace(".mapa",".pdf")); cb(true); return; }
      var key = keys[i];
      var chaveFoto = key;
      var saved = photos[key];
      if(!saved){ MODEL_SLOTS.forEach(function(s){ if(s.destino === key && photos[s.key]){ saved = photos[s.key]; chaveFoto = s.key; } }); }
      if(!saved){ return nextPhoto(i+1); }
      var comFoto = function(dataUrl){
        if(dataUrl){
          doc.addPage();
          doc.setFont("helvetica","bold"); doc.setFontSize(13); doc.setTextColor(14,124,116);
          doc.text(tituloFoto(key, f.fotos[key]), M, 18);
          var img2 = new Image();
          img2.onload = function(){
            var w = 150, h = w * img2.naturalHeight / img2.naturalWidth;
            if(h > 250){ h = 250; w = h * img2.naturalWidth / img2.naturalHeight; }
            doc.addImage(dataUrl, "JPEG", (W-w)/2, 26, w, h);
            nextPhoto(i+1);
          };
          img2.src = dataUrl;
        } else nextPhoto(i+1);
      };
      if(saved.savedImg) comFoto(saved.savedImg);
      else photoComposite(chaveFoto, comFoto);
    }
    nextPhoto(0);
  } catch(e){ cb(false); }
}

/* ============ BANCO CENTRAL (Supabase — v4) ============ */
/* A ficha continua CIFRADA no navegador do paciente (MAPA3). O que o banco
   guarda é só o envelope cifrado — o servidor nunca vê respostas ou fotos.
   Com o banco ativo, o paciente só precisa enviar o código de 10 caracteres:
   o profissional digita o código no painel e a ficha abre, porque o código
   é a chave que descriptografa (PBKDF2 + AES-GCM). O banco está sempre ativo
   nesta versão (URL e chave anon fixas); o arquivo .mapa / código completo
   continua valendo como reserva se o banco falhar. A chave anon é pública
   por desenho: ela só permite guardar uma ficha cifrada e buscar por código
   exato — ela NÃO abre nenhuma ficha. Nunca coloque a chave service_role aqui.
   PROXY (v4.1, 10/dez/2026): o navegador NÃO fala direto com o Supabase —
   o host dele resolve para 198.18.192.34 (faixa tratada como bogon por
   várias redes) e o fetch é recusado na hora, antes de sair do aparelho
   (confirmado no iPhone e no navegador de teste). O site fala com o proxy
   netlify/functions/mapa-proxy.js, na mesma origem, e o proxy repassa ao
   Supabase. Todos os caminhos abaixo continuam iguais — só a base mudou. */
var SUPABASE_URL = "/.netlify/functions/mapa-proxy";
var SUPABASE_ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Inp0cXRxaWRyaWFscGFqamJtaGN6Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTY4NTQ4NjIsImV4cCI6MjExMjQzMDg2Mn0.502roUGLxhn0Cxf1rDmhi6hnE4qi5OrsUl3UK14rNRc";
var BANCO_ATIVO = SUPABASE_URL.indexOf("SEU-PROJETO") < 0 && SUPABASE_ANON_KEY.indexOf("SUA-CHAVE") < 0;
function sbHeaders(extra){
  var h = { "apikey": SUPABASE_ANON_KEY, "Authorization": "Bearer " + SUPABASE_ANON_KEY, "Content-Type": "application/json" };
  if(extra) for(var k in extra) h[k] = extra[k];
  return h;
}
/* fetch com limite de tempo: sem isso, uma conexão que trava (como a do
   navegador de teste, que ficou pendurada sem responder) deixa o paciente
   esperando para sempre. Aos 20s a tentativa é abortada e quem chamou
   decide (o envio tenta de novo uma vez; a busca/login mostra o erro). */
function fetchComTimeout(url, opts, ms){
  if(!("AbortController" in window)) return fetch(url, opts);
  var ctrl = new AbortController();
  var timer = setTimeout(function(){ ctrl.abort(); }, ms || 20000);
  opts = opts || {};
  opts.signal = ctrl.signal;
  return fetch(url, opts).then(function(r){ clearTimeout(timer); return r; }, function(e){ clearTimeout(timer); throw e; });
}
function guardarFichaNoBanco(codigo, envelope){
  if(!BANCO_ATIVO) return Promise.resolve({ ok:false, motivo:"banco-desativado" });
  var tentativas = 0;
  function tenta(){
    tentativas++;
    return fetchComTimeout(SUPABASE_URL + "/rest/v1/fichas", {
      method:"POST", headers: sbHeaders({ "Prefer": "return=minimal" }),
      body: JSON.stringify({ codigo: codigo, envelope: envelope })
    }, 20000).then(function(r){
      if(r.ok) return { ok:true };
      /* 409 = uma ficha com este código já está guardada (a primeira
         tentativa chegou ao banco mas a resposta se perdeu, ou o paciente
         tocou em enviar duas vezes). A ficha está no banco: é sucesso. */
      if(r.status === 409) return { ok:true };
      if(r.status >= 500 && tentativas < 2) return esperaETenta();
      return r.text().then(function(){ return { ok:false, motivo:"http-" + r.status }; });
    }).catch(function(){
      if(tentativas < 2) return esperaETenta();
      return { ok:false, motivo:"rede" };
    });
  }
  function esperaETenta(){
    return new Promise(function(res){ setTimeout(function(){ tenta().then(res); }, 1500); });
  }
  return tenta();
}
function buscarFichaNoBanco(codigo){
  if(!BANCO_ATIVO) return Promise.resolve({ ok:false, motivo:"banco-desativado" });
  if(!__sbAccessToken || !__sbSessao) return Promise.resolve({ ok:false, motivo:"nao-logado" });
  return fetchComTimeout(SUPABASE_URL + "/rest/v1/rpc/buscar_ficha", {
    method:"POST", headers: sbHeadersAuth(),
    body: JSON.stringify({ p_codigo: codigo, p_sessao: __sbSessao })
  }, 20000).then(function(r){
    if(r.status === 401) return { ok:false, motivo:"nao-logado" };
    if(!r.ok) return { ok:false, motivo:"http-" + r.status };
    return r.json().then(function(envelope){
      if(!envelope) return { ok:false, motivo:"nao-encontrada" };
      return { ok:true, envelope: envelope };
    });
  }).catch(function(){ return { ok:false, motivo:"rede" }; });
}
function verificarSessaoPro(){
  if(!BANCO_ATIVO || !__sbSessao) return Promise.resolve(false);
  return sbRpc("sessao_valida", { p_sessao: __sbSessao }, true).then(function(r){
    return r.ok ? r.json() : false;
  }).catch(function(){ return false; });
}

/* ============ LOGIN DO PROFISSIONAL (Supabase Auth — v4/v5.2) ============ */
/* Acesso do profissional: desde a v5.2 há cadastro no próprio site (botão
   "Cadastre-se como profissional") e o cadastro público está ativado no
   Supabase Auth — decisão do usuário. Qualquer pessoa pode criar uma conta,
   mas a conta só dá acesso ao painel e à busca por código: a ficha só abre
   com o código de 10 caracteres do paciente. E-mail único é garantido pelo
   Supabase Auth. Sessão única é garantida pelo banco: um novo login invalida
   a sessão anterior, então a mesma conta não fica aberta em dois lugares ao
   mesmo tempo. Após 3 tentativas erradas com o mesmo e-mail, a conta fica
   bloqueada por 15 minutos. Token e sessão ficam só em memória — fechar a
   página encerra o acesso. */
var __sbAccessToken = null;
var __sbSessao = null;
var __proEmail = "";
function sbHeadersAuth(){
  var h = sbHeaders();
  if(__sbAccessToken) h["Authorization"] = "Bearer " + __sbAccessToken;
  return h;
}
function sbRpc(nome, corpo, comAuth){
  return fetchComTimeout(SUPABASE_URL + "/rest/v1/rpc/" + nome, {
    method:"POST", headers: comAuth ? sbHeadersAuth() : sbHeaders(),
    body: JSON.stringify(corpo || {})
  });
}
function fmtHoraBloqueio(iso){
  try { return new Date(iso).toLocaleTimeString("pt-BR", { hour:"2-digit", minute:"2-digit" }); }
  catch(e){ return ""; }
}
/* Depois do login/cadastro: limpa as falhas e abre a sessão única do
   profissional. Usado pelo login e pelo cadastro. */
function iniciarSessaoPro(email){
  return sbRpc("registrar_login_ok", { p_email: email }).then(function(){
    return sbRpc("iniciar_sessao_profissional", {}, true);
  }).then(function(r){ return r.json(); }).then(function(sessao){
    __sbSessao = sessao;
    return { ok:true };
  }).catch(function(){ return { ok:false, motivo:"sessao" }; });
}
function proLogin(email, senha){
  email = (email || "").trim().toLowerCase();
  if(!BANCO_ATIVO) return Promise.resolve({ ok:false, motivo:"banco-desativado" });
  if(!email || !senha) return Promise.resolve({ ok:false, motivo:"vazio" });
  return sbRpc("verificar_bloqueio_login", { p_email: email }).then(function(r){
    return r.ok ? r.json() : null;
  }).then(function(bloqueadoAte){
    if(bloqueadoAte) return { ok:false, motivo:"bloqueado", ate: bloqueadoAte };
    return fetchComTimeout(SUPABASE_URL + "/auth/v1/token?grant_type=password", {
      method:"POST",
      headers: { "apikey": SUPABASE_ANON_KEY, "Authorization": "Bearer " + SUPABASE_ANON_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ email: email, password: senha })
    }).then(function(r){ return r.json().then(function(j){ return { status: r.status, body: j }; }); });
  }).then(function(res){
    if(!res || res.motivo === "bloqueado") return res;
    if(res.status !== 200 || !res.body.access_token){
      return sbRpc("registrar_falha_login", { p_email: email }).then(function(r){
        return r.json().then(function(ate){
          return { ok:false, motivo: ate ? "bloqueado" : "credenciais", ate: ate };
        }).catch(function(){ return { ok:false, motivo:"credenciais" }; });
      }).catch(function(){ return { ok:false, motivo:"credenciais" }; });
    }
    __sbAccessToken = res.body.access_token;
    __proEmail = email;
    return iniciarSessaoPro(email);
  }).catch(function(){ return { ok:false, motivo:"rede" }; });
}
function proLogout(){
  __sbAccessToken = null; __sbSessao = null; __proEmail = "";
  mostrarLoginPro();
}
function proRecuperarSenha(email){
  email = (email || "").trim().toLowerCase();
  if(!BANCO_ATIVO || !email) return Promise.resolve({ ok:false });
  return fetchComTimeout(SUPABASE_URL + "/auth/v1/recover", {
    method:"POST",
    headers: { "apikey": SUPABASE_ANON_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ email: email })
  }).then(function(r){ return { ok: r.ok }; }).catch(function(){ return { ok:false }; });
}
/* Cadastro do profissional (v5.2): cria a conta pelo Supabase Auth via proxy.
   Retorna {ok:true, logado:true} quando a conta já nasce ativa (o Supabase
   devolve a sessão na hora), {ok:true, logado:false, confirmarEmail:true}
   quando o projeto exige confirmação por e-mail, e {ok:false, motivo:
   "ja-existe"} quando o e-mail já tem conta — aí o caminho é Entrar ou
   "Esqueci a senha", não criar outra. */
function proCadastrar(email, senha){
  email = (email || "").trim().toLowerCase();
  if(!BANCO_ATIVO) return Promise.resolve({ ok:false, motivo:"banco-desativado" });
  if(!email || !senha) return Promise.resolve({ ok:false, motivo:"vazio" });
  return fetchComTimeout(SUPABASE_URL + "/auth/v1/signup", {
    method:"POST",
    headers: { "apikey": SUPABASE_ANON_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ email: email, password: senha })
  }).then(function(r){ return r.json().then(function(j){ return { status: r.status, body: j || {} }; }); })
  .then(function(res){
    var j = res.body;
    var texto = (j.msg || j.message || j.error_description || j.error || "").toString();
    if(/already registered|already exists|user already/i.test(texto)){
      return { ok:false, motivo:"ja-existe" };
    }
    if(res.status !== 200 && res.status !== 201){
      return { ok:false, motivo:"erro" };
    }
    if(j.access_token){
      __sbAccessToken = j.access_token;
      __proEmail = email;
      return iniciarSessaoPro(email).then(function(r){
        return r.ok ? { ok:true, logado:true } : r;
      });
    }
    /* sem access_token: a conta foi criada mas precisa de confirmação por e-mail */
    return { ok:true, logado:false, confirmarEmail:true };
  }).catch(function(){ return { ok:false, motivo:"rede" }; });
}
function mostrarLoginPro(){
  var l = $("proLogin"); if(l) l.style.display = "";
  var p = $("proPanel"); if(p) p.style.display = "none";
  var s = $("proSessaoInfo"); if(s) s.style.display = "none";
}
function mostrarPainelPro(){
  var l = $("proLogin"); if(l) l.style.display = "none";
  var p = $("proPanel"); if(p) p.style.display = "";
  var s = $("proSessaoInfo"); if(s){ s.style.display = ""; s.textContent = "Logado como " + __proEmail + " — sessão única: se esta conta entrar em outro lugar, esta sessão é encerrada."; }
}
/* ---- Liga os botões da tela de login ---- */
var __recoveryToken = null;
(function(){
  var btn = $("proLoginBtn");
  if(btn) btn.addEventListener("click", function(){
    var email = $("proLoginEmail") ? $("proLoginEmail").value : "";
    var senha = $("proLoginSenha") ? $("proLoginSenha").value : "";
    var msgEl = $("proLoginMsg");
    function erro(t){ if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = t; } }
    if(!email.trim() || !senha){ erro("Informe o e-mail e a senha do profissional."); return; }
    if(msgEl){ msgEl.className = "form-msg"; msgEl.textContent = "Verificando…"; }
    btn.disabled = true;
    proLogin(email, senha).then(function(res){
      btn.disabled = false;
      if(res.ok){ mostrarPainelPro(); return; }
      if(res.motivo === "bloqueado") erro("Conta bloqueada após 3 tentativas erradas. Tente de novo após " + fmtHoraBloqueio(res.ate) + " — ou use “Esqueci a senha”.");
      else if(res.motivo === "credenciais") erro("E-mail ou senha incorretos. Confira e tente de novo.");
      else if(res.motivo === "banco-desativado") erro("O banco do M.A.P.A. ainda não foi ativado.");
      else erro("Não consegui falar com o servidor de login agora. Tente de novo em instantes.");
    });
  });
  var esc = $("proEsqueciBtn");
  if(esc) esc.addEventListener("click", function(){
    var email = $("proLoginEmail") ? $("proLoginEmail").value : "";
    var msgEl = $("proLoginMsg");
    if(!email.trim()){ if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = "Digite o seu e-mail acima e toque em “Esqueci a senha” de novo."; } return; }
    proRecuperarSenha(email).then(function(res){
      if(msgEl){
        msgEl.className = "form-msg " + (res.ok ? "ok" : "err");
        msgEl.textContent = res.ok
          ? "Link de redefinição enviado para " + email.trim() + ". Abra o e-mail e siga o link para criar uma nova senha."
          : "Não consegui enviar o link agora. Confira o e-mail e tente de novo.";
      }
    });
  });
  /* ---- Cadastro do profissional (v5.2) ---- */
  function mostrarCadastroPro(mostrar){
    var l = $("proLogin"); if(l) l.style.display = mostrar ? "none" : "";
    var c = $("proCadastroWrap"); if(c) c.style.display = mostrar ? "" : "none";
    if(mostrar){
      var eLogin = $("proLoginEmail") ? $("proLoginEmail").value : "";
      var eCad = $("proCadastroEmail");
      if(eCad && eLogin.trim()) eCad.value = eLogin.trim();
      var m = $("proCadastroMsg"); if(m){ m.className = "form-msg"; m.textContent = ""; }
    }
  }
  var cadBtn = $("proCadastroBtn");
  if(cadBtn) cadBtn.addEventListener("click", function(){ mostrarCadastroPro(true); });
  var cadVoltar = $("proCadastroVoltarBtn");
  if(cadVoltar) cadVoltar.addEventListener("click", function(){ mostrarCadastroPro(false); });
  var criarBtn = $("proCriarContaBtn");
  if(criarBtn) criarBtn.addEventListener("click", function(){
    var email = $("proCadastroEmail") ? $("proCadastroEmail").value : "";
    var senha = $("proCadastroSenha") ? $("proCadastroSenha").value : "";
    var senha2 = $("proCadastroSenha2") ? $("proCadastroSenha2").value : "";
    var msgEl = $("proCadastroMsg");
    function erro(t){ if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = t; } }
    function ok(t){ if(msgEl){ msgEl.className = "form-msg ok"; msgEl.textContent = t; } }
    if(!email.trim() || email.indexOf("@") < 1){ erro("Informe um e-mail válido."); return; }
    if(!senha || senha.length < 8){ erro("A senha precisa ter pelo menos 8 caracteres."); return; }
    if(senha !== senha2){ erro("As duas senhas não conferem — digite a mesma senha nos dois campos."); return; }
    if(msgEl){ msgEl.className = "form-msg"; msgEl.textContent = "Criando a sua conta…"; }
    criarBtn.disabled = true;
    proCadastrar(email, senha).then(function(res){
      criarBtn.disabled = false;
      if(res.ok && res.logado){ mostrarPainelPro(); return; }
      if(res.ok && res.confirmarEmail){
        ok("Conta criada! Enviamos um e-mail de confirmação para " + email.trim() + ". Abra o e-mail e toque no link para ativar a conta; depois volte aqui e entre com o e-mail e a senha. Se o link não abrir no celular, abra-o no computador — ou peça ao BIMO o link pelo site.");
        return;
      }
      if(res.motivo === "ja-existe") erro("Já existe uma conta com este e-mail. Toque em “Voltar ao login” e entre com a sua senha — ou use “Esqueci a senha” no login para criar uma nova.");
      else if(res.motivo === "banco-desativado") erro("O banco do M.A.P.A. ainda não foi ativado.");
      else erro("Não consegui criar a conta agora. Confira o e-mail e tente de novo em instantes.");
    });
  });
  var sair = $("proLogoutBtn");
  if(sair) sair.addEventListener("click", function(){ proLogout(); });
  var salvar = $("proSalvarSenhaBtn");
  if(salvar) salvar.addEventListener("click", function(){
    var nova = $("proNovaSenha") ? $("proNovaSenha").value : "";
    var msgEl = $("proNovaSenhaMsg");
    if(!__recoveryToken){ if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = "Link inválido ou expirado. Peça um novo em “Esqueci a senha”."; } return; }
    if(!nova || nova.length < 8){ if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = "A nova senha precisa ter pelo menos 8 caracteres."; } return; }
    fetchComTimeout(SUPABASE_URL + "/auth/v1/user", {
      method:"PUT",
      headers: { "apikey": SUPABASE_ANON_KEY, "Authorization": "Bearer " + __recoveryToken, "Content-Type": "application/json" },
      body: JSON.stringify({ password: nova })
    }).then(function(r){
      if(msgEl){
        msgEl.className = "form-msg " + (r.ok ? "ok" : "err");
        msgEl.textContent = r.ok ? "Senha alterada. Agora entre com o e-mail e a nova senha." : "Não consegui alterar a senha. Peça um novo link em “Esqueci a senha”.";
      }
      if(r.ok){ __recoveryToken = null; var w = $("proNovaSenhaWrap"); if(w) w.style.display = "none"; mostrarLoginPro(); }
    }).catch(function(){
      if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = "Não consegui falar com o servidor agora. Tente de novo."; }
    });
  });
  /* Link de redefinição de senha OU de convite (chega por e-mail): abre a criação/troca de senha. */
  try {
    var hash = (location.hash || "").replace(/^#/, "");
    var params = {};
    hash.split("&").forEach(function(par){
      var kv = par.split("=");
      if(kv[0]) params[decodeURIComponent(kv[0])] = decodeURIComponent(kv[1] || "");
    });
    if((params.type === "recovery" || params.type === "invite") && params.access_token){
      __recoveryToken = params.access_token;
      setMode(true);
      var w = $("proNovaSenhaWrap"); if(w) w.style.display = "";
      var l = $("proLogin"); if(l) l.style.display = "none";
    }
  } catch(e){ /* sem link de recuperação: segue o fluxo normal */ }
})();

/* ============ ENVIO (paciente) ============ */
var fichaAtual = null;
$("sendBtn").addEventListener("click", function(){
  var msg = $("sendMsg");
  msg.className = "form-msg";
  if(!$("f_nome").value.trim()){
    msg.classList.add("err");
    msg.textContent = "Falta o seu nome — volte à etapa 1 para preencher.";
    goStep(1); return;
  }
  if(!$("consentBox").checked){
    msg.classList.add("err");
    msg.textContent = "Marque a autorização acima para gerar a sua ficha.";
    return;
  }
  fichaAtual = buildFicha();
  var codigoCifradoAtual = "";
  /* versão leve das fotos para o código copiável: reduz a foto original E a foto
     com as marcações gravadas — sem isso o código ficava gigante, era truncado
     no envio e a foto chegava quebrada (fundo escuro) ao profissional */
  var leve = JSON.parse(JSON.stringify(fichaAtual));
  var keys = Object.keys(leve.fotos);
  var done = 0;
  async function finish(){
    try {
      codigoCifradoAtual = await encryptFicha(leve, fichaAtual.codigo || codigoAtual);
    } catch(e){
      msg.classList.add("err");
      msg.textContent = "Não consegui criptografar a ficha neste navegador (a criptografia precisa de uma conexão segura — abra pelo link https do M.A.P.A.). Tente de novo pelo link, não pelo arquivo baixado.";
      return;
    }
    window.__codigoCifradoAtual = codigoCifradoAtual;
    window.__fichaGuardadaNoBanco = false;
    $("protocolCode").textContent = fichaAtual.codigo || codigoAtual;
    $("fichaCode").value = codigoCifradoAtual;
    $("fichaOut").style.display = "";
    $("fichaOut").scrollIntoView({ behavior:"smooth", block:"center" });
    msg.classList.add("ok");
    msg.textContent = "Avaliação registrada e criptografada! Guardando no banco seguro…";
    guardarFichaNoBanco(fichaAtual.codigo || codigoAtual, codigoCifradoAtual).then(function(res){
      var hint = $("protocolHint");
      if(res.ok){
        window.__fichaGuardadaNoBanco = true;
        msg.textContent = "Avaliação registrada e guardada com segurança! Agora é só enviar o código de 10 caracteres acima no WhatsApp — o profissional digita o código no painel e a sua ficha abre. Não precisa mandar o código longo nem o arquivo.";
        if(hint) hint.innerHTML = "Guarde este código: <strong>é só com ele que o profissional abre a sua ficha</strong>. A ficha fica guardada cifrada por até 30 dias. O arquivo .mapa e o código completo aqui embaixo continuam valendo como reserva, caso o banco esteja fora do ar.";
        var introOk = $("fichaOutIntro");
        if(introOk) introOk.innerHTML = "Envie ao profissional <strong>só o código de 10 caracteres</strong> acima — é só com ele que a sua ficha abre no painel dele. <strong>Envie só no privado do Cyan, nunca em grupo. Depois que ele confirmar o recebimento, apague o arquivo .mapa e o PDF do seu celular.</strong>";
      } else if(res.motivo === "banco-desativado"){
        msg.textContent = "Avaliação registrada e criptografada! O banco não está ativo — envie ao profissional o arquivo .mapa anexado no WhatsApp ou a mensagem completa (botão acima), junto com o código de 10 caracteres: o código é a chave que abre a ficha. Só o profissional, com esse código, consegue abrir.";
        var introOff = $("fichaOutIntro");
        if(introOff) introOff.innerHTML = "Envie a ficha ao profissional de uma destas formas (o arquivo ou o código cifrado), junto com o código de 10 caracteres — o código é a chave que abre a ficha. <strong>Envie só no privado do Cyan, nunca em grupo. Depois que ele confirmar o recebimento, apague o arquivo .mapa e o PDF do seu celular.</strong>";
      } else {
        msg.textContent = "Avaliação registrada e criptografada! Não consegui guardar a ficha no banco agora — envie ao profissional o arquivo .mapa anexado no WhatsApp ou a mensagem completa (botão acima), junto com o código de 10 caracteres: o código é a chave que abre a ficha. Só o profissional, com esse código, consegue abrir.";
        if(hint) hint.innerHTML = "Este código de 10 caracteres é a chave da sua ficha: o profissional digita ele no painel para abrir a sua avaliação. Para abrir, envie junto o <strong>arquivo .mapa cifrado</strong> ou o <strong>código completo cifrado</strong> aqui embaixo.";
        var introFalha = $("fichaOutIntro");
        if(introFalha) introFalha.innerHTML = "O banco não guardou a ficha desta vez — envie a ficha ao profissional de uma destas formas (o arquivo ou o código cifrado), junto com o código de 10 caracteres. <strong>Envie só no privado do Cyan, nunca em grupo. Depois que ele confirmar o recebimento, apague o arquivo .mapa e o PDF do seu celular.</strong>";
      }
    });
  }
  if(!keys.length) return finish();
  keys.forEach(function(k){
    var foto = leve.fotos[k];
    /* reduz a foto original e a foto com marcações gravadas separadamente; se uma
       redução sair em branco, a original é mantida — a foto boa nunca é apagada
       por uma versão preta (antes as duas viravam a mesma imagem reduzida) */
    var campos = [];
    if(foto.img) campos.push("img");
    if(foto.imgFinal) campos.push("imgFinal");
    if(!campos.length){ if(++done === keys.length) finish(); return; }
    var restam = campos.length;
    campos.forEach(function(campo){
      downscale(foto[campo], 480, function(pequena){
        foto[campo] = pequena;
        if(--restam === 0 && ++done === keys.length) finish();
      });
    });
  });
});
$("dlFichaBtn").addEventListener("click", function(){
  if(!fichaAtual || !window.__codigoCifradoAtual) return;
  downloadBlob(new Blob([window.__codigoCifradoAtual], {type:"text/plain"}), nomeArquivo(fichaAtual));
});
$("copyCodeBtn").addEventListener("click", function(){
  var ta = $("fichaCode");
  ta.select(); ta.setSelectionRange(0, ta.value.length);
  function ok(){ $("copyCodeBtn").textContent = "Código completo copiado ✓"; setTimeout(function(){ $("copyCodeBtn").textContent = "Copiar só o código completo da ficha"; }, 2500); }
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(ta.value).then(ok, function(){ document.execCommand("copy"); ok(); });
  } else { document.execCommand("copy"); ok(); }
});
$("copyShareMsgBtn").addEventListener("click", function(){
  if(!fichaAtual) return;
  var btn = $("copyShareMsgBtn");
  var textoMsg;
  if(window.__fichaGuardadaNoBanco){
    textoMsg =
      "Olá, Cyan! Minha ficha M.A.P.A. está pronta.\n" +
      "Código da ficha (10 caracteres): " + (fichaAtual.codigo || codigoAtual) + "\n" +
      "É só digitar esse código no painel do profissional para abrir a minha avaliação.";
  } else {
    textoMsg =
      "Minha ficha M.A.P.A. está pronta.\n" +
      "Código da ficha (10 caracteres — é a chave que abre a avaliação): " + (fichaAtual.codigo || codigoAtual) + "\n\n" +
      "Código completo CIFRADO da ficha (só abre com o código de 10 caracteres acima):\n" +
      (window.__codigoCifradoAtual || $("fichaCode").value);
  }
  function okMsg(){ btn.textContent = "Mensagem copiada ✓ — agora cole no WhatsApp"; setTimeout(function(){ btn.textContent = "Copiar mensagem completa para o WhatsApp"; }, 3000); }
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(textoMsg).then(okMsg, function(){
      var ta = $("fichaCode"); var original = ta.value; ta.value = textoMsg; ta.select(); document.execCommand("copy"); ta.value = original; okMsg();
    });
  } else {
    var ta2 = $("fichaCode"); var original = ta2.value; ta2.value = textoMsg; ta2.select(); document.execCommand("copy"); ta2.value = original; okMsg();
  }
});
$("dlPdfBtn").addEventListener("click", function(){
  if(!fichaAtual) return;
  gerarPdfFicha(fichaAtual, function(okPdf){
    if(!okPdf){
      downloadBlob(new Blob(["<!doctype html><meta charset='utf-8'><pre style='font-family:sans-serif; white-space:pre-wrap;'>" +
        escHtml(fichaTexto(fichaAtual)) + "</pre>"], {type:"text/html"}),
        nomeArquivo(fichaAtual).replace(".mapa",".html"));
    }
  });
});

/* ============ PAINEL DO PROFISSIONAL ============ */
var proFicha = null;
function msgEm(el, text, okFlag){
  var m = $(el);
  m.className = "form-msg " + (okFlag ? "ok" : "err");
  m.textContent = text;
}
function proMsgShow(text, okFlag){ msgEm("proMsg", text, okFlag); }
function drawAnnotCanvas(ctx, strokes, pins, W, H){
  drawHeat(ctx, strokes || [], W, H);
  (pins || []).forEach(function(pin, i){
    var x = (pin.x <= 1 ? pin.x : pin.x/100) * W;
    var y = (pin.y <= 1 ? pin.y : pin.y/100) * H;
    desenharAlfinete(ctx, x, y, W * 0.035 + 5, pin.id || (i+1));
  });
}
function escHtml(s){
  return String(s == null ? "" : s).replace(/[&<>"']/g, function(c){
    return { "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c];
  });
}
function renderProPhotos(){
  var grid = $("proPhotoGrid"); grid.innerHTML = "";
  var keys = Object.keys(proFicha.fotos || {});
  $("proPhotoEmpty").style.display = keys.length ? "none" : "";
  keys.forEach(function(k){
    var f = proFicha.fotos[k];
    var nPins = (f.pins || []).length, nAreas = (f.strokes || []).length;
    var box = document.createElement("div");
    box.className = "photo-slot";
    box.innerHTML = '<header><strong>' + escHtml(tituloFoto(k, f)) + '</strong></header>' +
      '<div class="photo-view" style="margin:0 14px;"><img alt="Foto do paciente — ' + escHtml(k) + '" /><canvas width="800" height="1000" style="display:none;"></canvas></div>' +
      '<div class="photo-caption">' +
        (f.imgFinal ? "Imagem com as marcações já gravadas pelo paciente." : "Imagem original com os marcadores desenhados por cima.") +
        ' Pontos marcados: ' + nPins + ' · Áreas pintadas: ' + nAreas + '.' +
      '</div>';
    grid.appendChild(box);
    var view = box.querySelector(".photo-view");
    var img = box.querySelector("img"), cv = box.querySelector("canvas");
    var cap = box.querySelector(".photo-caption");
    /* Ordem de tentativa: 1) foto original, com os marcadores desenhados por cima
       (o desenho é vetorial e sempre funciona); 2) imagem com marcações gravadas.
       Uma imagem que carrega mas sai toda preta é tratada como falha — tenta a
       outra fonte antes de desistir. */
    var fontes = [];
    if(f.img) fontes.push({ src: f.img, gravada: false });
    if(f.imgFinal && f.imgFinal !== f.img) fontes.push({ src: f.imgFinal, gravada: true });
    if(!fontes.length) fontes.push({ src: "", gravada: false });
    var tentativa = 0;
    function mostrarErroFoto(){
      /* nenhuma fonte carregou ou a foto chegou sem conteúdo: mostra aviso
         claro em vez de fundo preto com marcadores soltos */
      view.style.display = "none";
      var err = document.createElement("div");
      err.className = "photo-error";
      err.textContent = "A imagem desta foto não pôde ser exibida (a foto chegou sem conteúdo — provavelmente gravada antes da correção da foto preta). Os marcadores existem na ficha, mas a foto precisa ser refeita pelo paciente.";
      box.insertBefore(err, box.querySelector(".photo-caption"));
    }
    function falhou(){
      tentativa++;
      if(tentativa < fontes.length){ carregar(); return; }
      mostrarErroFoto();
    }
    function carregar(){
      var atual = fontes[tentativa];
      if(!atual.src){ falhou(); return; }
      var desenhar = function(){
        if(!img.naturalWidth){ falhou(); return; }
        /* a imagem carregou — mas pode ser um JPEG todo preto (foto que saiu
           preta na gravação); confere o conteúdo antes de aceitar */
        imagemTemConteudo(img, function(tem){
          if(!tem){
            /* a foto carregou mas saiu preta: se era a original, a imagem
               gravada foi feita a partir dela e também é preta — não tenta
               a outra fonte, mostra o aviso direto */
            if(!atual.gravada){ mostrarErroFoto(); return; }
            falhou(); return;
          }
          cap.innerHTML = (atual.gravada
            ? "Imagem com as marcações já gravadas pelo paciente."
            : "Imagem original com os marcadores desenhados por cima.") +
            ' Pontos marcados: ' + nPins + ' · Áreas pintadas: ' + nAreas + '.';
          if(atual.gravada){
            cv.style.display = "none"; /* marcadores já estão gravados na imagem */
          } else {
            cv.width = img.naturalWidth; cv.height = img.naturalHeight;
            cv.style.display = "";
            var ctx = cv.getContext("2d");
            ctx.clearRect(0, 0, cv.width, cv.height);
            drawAnnotCanvas(ctx, f.strokes, f.pins, cv.width, cv.height);
          }
        });
      };
      img.onload = desenhar;
      img.onerror = falhou;
      img.src = atual.src;
      if(img.complete && img.naturalWidth) desenhar();
    }
    carregar();
  });
}
function carregarFicha(f){
  if(!f || !f.paciente || !f.dor) throw new Error("formato inválido");
  /* Normaliza a forma da ficha: uma ficha descriptografada pode vir sem as
     seções opcionais (ou com tipos errados) e a análise quebra ao ler
     f.mapa.alfinetes, f.dor.tipo ou f.postura.trabalho. Os padrões abaixo
     mantêm a ficha legível sem tocar nos dados que vieram. */
  f.dor.tipo = Array.isArray(f.dor.tipo) ? f.dor.tipo : [];
  f.dor.piora = Array.isArray(f.dor.piora) ? f.dor.piora : [];
  f.dor.melhora = Array.isArray(f.dor.melhora) ? f.dor.melhora : [];
  f.dor.tratamentos = Array.isArray(f.dor.tratamentos) ? f.dor.tratamentos : [];
  f.dor.intensidade = isFinite(+f.dor.intensidade) ? +f.dor.intensidade : "";
  f.psicossocial = f.psicossocial || {};
  f.psicossocial.estresse = isFinite(+f.psicossocial.estresse) ? +f.psicossocial.estresse : "";
  f.postura = f.postura || {};
  f.postura.habitos = Array.isArray(f.postura.habitos) ? f.postura.habitos : [];
  f.mapa = f.mapa || {};
  f.mapa.alfinetes = Array.isArray(f.mapa.alfinetes) ? f.mapa.alfinetes : [];
  f.fotos = f.fotos || {};
  proFicha = f;
  $("proResult").style.display = "";
  $("proPatientTitle").textContent = f.paciente.nome || "Paciente";
  $("proPatientMeta").textContent =
    [f.paciente.idade ? f.paciente.idade + " anos" : "", f.paciente.sexo, f.paciente.profissao, f.paciente.cidade,
     f.paciente.whatsapp ? "WhatsApp: " + f.paciente.whatsapp : "",
     "Ficha preenchida em " + new Date(f.enviadoEm).toLocaleString("pt-BR")].filter(Boolean).join(" · ");
  if(f.codigo){
    $("proProtocolWrap").style.display = "";
    $("proProtocolCode").textContent = f.codigo;
  } else {
    $("proProtocolWrap").style.display = "none";
  }
  $("proAnswers").textContent = fichaTexto(f);
  renderProPhotos();
  $("analysisWrap").style.display = "none";
  $("proReview").value = ""; $("proFinalDx").value = ""; $("proPlan").value = "";
  if(f._semCriptografia){
    proMsgShow("Ficha importada com sucesso. Atenção: esta é uma ficha ANTIGA, enviada sem criptografia (MAPA1). Trate-a como dado já exposto — peça ao paciente uma nova ficha cifrada (MAPA3) quando possível.", false);
  } else {
    proMsgShow("Ficha importada com sucesso. Role para ver as fotos e rodar a análise.", true);
  }
  $("proResult").scrollIntoView({ behavior:"smooth" });
}
/* Campo do código-chave: aparece quando o profissional cola um código longo
   ou importa um arquivo .mapa — o código de 10 caracteres é a chave que
   descriptografa. No caminho do banco ele não é necessário à parte, porque
   o próprio código digitado já é a chave. */
function obterChaveCurta(){
  var el = $("proKeyCode");
  if(!el) return null;
  var t = el.value.trim().replace(/\s+/g, "");
  return /^[A-Za-z0-9]{10}$/.test(t) ? t : null;
}
function mostrarCampoChave(){
  var w = $("proKeyCodeWrap");
  if(w) w.style.display = "";
  var el = $("proKeyCode");
  if(el) el.focus();
}
$("proImportCodeBtn").addEventListener("click", async function(){
  var bruto = $("proCodeIn").value;
  if(!bruto.trim()){
    proMsgShow("Digite o código de 10 caracteres que o paciente enviou — ou cole o código completo cifrado (MAPA3.…) ou a mensagem completa que o paciente enviou.", false);
    return;
  }
  if(ehSoCodigoCurto(bruto)){
    var curto = bruto.trim();
    if(BANCO_ATIVO){
      proMsgShow("Buscando a ficha de código " + curto + " no banco…", true);
      buscarFichaNoBanco(curto).then(function(res){
        if(!res.ok){
          if(res.motivo === "nao-logado"){ proMsgShow("Entre com o e-mail e a senha do profissional para buscar a ficha no banco.", false); mostrarLoginPro(); }
          else if(res.motivo === "nao-encontrada"){
            verificarSessaoPro().then(function(valida){
              if(!valida){ proMsgShow("Sua sessão foi encerrada — esta conta entrou em outro lugar. Entre de novo para continuar.", false); proLogout(); }
              else proMsgShow("Não encontrei nenhuma ficha com o código " + curto + " no banco. Confira os 10 caracteres (letras e números) ou peça ao paciente o arquivo .mapa ou o código completo.", false);
            });
          }
          else proMsgShow("Não consegui falar com o banco agora. Tente de novo, ou peça ao paciente o arquivo .mapa ou o código completo cifrado.", false);
          return;
        }
        decodeFicha(res.envelope, curto).then(function(ficha){ carregarFicha(ficha); }).catch(function(e){
          if(e && e.codigoErrado) proMsgShow("A ficha foi encontrada no banco, mas o código não a abriu — confira os 10 caracteres digitados (letras e números, sem trocar O por 0 nem I por 1).", false);
          else proMsgShow("Encontrei a ficha no banco, mas não consegui abri-la. Confira o código de 10 caracteres digitado.", false);
        });
      });
      return;
    }
    proMsgShow("Você colou apenas o código de 10 caracteres (" + curto + "). Sem o banco ativo, ele sozinho não abre a ficha — peça ao paciente o arquivo .mapa ou o código completo cifrado (o código longo que começa com MAPA3.) e cole aqui, junto com o código de 10 caracteres.", false);
    return;
  }
  var longo = extrairCodigoCompleto(bruto);
  if(longo.indexOf("MAPA2.") === 0){
    proMsgShow("Esta ficha é do formato antigo (MAPA2) e não abre mais — a chave privada foi descontinuada. Peça ao paciente uma nova ficha pela versão atual do M.A.P.A.", false);
    return;
  }
  if(longo.indexOf("MAPA3.") === 0 || longo.indexOf("MAPA1.") === 0){
    var chave = obterChaveCurta() || extrairCodigoCurto(bruto);
    if(longo.indexOf("MAPA3.") === 0 && !chave){
      mostrarCampoChave();
      proMsgShow("Código completo cifrado colado. Agora digite o código de 10 caracteres que o paciente enviou no campo “Código de 10 caracteres (chave da ficha)” e toque em “Abrir ficha” de novo — ele é a chave que abre esta ficha.", false);
      return;
    }
    try {
      var ficha = await decodeFicha(bruto, chave);
      carregarFicha(ficha);
    } catch(e){
      if(e && e.codigoErrado) proMsgShow("O código de 10 caracteres não confere com esta ficha — confira os caracteres digitados (letras e números, sem trocar O por 0 nem I por 1).", false);
      else if(e && e.codigoIncompleto) proMsgShow("O código completo foi colado incompleto ou quebrado na cópia — parte dele se perdeu no caminho. Peça ao paciente o arquivo .mapa (é a forma mais segura) ou que copie o código completo de novo, sem cortar o final.", false);
      else if(e && e.formatoAntigo) proMsgShow("Esta ficha é do formato antigo (MAPA2) e não abre mais — a chave privada foi descontinuada. Peça ao paciente uma nova ficha pela versão atual do M.A.P.A.", false);
      else proMsgShow("Não consegui ler esse conteúdo. Confira se é o código completo cifrado da ficha (começa com MAPA3.), a mensagem completa do paciente ou o conteúdo de um arquivo .mapa.", false);
    }
    return;
  }
  proMsgShow("Não consegui ler esse conteúdo. Confira se é o código de 10 caracteres, o código completo cifrado (começa com MAPA3.), a mensagem completa do paciente ou o conteúdo de um arquivo .mapa.", false);
});
$("proFileIn").addEventListener("change", function(){
  var file = this.files && this.files[0];
  if(!file) return;
  if(file.size > 10 * 1024 * 1024){
    proMsgShow("Arquivo muito grande (limite de 10 MB) — confira se é o arquivo .mapa da ficha.", false);
    this.value = "";
    return;
  }
  var reader = new FileReader();
  reader.onload = async function(){
    var texto = String(reader.result);
    try {
      var ficha = await decodeFicha(texto, obterChaveCurta());
      carregarFicha(ficha);
    } catch(e){
      if(e && e.message === "codigo-chave-ausente"){
        mostrarCampoChave();
        proMsgShow("Este arquivo .mapa está criptografado. Digite o código de 10 caracteres que o paciente enviou no campo “Código de 10 caracteres (chave da ficha)” e importe o arquivo de novo — ele é a chave que abre esta ficha.", false);
      } else if(e && e.codigoErrado){
        proMsgShow("O código de 10 caracteres não confere com este arquivo — confira os caracteres digitados (letras e números, sem trocar O por 0 nem I por 1).", false);
      } else if(e && e.formatoAntigo){
        proMsgShow("Este arquivo é do formato antigo (MAPA2) e não abre mais — a chave privada foi descontinuada. Peça ao paciente uma nova ficha pela versão atual do M.A.P.A.", false);
      } else {
        proMsgShow("Não consegui ler esse arquivo. Confira se é a ficha .mapa gerada pela ferramenta — o código de 10 caracteres, sozinho, não é um arquivo de ficha.", false);
      }
    }
  };
  reader.readAsText(file);
});


/* ============ BIBLIOTECA DE EVIDÊNCIAS (base do motor de IA) ============ */
/* Documentos de referência do profissional: ficam apenas na memória desta
   página aberta (sem servidor, nada sai da ferramenta). O motor de IA cruza
   o conteúdo da ficha com as palavras-chave destes documentos. */
var refDocs = [
  { titulo:"Dor lombar inespecífica — manter-se ativo e evitar repouso prolongado",
    tipo:"Diretriz clínica", fonte:"NICE NG59 · ACP, 2017", interna:true,
    texto:"Na dor lombar inespecífica sem sinais de alerta, as diretrizes recomendam manter a atividade, evitar repouso prolongado no leito, usar exercício e terapia manual como primeira linha e investigar fatores psicossociais que mantêm a dor. Dor que piora sentado por tempo prolongado e melhora com movimento leve sugere componente mecânico postural.",
    palavras:["lombar","coluna","sentado","repouso","movimento","postural","ciática","perna"] },
  { titulo:"Cefaleia tensional e sobrecarga cervical",
    tipo:"Evidência / revisão", fonte:"Classificação ICHD-3 — International Headache Society, 2018", interna:true,
    texto:"A cefaleia tensional está associada à tensão e à sensibilidade da musculatura pericraniana e cervical. Sobrecarga postural do pescoço, flexão cervical mantida em telas e estresse aumentam a rigidez cervical. Processos inflamatórios e tensionais na coluna, como a hérnia de disco, podem atuar como fator secundário que aumenta a tensão muscular cervical e desencadeia a cefaleia.",
    palavras:["cabeça","cefaleia","cervical","pescoço","trapézio","tensão","tela","estresse","hérnia","disco"] },
  { titulo:"Modelo do medo-evitação e cronificação da dor",
    tipo:"Estudo / artigo", fonte:"Vlaeyen & Linton, 2000 — modelo fear-avoidance", interna:true,
    texto:"O medo da dor e a evitação de movimentos (cinesiofobia) levam ao descondicionamento, à incapacidade e à cronificação. Identificar evitação, catastrofização e baixa expectativa de melhora orienta a conduta para exposição gradual ao movimento e educação em dor.",
    palavras:["medo","evita","evitação","cinesiofobia","parou de treinar","cronificação","expectativa"] },
  { titulo:"Sono e dor — relação bidirecional",
    tipo:"Estudo / artigo", fonte:"Finan, Goodin & Smith — Sleep, 2013", interna:true,
    texto:"Sono ruim e dor se reforçam mutuamente: noites mal dormidas aumentam a sensibilidade à dor no dia seguinte e reduzem a resposta ao tratamento. Sono fragmentado e poucas horas de sono são fatores de sensibilização que devem entrar na leitura do quadro.",
    palavras:["sono","dorme","dormir","acorda","cansado","noite"] },
  { titulo:"Controle de quadril e dor no joelho (valgo dinâmico)",
    tipo:"Evidência / revisão", fonte:"Revisões de biomecânica do membro inferior", interna:true,
    texto:"Déficit de força e controle do quadril (glúteo médio) está associado ao valgo dinâmico do joelho e à sobrecarga patelofemoral, com piora típica ao agachar, descer escadas e correr. A avaliação deve incluir a cadeia completa quadril, joelho, tornozelo e pé, e não apenas o joelho isolado.",
    palavras:["joelho","agachar","agachamento","quadril","glúteo","valgo","perna","corrida"] }
];
var REF_STOP = ["para","com","que","uma","uns","umas","dos","das","por","pelo","pela","como","mais","muito","quando","onde","isso","esse","essa","este","esta","seu","sua","seus","suas","dor","dores","paciente","deve","devem","ser","são","foi","não","sim","ao","aos","em","no","na","nos","nas","do","da","de","e","o","a","os","as","um","se","já","também","sobre","entre","após","pode","podem","está","estão"];
function refKeywords(texto, titulo){
  var freq = {};
  (titulo + " " + texto).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"")
    .replace(/[^a-z0-9à-ÿ ]/gi, " ").split(/\s+/).forEach(function(w){
      if(w.length >= 4 && REF_STOP.indexOf(w) < 0) freq[w] = (freq[w] || 0) + 1;
    });
  return Object.keys(freq).sort(function(a,b){ return freq[b]-freq[a]; }).slice(0, 14);
}
function refMsgShow(text, okFlag){ msgEm("refMsg", text, okFlag); }
function renderRefList(){
  var wrap = $("refList"); wrap.innerHTML = "";
  if(!refDocs.length){
    wrap.innerHTML = '<div class="empty-note">Nenhum documento na biblioteca. Adicione o primeiro acima.</div>';
    return;
  }
  refDocs.forEach(function(d, idx){
    var item = document.createElement("div");
    item.className = "ref-item";
    item.innerHTML =
      '<div class="ref-head"><strong></strong>' +
      '<span class="ref-tag' + (d.interna ? '' : ' user') + '">' + (d.interna ? "Base interna" : "Seu documento") + '</span>' +
      (d.interna ? '' : '<button type="button" class="del" data-ref-del="' + idx + '" aria-label="Remover documento">✕</button>') +
      '</div>' +
      '<div class="ref-meta"></div>' +
      '<div class="ref-keys"></div>';
    item.querySelector("strong").textContent = d.titulo;
    item.querySelector(".ref-meta").textContent = d.tipo + (d.fonte ? " · " + d.fonte : "");
    item.querySelector(".ref-keys").textContent = "Palavras-chave do cruzamento: " + (d.palavras || []).join(", ");
    wrap.appendChild(item);
  });
}
$("refFileIn").addEventListener("change", function(){
  var file = this.files && this.files[0];
  if(!file) return;
  /* só texto: um PDF ou imagem lido como texto vira lixo binário na biblioteca */
  var tipoOk = !file.type || file.type.indexOf("text/") === 0 || /\.(txt|md|csv)$/i.test(file.name);
  if(!tipoOk){
    refMsgShow("Esse arquivo não é um texto (.txt, .md ou .csv) — escolha um arquivo de texto.", false);
    this.value = "";
    return;
  }
  var reader = new FileReader();
  reader.onload = function(){
    $("refTexto").value = String(reader.result || "").slice(0, 60000);
    if(!$("refTitulo").value.trim()) $("refTitulo").value = file.name.replace(/\.[^.]+$/, "");
    refMsgShow("Arquivo carregado no campo de texto. Confira e toque em “Adicionar à biblioteca”.", true);
  };
  reader.onerror = function(){ refMsgShow("Não consegui ler esse arquivo. Cole o texto manualmente no campo abaixo do título.", false); };
  reader.readAsText(file);
});
$("refAddBtn").addEventListener("click", function(){
  var titulo = $("refTitulo").value.trim();
  var texto = $("refTexto").value.trim();
  if(!titulo){ refMsgShow("Dê um título ao documento antes de adicionar.", false); $("refTitulo").focus(); return; }
  if(texto.length < 40){ refMsgShow("Cole um trecho com pelo menos algumas linhas — é dele que o motor de IA tira as palavras-chave e as citações.", false); $("refTexto").focus(); return; }
  refDocs.push({
    titulo: titulo, tipo: $("refTipo").value, fonte: $("refFonte").value.trim(),
    texto: texto.slice(0, 60000), palavras: refKeywords(texto, titulo), interna: false
  });
  $("refTitulo").value = ""; $("refFonte").value = ""; $("refTexto").value = ""; $("refFileIn").value = "";
  renderRefList();
  refMsgShow("Documento adicionado à biblioteca. Ele já entra no cruzamento da próxima análise.", true);
});
document.addEventListener("click", function(e){
  var del = e.target.closest("[data-ref-del]");
  if(del){
    refDocs.splice(+del.dataset.refDel, 1);
    renderRefList();
  }
});
renderRefList();

/* Cruzamento ficha × biblioteca: devolve as referências mais relevantes */
function cruzarReferencias(f){
  var corpus = [
    f.dor.queixa, lista(f.dor.tipo), f.dor.irradiaOnde, lista(f.dor.piora), lista(f.dor.melhora),
    f.dor.exames, f.dor.historico, f.postura.trabalho, lista(f.postura.habitos),
    f.psicossocial.sono, f.psicossocial.medoMovimento, f.psicossocial.contexto, f.paciente.objetivo
  ].join(" ").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"");
  var achados = [];
  refDocs.forEach(function(d){
    var pontos = 0, termos = [];
    (d.palavras || []).forEach(function(p){
      var pn = p.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"");
      if(pn.length >= 4 && corpus.indexOf(pn) >= 0){ pontos++; termos.push(p); }
    });
    if(pontos > 0) achados.push({ doc: d, pontos: pontos, termos: termos });
  });
  achados.sort(function(a,b){ return b.pontos - a.pontos; });
  return achados.slice(0, 3);
}
function trechoDaReferencia(d, termos){
  /* devolve a frase do documento que contém um dos termos encontrados */
  var frases = (d.texto || "").split(/(?<=[.!?])\s+/);
  for(var i = 0; i < frases.length; i++){
    var fl = frases[i].toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"");
    for(var j = 0; j < termos.length; j++){
      var tn = termos[j].toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"");
      if(tn.length >= 4 && fl.indexOf(tn) >= 0) return frases[i].trim();
    }
  }
  return (d.texto || "").slice(0, 220).trim();
}

/* ============ ANÁLISE AUTOMÁTICA ============ */
function gerarAnalise(f){
  var L = [];
  var dor = f.dor, psi = f.psicossocial, pos = f.postura;
  L.push("PRÉ-DIAGNÓSTICO AUTOMÁTICO — M.A.P.A.");
  var usouModelo = Object.keys(f.fotos || {}).some(function(k){ return f.fotos[k] && f.fotos[k].origem === "modelo"; });
  L.push(usouModelo
    ? "Hipóteses geradas a partir do questionário, das marcações no modelo anatômico (o paciente optou por não enviar fotos — sem leitura de alinhamento postural real) e dos padrões relatados. Validar na avaliação presencial."
    : "Hipóteses geradas a partir do questionário, das fotos marcadas e dos padrões relatados. Validar na avaliação presencial.");
  L.push("");
  L.push("SÍNTESE DOS SINTOMAS");
  L.push("• Queixa: " + (dor.queixa || "—"));
  L.push("• Tempo de evolução: " + (dor.tempo || "—") + " · Início: " + (dor.inicio || "—"));
  L.push("• Intensidade atual: " + dor.intensidade + "/10 · Frequência: " + (dor.frequencia || "—"));
  L.push("• Característica da dor: " + lista(dor.tipo));
  L.push("• Irradiação: " + (dor.irradia || "—") + (dor.irradiaOnde ? " — " + dor.irradiaOnde : ""));
  var regioes = {};
  f.mapa.alfinetes.forEach(function(p){
    if(!regioes[p.regiao] || p.intensidade > regioes[p.regiao]) regioes[p.regiao] = p.intensidade;
  });
  var regList = Object.keys(regioes).map(function(r){ return r + " (" + regioes[r] + "/10)"; });
  L.push("• Regiões de dor (fichas antigas com mapa): " + (regList.length ? regList.join("; ") : "ver os pontos e áreas marcados nas fotos do paciente"));
  L.push("• Agravantes: " + lista(dor.piora) + " · Alívio: " + lista(dor.melhora));
  L.push("");
  L.push("PADRÕES ASSOCIADOS");
  var padroes = [];
  if(/sentad/i.test(pos.trabalho) || /6 a 8|Mais de 8/.test(pos.horasSentado || ""))
    padroes.push("permanência prolongada sentado (" + (pos.horasSentado || "tempo elevado") + "/dia), com pausas: " + (pos.pausas || "—").toLowerCase());
  if(/em pé/i.test(pos.trabalho)) padroes.push("permanência prolongada em pé no trabalho");
  if(/dirigindo/i.test(pos.trabalho)) padroes.push("posição sentada dirigindo por longos períodos");
  if(/esforço|peso/i.test(pos.trabalho)) padroes.push("esforço físico e levantamento de peso na rotina");
  if(/3 horas/.test(pos.tela || "")) padroes.push("uso prolongado de tela com a cabeça baixa (flexão cervical mantida)");
  if(padroes.length) padroes.forEach(function(p){ L.push("• Postura/rotina: " + p); });
  if(psi.sono && /mal|dor atrapalha/i.test(psi.sono)) L.push("• Sono prejudicado: " + psi.sono.toLowerCase() + " (" + (psi.horasSono || "—").toLowerCase() + "/noite) — fator de sensibilização central da dor");
  if(psi.estresse >= 7) L.push("• Estresse elevado (" + psi.estresse + "/10) — amplificador psicofísico da percepção dolorosa");
  if(psi.medoMovimento && !/Não evito/.test(psi.medoMovimento)) L.push("• Comportamento de evitação por medo da dor (cinesiofobia): " + psi.medoMovimento.toLowerCase() + " — risco de descondicionamento e cronificação");
  if(psi.impacto && /bastante|impede/i.test(psi.impacto)) L.push("• Alto impacto funcional: " + psi.impacto.toLowerCase());
  (pos.habitos || []).forEach(function(h){ L.push("• Hábito postural: " + h.toLowerCase()); });
  L.push("");
  L.push("HIPÓTESES — PROVÁVEL CAUSA");
  var hip = [];
  var tem = function(txt){ return regList.join(" ").toLowerCase().indexOf(txt) >= 0 || (dor.queixa || "").toLowerCase().indexOf(txt) >= 0; };
  if(tem("lombar") || tem("glúteo") || tem("coluna"))
    hip.push("Sobrecarga mecânica da coluna lombar" + (/sentad/i.test(pos.trabalho) || /6 a 8|Mais de 8/.test(pos.horasSentado||"") ? ", associada à permanência prolongada sentado e à rigidez da cadeia posterior/quadril" : "") + " — padrão compatível com dor lombar mecânica postural, com possível participação de glúteo médio e musculatura estabilizadora do quadril.");
  if(tem("cervical") || tem("pescoço") || tem("cabeça") || tem("trapézio") || tem("escapular"))
    hip.push("Sobrecarga cervical e cintura escapular" + (/3 horas/.test(pos.tela||"") ? ", associada à flexão cervical mantida pelo uso de telas" : "") + " — compatível com síndrome postural cervical, tensão de trapézio superior e fraqueza de flexores profundos do pescoço; a tensão cervical sustentada pode irradiar para a cabeça (cefaleia tensional).");
  if(tem("ombro"))
    hip.push("Disfunção da cintura escapular / complexo do ombro — avaliar controle escapular, manguito rotador e mobilidade torácica na avaliação presencial.");
  if(tem("joelho"))
    hip.push("Sobrecarga do joelho" + (dor.piora.indexOf("Agachar") >= 0 ? ", agravada no agachamento" : "") + " — provável componente de déficit de controle de quadril (valgo dinâmico) e/ou sobrecarga patelofemoral; avaliar cadeia completa quadril–joelho–tornozelo.");
  if(tem("quadril"))
    hip.push("Disfunção da articulação do quadril / complexo lombo-pélvico — avaliar mobilidade de quadril, força de glúteos e controle lombo-pélvico.");
  if(tem("tornozelo") || tem("pé") || tem("panturrilha") || tem("perna"))
    hip.push("Sobrecarga de tornozelo/pé ou cadeia posterior — avaliar mobilidade de tornozelo, apoio plantar e flexibilidade de panturrilha/isquiotibiais.");
  if(dor.irradia && /Sim/.test(dor.irradia) && (dor.tipo.indexOf("Choque") >= 0 || dor.tipo.indexOf("Formigamento") >= 0 || dor.tipo.indexOf("Dormência") >= 0 || dor.tipo.indexOf("Queimação") >= 0))
    hip.push("Componente neural associado: dor irradiada com característica neuropática (choque/formigamento/dormência) — investigar envolvimento radicular ou sensibilização neural no exame físico.");
  if(/Mais de 1 ano|6 meses a 1 ano|3 a 6 meses/.test(dor.tempo || ""))
    hip.push("Quadro com tempo de evolução prolongado (" + dor.tempo.toLowerCase() + ") — considerar componente de sensibilização e fatores psicossociais na manutenção da dor, não apenas o tecido local.");
  if(!hip.length)
    hip.push("Disfunção mecânica regional compatível com os pontos marcados — a correlação com a cadeia cinética completa (postura adotada, padrões de movimento e rotina) deve ser confirmada nos testes da avaliação presencial.");
  hip.push(usouModelo
    ? "Leitura pela cadeia cinética (Método M.A.P.A.): o ponto da dor nem sempre é a causa — como as marcações foram feitas no modelo anatômico, sem fotos do paciente, o alinhamento real (cabeça, ombros, pelve, joelhos e pés) precisa ser confirmado na avaliação presencial ou com fotos antes de fechar o diagnóstico."
    : "Leitura pela cadeia cinética (Método M.A.P.A.): o ponto da dor nem sempre é a causa — correlacionar os pontos marcados com os desvios visíveis nas fotos (alinhamento de cabeça, ombros, pelve, joelhos e pés) e com os padrões posturais relatados antes de fechar o diagnóstico.");
  hip.forEach(function(h, i){ L.push((i+1) + ". " + h); });
  L.push("");
  L.push("SINAIS DE ALERTA A VERIFICAR NA AVALIAÇÃO");
  var alertas = [];
  if(dor.piora.indexOf("À noite") >= 0) alertas.push("dor que piora à noite — confirmar se acorda o paciente e se há outros sintomas sistêmicos");
  if(/queda ou acidente/i.test(dor.inicio || "")) alertas.push("início traumático — descartar lesão estrutural");
  if(dor.tipo.indexOf("Dormência") >= 0 || dor.tipo.indexOf("Formigamento") >= 0) alertas.push("formigamento/dormência relatados — testar força, reflexos e sensibilidade; perda de força progressiva ou alteração de esfíncteres exige encaminhamento médico");
  if(!alertas.length) alertas.push("nenhum sinal de alerta evidente nas respostas — confirmar verbalmente na anamnese presencial");
  alertas.forEach(function(a){ L.push("• " + a); });
  L.push("");
  L.push("CRUZAMENTO COM A BIBLIOTECA DE EVIDÊNCIAS");
  var refs = cruzarReferencias(f);
  if(refs.length){
    refs.forEach(function(r, i){
      L.push((i+1) + ". " + r.doc.titulo + " (" + r.doc.tipo + (r.doc.fonte ? " — " + r.doc.fonte : "") + ")");
      L.push("   Termos do caso encontrados na referência: " + r.termos.join(", ") + ".");
      L.push("   Trecho de apoio: “" + trechoDaReferencia(r.doc, r.termos) + "”");
    });
  } else {
    L.push("Nenhum documento da biblioteca cruzou com os termos deste caso. Adicione referências com palavras em comum com a queixa (região do corpo, postura, hábitos) para enriquecer o cruzamento.");
  }
  L.push("");
  L.push("TEXTO DO DIAGNÓSTICO PROVÁVEL — ELABORADO PELO MOTOR M.A.P.A.");
  L.push(textoDiagnosticoIA(f, hip, refs));
  return L.join("\n");
}

/* Texto corrido do diagnóstico provável, cruzando ficha + hipóteses + evidências */
function textoDiagnosticoIA(f, hip, refs){
  var dor = f.dor, psi = f.psicossocial, pos = f.postura;
  var partes = [];
  var abertura = "Paciente " + (f.paciente.idade ? "de " + f.paciente.idade + " anos " : "") +
    "apresenta " + (dor.queixa ? "“" + dor.queixa + "”" : "queixa de dor") +
    ", com evolução de " + (dor.tempo ? dor.tempo.toLowerCase() : "tempo não informado") +
    ", início " + (dor.inicio ? dor.inicio.toLowerCase() : "não informado") +
    " e intensidade atual de " + dor.intensidade + "/10";
  if(dor.tipo && dor.tipo.length) abertura += ", de característica " + dor.tipo.join(", ").toLowerCase();
  if(dor.irradia && /Sim/.test(dor.irradia)) abertura += ", com irradiação" + (dor.irradiaOnde ? " para " + dor.irradiaOnde : "");
  abertura += ".";
  partes.push(abertura);
  if(hip.length){
    partes.push("A leitura do conjunto — respostas, pontos marcados nas fotos e padrões relatados — aponta como hipótese principal: " +
      hip[0].charAt(0).toLowerCase() + hip[0].slice(1));
    if(hip.length > 1) partes.push("Hipóteses associadas a considerar na avaliação presencial: " + hip.slice(1, 3).join(" "));
  }
  var contexto = [];
  if(/sentad/i.test(pos.trabalho) || /6 a 8|Mais de 8/.test(pos.horasSentado || "")) contexto.push("a permanência prolongada sentado (" + (pos.horasSentado || "tempo elevado") + "/dia)");
  if(/em pé/i.test(pos.trabalho)) contexto.push("a permanência prolongada em pé");
  if(/3 horas/.test(pos.tela || "")) contexto.push("o uso prolongado de telas com a cabeça baixa");
  if(psi.sono && /mal|dor atrapalha/i.test(psi.sono)) contexto.push("o sono prejudicado (" + psi.sono.toLowerCase() + ")");
  if(psi.estresse >= 7) contexto.push("o estresse elevado (" + psi.estresse + "/10)");
  if(psi.medoMovimento && !/Não evito/.test(psi.medoMovimento)) contexto.push("a evitação de movimentos por medo da dor");
  if(contexto.length) partes.push("Fatores que sustentam e mantêm o quadro: " + contexto.join("; ") + " — é sobre esse conjunto, e não só sobre o ponto da dor, que a conduta deve atuar (leitura de cadeia cinética do Método M.A.P.A.).");
  if(refs && refs.length){
    var cit = refs.map(function(r){ return "“" + r.doc.titulo + "” (" + (r.doc.fonte || r.doc.tipo) + ")"; }).join("; ");
    partes.push("Esse raciocínio é sustentado pelas referências da biblioteca do profissional que cruzaram com este caso: " + cit + ". Os trechos de apoio estão na seção de cruzamento acima e devem ser conferidos no documento original.");
  }
  partes.push("Este texto é um pré-diagnóstico gerado automaticamente a partir das informações fornecidas pelo paciente e das referências depositadas pelo profissional; não substitui o exame físico e deve ser revisado antes de virar o diagnóstico provável final.");
  return partes.join("\n\n");
}
$("runAnalysisBtn").addEventListener("click", function(){
  if(!proFicha) return;
  var txt = gerarAnalise(proFicha);
  $("analysisBox").textContent = txt;
  $("analysisWrap").style.display = "";
  if(!$("proReview").value) $("proReview").value = txt;
  if(!$("proFinalDx").value){
    var marcador = "TEXTO DO DIAGNÓSTICO PROVÁVEL — ELABORADO PELO MOTOR M.A.P.A.";
    var posTxt = txt.indexOf(marcador);
    if(posTxt >= 0) $("proFinalDx").value = txt.slice(posTxt + marcador.length).trim();
  }
  $("analysisWrap").scrollIntoView({ behavior:"smooth", block:"center" });
});
/* ============ RELATÓRIO DE DIAGNÓSTICO EM PDF (profissional, com fotos) ============ */
/* Devolve a foto do paciente já com as marcações (alfinetes + mapa de calor) desenhadas.
   Ordem igual à do painel (v5.1): 1) foto ORIGINAL + marcadores desenhados por
   cima (o desenho é vetorial e sempre funciona quando a foto existe); 2) só se
   a original faltar ou não carregar, a imagem com as marcações gravadas.
   Antes o laudo preferia a imagem gravada — e o teste de "tem conteúdo" era
   enganado pelas manchas de calor: uma foto preta com calor tem pixels claros
   e passava no teste, então o laudo embutia a foto preta. E quando a original
   existe mas saiu preta, a gravada foi feita a partir dela e também é preta —
   nesse caso não há foto a recuperar, e o laudo avisa em vez de embutir preto.
   cb(url, largura, altura) — url null se falhar. */
function proPhotoDataUrl(k, cb){
  var f = (proFicha.fotos || {})[k];
  if(!f) return cb(null, 0, 0);
  /* compõe a partir da foto original + marcadores */
  function compor(){
    if(!f.img) return tentarGravada();
    var img = new Image();
    img.onload = function(){
      try{
        var c = document.createElement("canvas");
        c.width = img.naturalWidth; c.height = img.naturalHeight;
        var ctx = c.getContext("2d");
        ctx.drawImage(img, 0, 0);
        if(!canvasTemConteudo(c)) return cb(null, 0, 0);
        drawAnnotCanvas(ctx, f.strokes, f.pins, c.width, c.height);
        cb(c.toDataURL("image/jpeg", 0.85), c.width, c.height);
      }catch(e){ cb(null, 0, 0); }
    };
    /* a original não carregou (arquivo incompleto): a gravada pode estar intacta */
    img.onerror = function(){ tentarGravada(); };
    img.src = f.img;
  }
  function tentarGravada(){
    if(!f.imgFinal) return cb(null, 0, 0);
    var im0 = new Image();
    im0.onload = function(){
      imagemTemConteudo(im0, function(tem){
        if(tem) cb(f.imgFinal, im0.naturalWidth, im0.naturalHeight);
        else cb(null, 0, 0);
      });
    };
    im0.onerror = function(){ cb(null, 0, 0); };
    im0.src = f.imgFinal;
  }
  compor();
}
/* Gera o laudo (relatório de diagnóstico) e entrega conforme o modo:
   "download" baixa o PDF; "share" compartilha o PDF no WhatsApp. */
function executarLaudo(modo){
  var msgEl = $("laudoMsg");
  if(!proFicha){
    if(msgEl){ msgEl.className = "form-msg err"; msgEl.textContent = "Abra uma ficha no painel antes de gerar o relatório."; }
    return;
  }
  var f = proFicha;
  var nome = f.paciente.nome || "Paciente";
  var dataFicha = new Date(f.enviadoEm).toLocaleString("pt-BR");
  var secoes = [
    {titulo:"História e dados da avaliação", texto: fichaTexto(f)},
    {titulo:"Pré-diagnóstico automático (motor M.A.P.A.)", texto: gerarAnalise(f)},
    {titulo:"Revisão do profissional", texto: $("proReview").value || "—"},
    {titulo:"Diagnóstico provável final", texto: $("proFinalDx").value || "—"},
    {titulo:"Conduta proposta", texto: $("proPlan").value || "—"}
  ];
  var rodapeTxt = "Relatório gerado em " + new Date().toLocaleString("pt-BR") + " · Cyan Lopes — Personal Trainer, especialista em Diagnóstico de Movimento e Biomecânica.\nO diagnóstico provável é uma hipótese clínica a ser validada na avaliação presencial.";
  var nomeArq = "relatorio-mapa-" + slugNome(nome) + ".pdf";
  var chaves = ["frente","costas","latDir","latEsq"].filter(function(k){ return (f.fotos || {})[k]; });
  function coletarFotos(i, lista, done){
    if(i >= chaves.length) return done(lista);
    proPhotoDataUrl(chaves[i], function(url, w, h){
      lista.push({key: chaves[i], url: url, w: w, h: h});
      coletarFotos(i+1, lista, done);
    });
  }
  coletarFotos(0, [], function(fotos){
    if(window.jspdf && window.jspdf.jsPDF){
      try{
        var doc = new window.jspdf.jsPDF({ unit:"mm", format:"a4" });
        var W = 210, M = 16, y = 18;
        function novaPagina(){ doc.addPage(); y = 18; }
        function titulo(t){
          if(y > 260) novaPagina();
          doc.setFont("helvetica","bold"); doc.setFontSize(13); doc.setTextColor(14,124,116);
          doc.text(t, M, y); y += 7;
          doc.setDrawColor(14,124,116); doc.line(M, y, W-M, y); y += 6;
        }
        function paragrafo(txt){
          doc.setFont("helvetica","normal"); doc.setFontSize(10.5); doc.setTextColor(50,50,50);
          doc.splitTextToSize(txt, W - M*2).forEach(function(ln){
            if(y > 282){ novaPagina(); }
            doc.text(ln, M, y); y += 5.2;
          });
          y += 3;
        }
        /* Cabeçalho do relatório */
        doc.setFont("helvetica","bold"); doc.setFontSize(17); doc.setTextColor(14,124,116);
        doc.text("Relatório de Diagnóstico — M.A.P.A.", M, y); y += 8;
        doc.setFont("helvetica","normal"); doc.setFontSize(11); doc.setTextColor(60,60,60);
        doc.text("Paciente: " + nome, M, y); y += 6;
        doc.text("Data da ficha: " + dataFicha + "   ·   Código da ficha: " + (f.codigo || "—"), M, y); y += 10;
        secoes.forEach(function(s){ titulo(s.titulo); paragrafo(s.texto); });
        /* Fotos com as marcações, uma por página */
        fotos.forEach(function(ph){
          novaPagina();
          var pf = f.fotos[ph.key];
          doc.setFont("helvetica","bold"); doc.setFontSize(13); doc.setTextColor(14,124,116);
          doc.text(tituloFoto(ph.key, pf), M, y); y += 7;
          doc.setFont("helvetica","normal"); doc.setFontSize(10); doc.setTextColor(90,90,90);
          doc.text("Pontos marcados: " + ((pf.pins || []).length) + "  ·  Áreas pintadas: " + ((pf.strokes || []).length), M, y); y += 6;
          if(ph.url && ph.w && ph.h){
            var maxW = W - M*2, maxH = 235;
            var w = maxW, h = w * ph.h / ph.w;
            if(h > maxH){ h = maxH; w = h * ph.w / ph.h; }
            doc.addImage(ph.url, "JPEG", (W - w)/2, y, w, h);
          } else {
            doc.setFont("helvetica","italic"); doc.setFontSize(10.5); doc.setTextColor(150,80,80);
            doc.text("A imagem desta foto não pôde ser incluída (a foto chegou sem conteúdo).", M, y);
          }
        });
        /* Rodapé em todas as páginas */
        var n = doc.getNumberOfPages();
        for(var p = 1; p <= n; p++){
          doc.setPage(p);
          doc.setFont("helvetica","italic"); doc.setFontSize(8); doc.setTextColor(120,120,120);
          doc.text("M.A.P.A. — Cyan Lopes · Relatório de diagnóstico · pág. " + p + " de " + n, M, 290);
        }
        if(modo === "share"){
          compartilharPdfWhatsApp(doc.output("blob"), nomeArq, nome);
        } else {
          doc.save(nomeArq);
        }
        return;
      }catch(e){ /* cai para o HTML abaixo */ }
    }
    /* Fallback sem jsPDF: relatório em HTML, com as fotos embutidas */
    var html = "<!doctype html><meta charset='utf-8'><title>Relatório de Diagnóstico — M.A.P.A.</title>" +
      "<body style='font-family:sans-serif; max-width:760px; margin:24px auto; color:#222;'>" +
      "<h1 style='color:#0e7c74;'>Relatório de Diagnóstico — M.A.P.A.</h1>" +
      "<p><strong>Paciente:</strong> " + escHtml(nome) + "<br><strong>Data da ficha:</strong> " + escHtml(dataFicha) +
      "<br><strong>Código da ficha:</strong> " + escHtml(f.codigo || "—") + "</p>";
    secoes.forEach(function(s){
      html += "<h2 style='color:#0e7c74; border-bottom:1px solid #0e7c74;'>" + escHtml(s.titulo) + "</h2>" +
        "<p style='white-space:pre-wrap;'>" + escHtml(s.texto) + "</p>";
    });
    fotos.forEach(function(ph){
      var pf = f.fotos[ph.key];
      html += "<h2 style='color:#0e7c74; border-bottom:1px solid #0e7c74;'>" + escHtml(tituloFoto(ph.key, pf)) + "</h2>" +
        "<p>Pontos marcados: " + ((pf.pins || []).length) + " · Áreas pintadas: " + ((pf.strokes || []).length) + "</p>";
      if(ph.url) html += "<img src='" + escHtml(ph.url) + "' style='max-width:100%; border:1px solid #ccc; border-radius:8px;'>";
    });
    html += "<hr><p style='font-size:12px; color:#666; white-space:pre-wrap;'>" + escHtml(rodapeTxt) + "</p></body>";
    if(modo === "share"){
      downloadBlob(new Blob([html], {type:"text/html"}), nomeArq.replace(".pdf",".html"));
      if(msgEl){ msgEl.className = "form-msg"; msgEl.textContent = "Não consegui gerar o PDF para compartilhar — baixei o relatório em HTML. Envie o arquivo pelo WhatsApp do paciente, só no privado dele."; }
    } else {
      downloadBlob(new Blob([html], {type:"text/html"}), nomeArq.replace(".pdf",".html"));
    }
  });
}
/* Compartilha o PDF do laudo direto no WhatsApp do paciente (abre a tela de
   compartilhamento do celular com o arquivo anexado). Sem suporte a
   compartilhamento de arquivos neste navegador, baixa o PDF e orienta a
   anexar manualmente no WhatsApp. */
function compartilharPdfWhatsApp(blob, nomeArq, nome){
  var msgEl = $("laudoMsg");
  function info(t){ if(msgEl){ msgEl.className = "form-msg"; msgEl.textContent = t; } }
  var arquivo = new File([blob], nomeArq, {type:"application/pdf"});
  if(navigator.canShare && navigator.canShare({files:[arquivo]})){
    navigator.share({
      files:[arquivo],
      title:"Relatório de Diagnóstico — M.A.P.A.",
      text:"Relatório de diagnóstico M.A.P.A. de " + nome + " — Cyan Lopes."
    }).then(function(){
      info("Relatório compartilhado. Lembre-se: envie só no privado do paciente, nunca em grupo.");
    }).catch(function(){ /* usuário cancelou: não faz nada */ });
    return;
  }
  downloadBlob(blob, nomeArq);
  info("Este navegador não permite compartilhar o arquivo direto — o PDF foi baixado. Abra o WhatsApp do paciente e anexe o arquivo baixado. Envie só no privado dele, nunca em grupo.");
}
$("dlLaudoBtn").addEventListener("click", function(){ executarLaudo("download"); });
var shareLaudoBtn = $("shareLaudoBtn");
if(shareLaudoBtn) shareLaudoBtn.addEventListener("click", function(){ executarLaudo("share"); });

/* ============ COMPARTILHAR O LINK (botão no topo) ============ */
var shareBtn = $("shareLinkBtn");
if(shareBtn){
  shareBtn.addEventListener("click", function(){
    var url = "https://mapa-cyan.netlify.app/";
    var dados = { title: "M.A.P.A. — Modelo de Avaliação Postural Analítica", text: "Avaliação postural e de movimento do Cyan Lopes — responda em casa, sem cadastro.", url: url };
    function copiou(){
      shareBtn.textContent = "Link copiado ✓ — agora cole onde quiser";
      setTimeout(function(){ shareBtn.textContent = "Compartilhar o link do M.A.P.A."; }, 3500);
    }
    if(navigator.share){
      navigator.share(dados).catch(function(){ /* usuário cancelou: não faz nada */ });
    } else if(navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(url).then(copiou, copiou);
    } else {
      var ta = document.createElement("textarea");
      ta.value = url; document.body.appendChild(ta); ta.select();
      try{ document.execCommand("copy"); }catch(e){}
      ta.remove(); copiou();
    }
  });
}

goStep(1);
})();
