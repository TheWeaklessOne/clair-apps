// Clair's login window (backlog 196): a tab of Clair's own browser, streamed from the login gate (tools/web/gate.py)
// and driven from here with taps and typed text. The link's fragment (clair.js) brings the gate's address, the
// request id, the request secret and the gate's public key; it reaches this page through Telegram, never through
// the tunnel. Everything after the first message is encrypted end to end (ECDH P-256 + HKDF with the request secret,
// AES-256-GCM both ways), so the tunnel sees only ciphertext. Typed values never stay on this page.
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var tg = window.Telegram && window.Telegram.WebApp;
  var inTg = !!(tg && tg.initData);
  var data = window.ClairApp ? window.ClairApp.data() : null;
  var view = $('view'), img = $('img'), val = $('val');
  var te = new TextEncoder(), td = new TextDecoder();
  var ws = null, chain = Promise.resolve(), seen = false, warnedHost = '', pending = null, shown = null;
  var remote = { w: 0, h: 0 }, state = {}, shift = 0, closed = false, saveShown = false, saveDone = false, saving = false;
  var lastKind = '', retries = 0, retryTimer = null, droppedAt = 0, connecting = false, lastMsgAt = 0;

  if (window.ClairApp) window.ClairApp.start();
  if (tg) { try { tg.disableVerticalSwipes && tg.disableVerticalSwipes(); } catch (e) {} }

  function b64u(u8) { var s = ''; for (var i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64u(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function cat(a, b) { var o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }

  var noteAt = 0;
  function note(t, force) {
    if (!t && !force && Date.now() - noteAt < 4000) return;
    if (t) noteAt = Date.now();
    $('note').textContent = t || '';
    $('note').style.display = t ? 'block' : 'none';
  }
  function fatal(t) {
    closed = true;
    $('wait').textContent = t;
    $('wait').style.display = 'flex';
    $('entry').style.visibility = 'hidden';
    $('acts').style.display = 'none';
    $('save').style.display = 'none';
    $('st').textContent = '';
    if (tg) { try { tg.disableClosingConfirmation(); } catch (e) {} }
  }

  // ---- the encrypted channel: a new key for every connection (kept on that socket), the counter starts again ----
  async function keys() {
    var kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    var gpub = await crypto.subtle.importKey('raw', unb64u(data.p), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    var shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: gpub }, kp.privateKey, 256);
    var hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    var okm = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: unb64u(data.k),
      info: te.encode('clair-login-gate v1') }, hk, 512));
    var c2s = await crypto.subtle.importKey('raw', okm.slice(0, 32), 'AES-GCM', false, ['encrypt']);
    var s2c = await crypto.subtle.importKey('raw', okm.slice(32), 'AES-GCM', false, ['decrypt']);
    okm.fill(0);
    return { c2s: c2s, s2c: s2c, n: 0, epk: new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)) };
  }
  async function seal(k, o) {
    o.n = ++k.n;
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: te.encode('c2s|' + data.r) },
      k.c2s, te.encode(JSON.stringify(o))));
    return cat(iv, ct);
  }
  var started = false;
  function send(o) {
    if (!ws || ws.readyState !== 1 || !started) return;
    var sock = ws;
    chain = chain.then(function () { return seal(sock.k, o); }).then(function (b) { if (ws === sock && sock.readyState === 1) sock.send(b); }, function () {});
  }
  async function opened(s2c, buf) {
    var u8 = new Uint8Array(buf);
    var pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u8.slice(0, 12), additionalData: te.encode('s2c|' + data.r) },
      s2c, u8.slice(12)));
    return { kind: pt[0], body: pt.slice(1) };
  }

  // ---- the key of "phone" records: behind Face ID in Telegram, else Telegram's secure storage ----
  function bm() { return (inTg && tg.BiometricManager && tg.isVersionAtLeast('7.2')) ? tg.BiometricManager : null; }
  function ss() { return (inTg && tg.SecureStorage && tg.isVersionAtLeast('9.0')) ? tg.SecureStorage : null; }
  function cb(fn) { return new Promise(function (res) { fn(res); }); }
  async function bmReady() {
    var b = bm();
    if (b && !b.isInited) await Promise.race([cb(function (r) { b.init(r); }), new Promise(function (r) { setTimeout(r, 2000); })]);
    return b && b.isInited ? b : null;
  }
  async function phoneKey(store, why) {
    if (store === 'biometric') {
      var b = await bmReady(); if (!b) return null;
      return new Promise(function (r) { b.authenticate({ reason: why }, function (ok, token) { r(ok && token ? token : null); }); });
    }
    if (store === 'secure') {
      var s = ss(); if (!s) return null;
      return new Promise(function (r) { s.getItem('clair_login_key', function (e, v) { r(e ? null : v || null); }); });
    }
    return null;
  }
  async function phoneKeyForSave() {
    var b = await bmReady();
    if (b && b.isBiometricAvailable) {
      if (!b.isAccessGranted) await cb(function (r) { b.requestAccess({ reason: 'Ключ сохранённых входов Clair хранится на этом телефоне' }, r); });
      if (b.isAccessGranted) {
        if (b.isBiometricTokenSaved) {
          var old = await phoneKey('biometric', 'Сохранить вход на ' + data.s);
          return old ? { key: old, store: 'biometric' } : null;
        }
        var k = b64u(crypto.getRandomValues(new Uint8Array(32)));
        if (await cb(function (r) { b.updateBiometricToken(k, r); })) return { key: k, store: 'biometric' };
      }
    }
    var s = ss();
    if (s) {
      var had = await phoneKey('secure');
      if (had) return { key: had, store: 'secure' };
      var k2 = b64u(crypto.getRandomValues(new Uint8Array(32)));
      if (await new Promise(function (r) { s.setItem('clair_login_key', k2, function (e, ok) { r(!e && ok); }); })) return { key: k2, store: 'secure' };
    }
    return null;
  }

  // ---- what is shown ----
  function placeImage() { // keep the focused field above the keyboard
    var scale = img.clientWidth / (remote.w || 1);
    var want = state.kind && state.kind !== 'none' ? Math.max(0, state.fy * scale - view.clientHeight + 70) : 0;
    shift = Math.min(want, Math.max(0, img.clientHeight - view.clientHeight));
    img.style.transform = 'translateY(' + (-shift) + 'px)';
  }
  function button(text, fn, ghost) {
    var b = document.createElement('button'); b.type = 'button'; b.textContent = text;
    if (ghost) b.className = 'ghost';
    b.addEventListener('click', fn);
    return b;
  }
  function render() {
    var alive = state.status === 'alive';
    $('host').textContent = (state.secure ? '🔒 ' : '') + (state.host || '') + (state.popup ? ' (окно входа)' : '');
    $('host').className = state.level === 'site' ? '' : (state.level || '');
    $('st').textContent = alive ? 'вход есть' : 'нужен вход';
    $('st').className = alive ? 'ok' : '';
    if (tg) { try { alive ? tg.disableClosingConfirmation() : tg.enableClosingConfirmation(); } catch (e) {} }
    var on = state.kind && state.kind !== 'none' && state.fieldLevel !== 'bad';
    var kindNow = on ? state.kind + '|' + (state.label || '') : '';
    if (kindNow !== lastKind) { val.value = ''; lastKind = kindNow; } // text meant for one field never goes to another
    $('entry').style.visibility = on ? 'visible' : 'hidden'; // its row is kept: the picture never shrinks under it
    if (on) {
      val.type = state.kind === 'password' ? 'password' : 'text';
      val.inputMode = state.kind === 'numeric' ? 'numeric' : 'text';
      val.autocomplete = state.kind === 'numeric' ? 'one-time-code' : 'off';
      val.placeholder = state.label || (state.kind === 'password' ? 'Пароль' : state.kind === 'numeric' ? 'Код' : 'Текст');
    }
    if (state.level === 'other' && !alive && warnedHost !== state.host && (warnedHost = state.host)) note('Это страница ' + state.host + ', не ' + state.site + '. Вводи данные, только если сам сюда пришёл (например, «Войти через Google»).');
    if (state.level === 'bad') note('Страница без https: ввод отключён.');
    // one row of buttons, there from the start: the size sent to the gate at connect stays right
    var acts = $('acts'); acts.replaceChildren();
    var v = state.vault || {};
    if (!alive && v.exists) acts.appendChild(button('Войти сохранённым' + (v.failed ? ' ⚠' : v.lock === 'phone' ? ' (Face ID)' : '') + (v.account ? ' · ' + v.account : ''), unlock));
    if (!alive) acts.appendChild(button('Я вошёл', function () { send({ t: 'done' }); }, true));
    if (alive) acts.appendChild(button('Готово', closeAll));
    $('forget').style.display = v.exists && !alive ? 'inline-block' : 'none';
    if (alive && state.noStore) note('Пароли банков, платёжных и государственных сайтов не сохраняю.');
    else if (alive && state.sessionOnly && !state.canSave) note('Сайт дал вход только до перезапуска браузера Clair.');
    var wantSave = alive && state.canSave && !saveDone;
    if (wantSave) $('savet').textContent = 'Запомнить пароль для ' + (state.saveHost || state.site) + (state.saveAccount ? ' (' + state.saveAccount + ')' : '') + '?';
    $('dosave').disabled = saving;
    if (wantSave && !saveShown) {
      saveShown = true;
      var phoneOk = !!(bm() || ss());
      var opt = $('phoneopt'); opt.className = phoneOk ? '' : 'off';
      opt.querySelector('input').disabled = !phoneOk;
    }
    $('save').style.display = wantSave ? 'flex' : 'none';
    placeImage();
  }
  function closeAll() { send({ t: 'close' }); setTimeout(function () { if (window.ClairApp) window.ClairApp.close(); }, 300); }

  async function unlock() {
    var v = state.vault || {};
    var key = '';
    if (v.lock === 'phone') {
      key = await phoneKey(v.store, 'Вход на ' + data.s);
      if (!key) return note('Ключ на этом телефоне не найден или Face ID не подтверждён.');
    }
    note(v.failed ? 'В прошлый раз сохранённый пароль не сработал; пробую ещё раз…' : 'Вхожу сохранённым…');
    send({ t: 'unlock', key: key });
  }
  async function save() {
    var lock = (document.querySelector('input[name=lock]:checked') || {}).value || 'auto';
    var msg = { t: 'save', lock: lock, totp: $('totp').value.trim() };
    if (lock === 'phone') {
      var got = await phoneKeyForSave();
      if (!got) return note('На этом телефоне нет Face ID или защищённого хранилища Telegram: выбери «Clair перезаходит сам».');
      msg.key = got.key; msg.store = got.store;
    }
    saving = true; render();
    send(msg); // the panel stays until the gate answers {t:'saved', ok}
  }

  // ---- connection: it may drop (iOS suspends the Mini App while he reads a code elsewhere); the gate keeps the
  // tab for a while, so the page connects again with a new key and gets the same window back ----
  function measure() { var r = view.getBoundingClientRect(); return { w: Math.round(r.width), h: Math.round(r.height) }; }
  function wsLive() { return ws && (ws.readyState === 0 || ws.readyState === 1); }
  async function connect() {
    if (closed || connecting || wsLive()) return;
    connecting = true; // the retry timer and visibilitychange may both call this: one key, one socket at a time
    var k;
    try { k = await keys(); } catch (e) { connecting = false; return fatal('Ключ окна входа не подошёл. Попроси Clair прислать новую кнопку.'); }
    connecting = false;
    if (closed || wsLive()) return;
    var size = measure(), sock = new WebSocket(data.g), epk = k.epk;
    sock.k = k;
    ws = sock; started = false; chain = Promise.resolve(); lastMsgAt = Date.now();
    sock.binaryType = 'arraybuffer';
    sock.onopen = function () { // the hello carries message 1; nothing else is sealed before it
      chain = chain.then(function () {
        return seal(k, { t: 'start', w: size.w, h: size.h, initData: tg.initData,
                      platform: tg ? String(tg.platform) + ' ' + String(tg.version) : '' });
      }).then(function (box) {
        if (ws !== sock) return;
        sock.send(JSON.stringify({ t: 'hello', r: data.r, epk: b64u(epk), box: b64u(box) }));
        started = true;
      });
    };
    sock.onmessage = function (m) {
      if (ws !== sock) return;
      lastMsgAt = Date.now();
      if (typeof m.data === 'string') { // only a refusal comes in the clear, before the channel is up
        try { var f = JSON.parse(m.data); if (f.t === 'fatal') fatal(f.text); } catch (e) {}
        return;
      }
      var buf = m.data;
      chain = chain.then(function () { return opened(k.s2c, buf); }).then(function (x) {
        if (ws !== sock) return;
        retries = 0;
        if (x.kind === 1) {
          var url = URL.createObjectURL(new Blob([x.body], { type: 'image/jpeg' }));
          if (pending) URL.revokeObjectURL(pending); // a frame replaced before it loaded
          pending = url;
          img.onload = function () {
            if (shown && shown !== img.src) URL.revokeObjectURL(shown);
            shown = img.src; if (pending === shown) pending = null;
            seen = true; $('wait').style.display = 'none'; placeImage();
          };
          img.src = url;
          return;
        }
        var d = JSON.parse(td.decode(x.body));
        if (d.t === 'ready') { remote = { w: d.w, h: d.h }; if (droppedAt) { droppedAt = 0; note('', true); } }
        else if (d.t === 'state') { state = d; note(''); render(); }
        else if (d.t === 'note') note(d.text);
        else if (d.t === 'saved') { saving = false; if (d.ok) { saveDone = true; $('totp').value = ''; } render(); }
        else if (d.t === 'bye') { fatal(d.text); sock.close(); }
        else if (d.t === 'refused') note('Ввод отклонён: страница без https.');
      }, function () { if (ws === sock) { fatal('Окно входа прислало то, что не расшифровывается. Закрой и открой снова.'); sock.close(); } });
    };
    sock.onclose = function () {
      if (ws !== sock || closed) return;
      saving = false;
      if (state.status === 'alive' && (saveDone || !state.canSave)) return fatal('Вход есть. Окно можно закрыть.');
      if (!droppedAt) droppedAt = Date.now();
      if (Date.now() - droppedAt > 140000) return fatal('Соединение с окном входа закрыто. Если вход ещё нужен, открой кнопку снова.');
      note('Связь прервалась, подключаюсь снова…');
      retries++;
      clearTimeout(retryTimer);
      retryTimer = setTimeout(connect, Math.min(1000 * retries, 5000));
    };
  }
  async function begin() {
    if (!data || typeof data.g !== 'string' || !data.r || !data.k || !data.p) return fatal('Ссылка окна входа повреждена. Попроси Clair прислать новую.');
    if (!/^wss:\/\/[a-z0-9.-]+(:\d+)?\/ws$/i.test(data.g) && !/^ws:\/\/(127\.0\.0\.1|localhost):\d+\/ws$/.test(data.g)) return fatal('Неверный адрес окна входа.');
    if (!inTg) return fatal('Это окно открывается только из Telegram, кнопкой от Clair.');
    if (!window.crypto || !crypto.subtle) return fatal('Этот Telegram не умеет шифровать окно входа. Обнови приложение.');
    await bmReady();
    await new Promise(function (r) { setTimeout(r, 300); }); // let expand() settle before the size goes to the gate
    connect();
  }
  // a socket that died without a close event: the gate sends something at least every 25 s
  function stale(ms) { return started && wsLive() && Date.now() - lastMsgAt > ms; }
  function redial() { var s = ws; ws = null; if (s) { try { s.close(); } catch (e) {} } if (!droppedAt) droppedAt = Date.now(); connect(); }
  setInterval(function () { if (!closed && document.visibilityState === 'visible' && stale(60000)) redial(); }, 10000);
  document.addEventListener('visibilitychange', function () { // back from another app: reconnect at once
    if (document.visibilityState !== 'visible' || closed) return;
    if (droppedAt) droppedAt = Date.now(); // the time away is not counted against the reconnect window
    if (stale(40000)) return redial();
    if (!wsLive()) { clearTimeout(retryTimer); connect(); }
  });
  var lastSize = '';
  function sizeChanged() {
    var s = measure(), key = s.w + 'x' + s.h;
    if (key === lastSize || !started) return;
    lastSize = key;
    // wider or taller only: the keyboard shrinks the view, and the page behind must not reflow while he types
    if (Math.abs(s.w - remote.w) > 2 || s.h - remote.h > 40) send({ t: 'resize', w: s.w, h: Math.max(s.h, remote.h) });
  }
  if (tg && tg.onEvent) tg.onEvent('viewportChanged', function (e) { if (e && e.isStateStable) sizeChanged(); });

  // ---- taps and scrolling on the picture ----
  var down = null;
  function point(e) { var r = view.getBoundingClientRect(); var scale = img.clientWidth / (remote.w || 1); return { x: (e.clientX - r.left) / scale, y: (e.clientY - r.top + shift) / scale, scale: scale }; }
  view.addEventListener('pointerdown', function (e) { if (!seen) return; down = { x: e.clientX, y: e.clientY, last: e.clientY, moved: false }; view.setPointerCapture(e.pointerId); });
  view.addEventListener('pointermove', function (e) {
    if (!down) return;
    if (!down.moved && Math.abs(e.clientY - down.y) + Math.abs(e.clientX - down.x) > 8) down.moved = true;
    if (down.moved) { var p = point(e); var dy = down.last - e.clientY; if (Math.abs(dy) >= 4) { send({ t: 'scroll', x: p.x, y: p.y, dy: dy / p.scale }); down.last = e.clientY; } }
  });
  view.addEventListener('pointerup', function (e) { if (down && !down.moved) { var p = point(e); send({ t: 'tap', x: p.x, y: p.y }); } down = null; });
  view.addEventListener('pointercancel', function () { down = null; });

  $('put').addEventListener('click', function () { if (val.value === '') return; send({ t: 'text', s: val.value }); val.value = ''; val.blur(); });
  val.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); $('put').click(); } });
  $('enter').addEventListener('click', function () { send({ t: 'key', k: 'Enter' }); });
  $('bksp').addEventListener('click', function () { send({ t: 'key', k: 'Backspace' }); });
  $('dosave').addEventListener('click', save);
  $('forget').addEventListener('click', function () { // one tap would delete the saved password and 2FA key
    var q = 'Удалить сохранённый вход на ' + data.s + '? Clair больше не сможет перезаходить сам.';
    var go = function (ok) { if (ok) send({ t: 'forget' }); };
    if (tg && tg.showConfirm) { try { return tg.showConfirm(q, go); } catch (e) {} }
    go(window.confirm(q));
  });
  $('note').addEventListener('click', function () { note('', true); });
  ['save', 'note'].forEach(function (id) { // the panels over the picture are not taps on the remote page
    ['pointerdown', 'pointerup', 'pointermove'].forEach(function (ev) { $(id).addEventListener(ev, function (e) { e.stopPropagation(); }); });
  });
  $('nosave').addEventListener('click', function () { saveDone = true; render(); });
  if (window.visualViewport) window.visualViewport.addEventListener('resize', function () { $('wrap').style.height = window.visualViewport.height + 'px'; placeImage(); });
  begin();
})();
