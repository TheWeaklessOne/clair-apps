// Viewer of Clair's encrypted pages (backlog 312; source: tools/publish/viewer/ in the Clair repository, copied to
// p/ of clair-apps by tools/publish). The link is .../p/#<id>.<key>: the key lives only in the fragment, which the
// browser never sends anywhere. The page fetches p/d/<id>.bin, decrypts it with WebCrypto (AES-256-GCM, AAD
// "clair-publish/1/<id>") and shows the HTML in a sandboxed iframe without allow-same-origin, so the content's own
// scripts cannot read this page or its fragment. Telegram appends its launch params after '?' or '&' in the
// fragment: everything from the first of them on is not ours.
(function (root) {
  'use strict';
  var ID_RX = /^(\d{8})-[A-Za-z0-9_-]{22}$/;
  var KEY_RX = /^[A-Za-z0-9_-]{43}$/;
  var MAGIC = [0x43, 0x50, 0x42, 0x31]; // "CPB1"

  var MESSAGES = {
    no_key: ['Нет ключа', 'В ссылке нет ключа к странице. Откройте ссылку целиком из Telegram — кнопкой под сообщением.'],
    bad_link: ['Ссылка повреждена', 'Ссылка обрезана или изменена. Откройте её заново из Telegram.'],
    not_found: ['Страницы нет', 'Страницу удалили или истёк её срок.'],
    expired: ['Срок истёк', 'Срок этой страницы истёк.'],
    bad_key: ['Не открывается', 'Ключ не подходит или файл повреждён. Откройте ссылку заново из Telegram.'],
    network: ['Нет сети', 'Не удалось загрузить страницу. Проверьте интернет и обновите.'],
    unsupported: ['Браузер не умеет', 'Этот браузер не поддерживает расшифровку. Откройте ссылку в другом браузере.'],
  };

  /** {id, key} from a location.hash, or {error: 'no_key' | 'bad_link'}. */
  function parseFragment(hash) {
    var raw = String(hash == null ? '' : hash).replace(/^#/, '').split(/[?&]/)[0];
    if (!raw) return { error: 'no_key' };
    var dot = raw.indexOf('.');
    if (dot < 0) return ID_RX.test(raw) ? { error: 'no_key' } : { error: 'bad_link' };
    var id = raw.slice(0, dot), key = raw.slice(dot + 1);
    if (!ID_RX.test(id)) return { error: 'bad_link' };
    if (!key) return { error: 'no_key' };
    if (!KEY_RX.test(key)) return { error: 'bad_link' };
    return { id: id, key: key };
  }

  function base64urlToBytes(text) {
    var b64 = text.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function fail(code) {
    var e = new Error(code);
    e.code = code;
    return e;
  }

  /** The payload {v, title, created, expires, html} of a blob; rejects with code 'bad_key' on any mismatch. */
  function decrypt(blob, id, key) {
    var subtle = root.crypto && root.crypto.subtle;
    if (!subtle) return Promise.reject(fail('unsupported'));
    var bytes = blob instanceof Uint8Array ? blob : new Uint8Array(blob);
    for (var i = 0; i < MAGIC.length; i++) {
      if (bytes[i] !== MAGIC[i]) return Promise.reject(fail('bad_key'));
    }
    if (bytes.length < 4 + 12 + 16) return Promise.reject(fail('bad_key'));
    var enc = new TextEncoder();
    return subtle.importKey('raw', base64urlToBytes(key), { name: 'AES-GCM' }, false, ['decrypt'])
      .then(function (k) {
        return subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(4, 16),
          additionalData: enc.encode('clair-publish/1/' + id) }, k, bytes.slice(16));
      })
      .then(function (plain) {
        var payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
        if (!payload || payload.v !== 1 || typeof payload.html !== 'string') throw fail('bad_key');
        return payload;
      }, function () { throw fail('bad_key'); });
  }

  /** True when the payload's expiry date (YYYY-MM-DD, UTC) is before today. */
  function isExpired(payload, now) {
    var today = (now || new Date()).toISOString().slice(0, 10);
    return typeof payload.expires === 'string' && payload.expires < today;
  }

  /** The content with <base target="_blank"> first in its head, so links open outside the frame. */
  function prepareHtml(page) {
    var base = '<base target="_blank">';
    if (/<head[^>]*>/i.test(page)) return page.replace(/<head[^>]*>/i, function (m) { return m + base; });
    if (/<html[^>]*>/i.test(page)) return page.replace(/<html[^>]*>/i, function (m) { return m + '<head>' + base + '</head>'; });
    return base + page;
  }

  function showMessage(doc, code) {
    var m = MESSAGES[code] || MESSAGES.bad_key;
    var box = doc.getElementById('msg');
    doc.getElementById('msg-title').textContent = m[0];
    doc.getElementById('msg-text').textContent = m[1];
    box.hidden = false;
    doc.title = m[0];
  }

  /** Shows the payload full screen in a sandboxed iframe (scripts yes, same origin no). */
  function render(doc, payload) {
    var frame = doc.createElement('iframe');
    frame.setAttribute('sandbox', 'allow-scripts allow-popups allow-popups-to-escape-sandbox');
    frame.setAttribute('referrerpolicy', 'no-referrer');
    frame.setAttribute('title', payload.title || 'Страница');
    frame.className = 'page';
    frame.srcdoc = prepareHtml(payload.html);
    doc.body.appendChild(frame);
    doc.title = payload.title || 'Страница';
  }

  /** In a Mini App: ready and expand, nothing else (no Telegram SDK script is loaded). */
  function telegramReady() {
    try {
      var ev = ['web_app_ready', 'web_app_expand'];
      if (root.TelegramWebviewProxy && root.TelegramWebviewProxy.postEvent) {
        ev.forEach(function (e) { root.TelegramWebviewProxy.postEvent(e, ''); });
      } else if (root.parent && root.parent !== root) {
        ev.forEach(function (e) {
          root.parent.postMessage(JSON.stringify({ eventType: e, eventData: '' }), 'https://web.telegram.org');
        });
      }
    } catch (e) { /* not in Telegram */ }
  }

  function start() {
    var doc = root.document;
    var link = parseFragment(root.location.hash);
    telegramReady();
    if (link.error) return showMessage(doc, link.error);
    var day = link.id.slice(0, 4) + '-' + link.id.slice(4, 6) + '-' + link.id.slice(6, 8);
    if (isExpired({ expires: day })) return showMessage(doc, 'expired');
    var rand = Math.random().toString(36).slice(2);
    root.fetch('d/' + link.id + '.bin?' + rand, { cache: 'no-store', credentials: 'omit' })
      .then(function (r) {
        if (r.status === 404) throw fail('not_found');
        if (!r.ok) throw fail('network');
        return r.arrayBuffer();
      }, function () { throw fail('network'); })
      .then(function (buf) { return decrypt(new Uint8Array(buf), link.id, link.key); })
      .then(function (payload) {
        if (isExpired(payload)) return showMessage(doc, 'expired');
        render(doc, payload);
      })
      .catch(function (e) { showMessage(doc, (e && e.code) || 'bad_key'); });
  }

  var api = { parseFragment: parseFragment, decrypt: decrypt, render: render, prepareHtml: prepareHtml,
    isExpired: isExpired, MESSAGES: MESSAGES, start: start };
  root.ClairPublish = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else if (root.document) {
    if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', start);
    else start();
  }
})(typeof window !== 'undefined' ? window : globalThis);
