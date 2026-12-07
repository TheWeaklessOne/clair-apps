# clair-apps

Telegram Mini App pages of Clair, a personal Telegram assistant. Published on GitHub Pages
at https://theweaklessone.github.io/clair-apps/.

- This repository holds code only: HTML, JS, CSS (plus the ciphertexts under `p/`, below). No names, dates or ids.
- A page gets its data only from the link's fragment (`#c1.<base64url JSON>`). Browsers never
  send the fragment to a server, so the data does not reach GitHub.
- The pages make no network requests: the Content-Security-Policy has `connect-src 'none'`, and
  the only external script is Telegram's `telegram-web-app.js`. No analytics. One exception, `login.html`
  (below): `connect-src wss:`, to the address its link names.
- The source lives in the Clair repository (`plugins/clair-telegram/miniapps/`); this repository is
  a copy published by `ops/miniapps-publish.sh`. Do not edit it here.

Encrypted pages, `p/`:

- `p/` holds pages Clair publishes with `tools/publish` (in the Clair repository), not with this folder's script:
  `p/index.html` and `p/viewer.js` (the viewer) and `p/d/<id>.bin` (ciphertext only, AES-256-GCM). The key of each page
  lives only in its link's fragment (`p/#<id>.<key>`), so GitHub never sees it and the repository holds no plaintext.
- The viewer's Content-Security-Policy has `connect-src 'self'`: its one request is its own ciphertext. No external
  scripts, `noindex`.

Pages:

- `birthday-month.html`: the birthday calendar for a month, data `{"m":"YYYY-MM","d":[[day,"Name"],…]}`.
- `login.html` (+ `login.js`, `login.css`): the login window. It shows a tab of Clair's own browser, streamed from the
  login gate on Clair's machine, and passes taps and typed text to it, so its owner logs in to a site from a phone.
  The link's fragment brings the gate's `wss://` address, a request id, a request secret and the gate's public key;
  the page talks to that address only, end-to-end encrypted (ECDH P-256, HKDF-SHA256 with the request secret,
  AES-256-GCM). It works only inside Telegram (signed launch data, checked by the gate).
