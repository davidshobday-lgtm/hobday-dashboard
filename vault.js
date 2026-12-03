/* Hobday Vault — encrypted sync for the dashboard and Salon Pro.
   Data lives in vault/*.enc in the GitHub repo, encrypted with AES-256-GCM.
   The key is derived from a passphrase (PBKDF2-SHA256), so the public repo only ever holds ciphertext.
   The GitHub write token is itself stored encrypted in vault/token.enc. */
(function () {
  const OWNER = 'davidshobday-lgtm', REPO = 'hobday-dashboard', BRANCH = 'main';
  const API = `https://api.github.com/repos/${OWNER}/${REPO}`;
  const RAW = `https://raw.githubusercontent.com/${OWNER}/${REPO}/${BRANCH}`;
  const KEY_LS = 'hv_key_v1';
  const enc = new TextEncoder(), dec = new TextDecoder();

  const b64 = buf => { let s = ''; const b = new Uint8Array(buf); for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s.replace(/\s/g, '')), c => c.charCodeAt(0));
  const lsGet = k => { try { return localStorage.getItem(k); } catch (e) { return null; } };
  const lsSet = (k, v) => { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch (e) {} };

  let key = null, token = null, meta = null;
  const shas = {};
  const timers = {}, pending = {}, saving = {};

  async function deriveKey(pass, m) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(m.salt), iterations: m.iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  async function encrypt(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, iv: b64(iv), ct: b64(ct) });
  }
  async function decrypt(text, k) {
    const e = JSON.parse(text);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, k || key, unb64(e.ct));
    return JSON.parse(dec.decode(pt));
  }

  async function rawGet(path) {
    const r = await fetch(`${RAW}/${path}?t=${Date.now()}`, { cache: 'no-store' });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error('GitHub ' + r.status);
    return r.text();
  }
  function gh(path, opts = {}) {
    const h = { Accept: 'application/vnd.github+json', ...(opts.headers || {}) };
    if (token) h.Authorization = 'Bearer ' + token;
    return fetch(API + path, { ...opts, headers: h, cache: 'no-store' });
  }
  async function listVault() {
    const r = await gh(`/contents/vault?ref=${BRANCH}&t=${Date.now()}`);
    if (r.status === 404) return {};
    if (!r.ok) throw new Error('GitHub ' + r.status);
    const out = {};
    (await r.json()).forEach(f => { out[f.name] = f.sha; });
    return out;
  }
  async function readBlob(sha) {
    const r = await gh(`/git/blobs/${sha}`);
    if (!r.ok) throw new Error('GitHub ' + r.status);
    const j = await r.json();
    return dec.decode(unb64(j.content));
  }
  async function putFile(path, text, message) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const body = { message, content: b64(enc.encode(text)), branch: BRANCH };
      if (shas[path]) body.sha = shas[path];
      const r = await gh(`/contents/${path}`, { method: 'PUT', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } });
      if (r.ok) { shas[path] = (await r.json()).content.sha; return; }
      if (r.status === 409 || r.status === 422) {
        // Someone else saved since we loaded: grab the current sha and overwrite (last write wins).
        const m = await gh(`/contents/${path}?ref=${BRANCH}&t=${Date.now()}`);
        shas[path] = m.ok ? (await m.json()).sha : undefined;
        continue;
      }
      if (r.status === 401 || r.status === 403) throw new Error('GitHub token rejected (' + r.status + '). Update it in Settings.');
      throw new Error('GitHub ' + r.status);
    }
    throw new Error('Save conflict, try again');
  }

  // ---------- UI ----------
  function overlay(html) {
    let o = document.getElementById('hvOverlay');
    if (!o) {
      o = document.createElement('div');
      o.id = 'hvOverlay';
      o.style.cssText = 'position:fixed;inset:0;z-index:99999;background:#0f172a;display:flex;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif';
      document.body.appendChild(o);
    }
    o.innerHTML = `<div style="background:#fff;color:#0f172a;border-radius:16px;padding:24px;width:100%;max-width:380px;box-shadow:0 20px 60px rgba(0,0,0,.4)">${html}</div>`;
    return o;
  }
  const inputCss = 'width:100%;box-sizing:border-box;padding:12px;border:1px solid #cbd5e1;border-radius:10px;font-size:16px;margin:6px 0 12px';
  const btnCss = 'width:100%;padding:12px;border:0;border-radius:10px;background:#0f766e;color:#fff;font-size:16px;font-weight:600;cursor:pointer';
  function closeOverlay() { const o = document.getElementById('hvOverlay'); if (o) o.remove(); }

  function askPassphrase(title, msg) {
    return new Promise(res => {
      overlay(`<div style="font-size:20px;font-weight:700;margin-bottom:6px">🔒 ${title}</div>
        <div style="font-size:14px;color:#475569;margin-bottom:12px">${msg}</div>
        <input id="hvPass" type="password" autocomplete="current-password" placeholder="Passphrase" style="${inputCss}">
        <div id="hvErr" style="color:#dc2626;font-size:13px;min-height:18px;margin-bottom:8px"></div>
        <button id="hvGo" style="${btnCss}">Unlock</button>`);
      const p = document.getElementById('hvPass'), go = document.getElementById('hvGo');
      const submit = () => { if (p.value) { go.textContent = 'Unlocking…'; go.disabled = true; res(p.value); } };
      go.onclick = submit; p.onkeydown = e => { if (e.key === 'Enter') submit(); };
      setTimeout(() => p.focus(), 50);
    });
  }
  function showErr(m) { const e = document.getElementById('hvErr'); const g = document.getElementById('hvGo'); if (e) e.textContent = m; if (g) { g.disabled = false; g.textContent = 'Unlock'; } }

  function askToken(msg) {
    return new Promise(res => {
      overlay(`<div style="font-size:20px;font-weight:700;margin-bottom:6px">GitHub access</div>
        <div style="font-size:14px;color:#475569;margin-bottom:12px">${msg || 'One-time step so saves can sync. Paste a fine-grained GitHub token with <b>Contents: Read and write</b> on <b>hobday-dashboard</b> only. It gets stored encrypted.'}</div>
        <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" style="font-size:14px;color:#0f766e">Create a token on GitHub →</a>
        <input id="hvTok" type="password" placeholder="github_pat_…" style="${inputCss};margin-top:12px">
        <div id="hvErr" style="color:#dc2626;font-size:13px;min-height:18px;margin-bottom:8px"></div>
        <button id="hvGo" style="${btnCss}">Save token</button>
        <button id="hvSkip" style="${btnCss};background:#e2e8f0;color:#0f172a;margin-top:8px">Read-only for now</button>`);
      document.getElementById('hvGo').onclick = () => { const v = document.getElementById('hvTok').value.trim(); if (v) res(v); };
      document.getElementById('hvSkip').onclick = () => res(null);
    });
  }

  // Returns '' if the token can write to the repo, otherwise a reason.
  // Write test: a PUT with a deliberately wrong sha. 409/422 means we're allowed to write (nothing is committed).
  async function checkToken(t) {
    const h = { Authorization: 'Bearer ' + t, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' };
    try {
      const r = await fetch(API, { headers: h });
      if (r.status === 401) return 'GitHub says that token is invalid or expired.';
      if (r.status === 404) return "That token can't see hobday-dashboard. Under Repository access, pick Only select repositories → hobday-dashboard.";
      if (!r.ok) return 'GitHub error ' + r.status + '.';
      const w = await fetch(API + '/contents/README.md', { method: 'PUT', headers: h, body: JSON.stringify({ message: 'probe', content: 'eA==', sha: '0000000000000000000000000000000000000000', branch: BRANCH }) });
      if (w.status === 409 || w.status === 422 || w.ok) return '';
      if (w.status === 403 || w.status === 404) return "That token can read the repo but can't write. Under Permissions → Repository permissions, set <b>Contents</b> to <b>Read and write</b>.";
      return 'GitHub error ' + w.status + ' testing write access.';
    } catch (e) { return 'Network error talking to GitHub: ' + e.message; }
  }

  // ---------- public ----------
  let _unlocking = null;
  function unlock() {
    return _unlocking || (_unlocking = doUnlock().catch(e => {
      _unlocking = null;
      overlay(`<div style="font-size:18px;font-weight:700;margin-bottom:8px">Sync problem</div><div style="font-size:14px;color:#475569;margin-bottom:14px">${String(e.message || e)}</div><button style="${btnCss}" onclick="location.reload()">Try again</button><button style="${btnCss};background:#e2e8f0;color:#0f172a;margin-top:8px" onclick="document.getElementById('hvOverlay').remove()">Use offline</button>`);
      throw e;
    }));
  }
  async function doUnlock() {
    if (key && meta) return true;
    let mt = await rawGet('vault/meta.json');
    if (!mt) { await setup(); closeOverlay(); return true; }
    meta = JSON.parse(mt);
    const tokText = await rawGet('vault/token.enc');

    const cached = lsGet(KEY_LS);
    if (cached) {
      try {
        const k = await crypto.subtle.importKey('raw', unb64(cached), 'AES-GCM', true, ['encrypt', 'decrypt']);
        await decrypt(meta.check, k);
        key = k;
      } catch (e) { lsSet(KEY_LS, null); }
    }
    let msg = 'Enter the vault passphrase. This device will remember it.';
    while (!key) {
      const pass = await askPassphrase('Unlock', msg);
      try {
        const k = await deriveKey(pass, meta);
        await decrypt(meta.check, k);
        key = k;
        lsSet(KEY_LS, b64(await crypto.subtle.exportKey('raw', k)));
      } catch (e) { showErr('Wrong passphrase'); msg = 'Wrong passphrase, try again.'; }
    }
    if (tokText) { try { token = (await decrypt(tokText)).token; } catch (e) { token = null; } }
    if (!token) {
      let m;
      while (true) {
        const t = await askToken(m);
        if (!t) break;
        const why = await checkToken(t);
        if (!why) {
          token = t;
          const s = await listVault().catch(() => ({}));
          if (s['token.enc']) shas['vault/token.enc'] = s['token.enc'];
          await putFile('vault/token.enc', await encrypt({ token: t, savedAt: new Date().toISOString() }), 'vault: store token');
          break;
        }
        m = why;
      }
    }
    closeOverlay();
    return true;
  }

  function askNewPassphrase(err) {
    return new Promise(res => {
      overlay(`<div style="font-size:20px;font-weight:700;margin-bottom:6px">🔒 Create a passphrase</div>
        <div style="font-size:14px;color:#475569;margin-bottom:12px">Everything gets encrypted with this before it's saved. Use 4 or more random words, and keep it in your password manager. If it's lost, the synced data can't be recovered.</div>
        <input id="hvP1" type="password" autocomplete="new-password" placeholder="Passphrase" style="${inputCss}">
        <input id="hvP2" type="password" autocomplete="new-password" placeholder="Type it again" style="${inputCss}">
        <div id="hvErr" style="color:#dc2626;font-size:13px;min-height:18px;margin-bottom:8px">${err || ''}</div>
        <button id="hvGo" style="${btnCss}">Create vault</button>`);
      document.getElementById('hvGo').onclick = () => {
        const a = document.getElementById('hvP1').value, b = document.getElementById('hvP2').value;
        if (a.length < 16) return showErr('Make it at least 16 characters (4+ words).');
        if (a !== b) return showErr("They don't match.");
        document.getElementById('hvGo').textContent = 'Setting up…';
        res(a);
      };
    });
  }

  // First run: get a token that can write, then a passphrase, then write meta + encrypted token.
  async function setup() {
    let m = 'First-time setup. Paste a fine-grained GitHub token with <b>Contents: Read and write</b> on <b>hobday-dashboard</b> only. It gets stored encrypted.';
    let pass = null;
    while (true) {
      while (!token) {
        const t = await askToken(m);
        const why = t ? await checkToken(t) : 'A token is needed for first-time setup.';
        if (!why) token = t; else m = why;
      }
      if (!pass) pass = await askNewPassphrase();
      try {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        meta = { v: 1, salt: b64(salt), iter: 600000 };
        key = await deriveKey(pass, meta);
        meta.check = await encrypt({ ok: true });
        await putFile('vault/meta.json', JSON.stringify(meta), 'vault: create');
        await putFile('vault/token.enc', await encrypt({ token, savedAt: new Date().toISOString() }), 'vault: store token');
        lsSet(KEY_LS, b64(await crypto.subtle.exportKey('raw', key)));
        return;
      } catch (e) {
        key = null; meta = null; token = null;
        m = "Couldn't save to GitHub: " + e.message + ' Check the token and try again.';
      }
    }
  }

  async function load(name) {
    await unlock();
    const path = `vault/${name}.enc`;
    let text;
    if (token) {
      const list = await listVault();
      if (!list[`${name}.enc`]) return null;
      shas[path] = list[`${name}.enc`];
      text = await readBlob(shas[path]);
    } else {
      text = await rawGet(path);
      if (!text) return null;
    }
    return decrypt(text);
  }

  function save(name, obj, delay = 2500) {
    pending[name] = obj;
    clearTimeout(timers[name]);
    timers[name] = setTimeout(() => flush(name), delay);
  }
  async function flush(name) {
    if (!key || !token || !pending[name]) return;
    if (saving[name]) { save(name, pending[name], 1500); return; }
    saving[name] = true;
    const obj = pending[name]; pending[name] = null;
    try {
      await putFile(`vault/${name}.enc`, await encrypt({ data: obj, savedAt: new Date().toISOString() }), `vault: save ${name}`);
      Vault.status = 'saved'; Vault.lastSaved = new Date();
      window.dispatchEvent(new CustomEvent('vault-saved', { detail: name }));
    } catch (e) {
      if (!pending[name]) pending[name] = obj;
      Vault.status = 'error: ' + e.message;
      window.dispatchEvent(new CustomEvent('vault-error', { detail: e.message }));
      clearTimeout(timers[name]); timers[name] = setTimeout(() => flush(name), 30000);
    }
    saving[name] = false;
  }

  async function replaceToken() {
    token = null;
    const t = await askToken('Paste the new token. It replaces the stored one.');
    if (t && !(await checkToken(t))) {
      token = t;
      const s = await listVault().catch(() => ({}));
      if (s['token.enc']) shas['vault/token.enc'] = s['token.enc'];
      await putFile('vault/token.enc', await encrypt({ token: t, savedAt: new Date().toISOString() }), 'vault: replace token');
    }
    closeOverlay();
    return !!token;
  }

  function lock() { lsSet(KEY_LS, null); key = null; token = null; location.reload(); }

  /* Union-merge two arrays of records. keyFn picks the identity; records in `primary` win. */
  function mergeArrays(primary = [], secondary = [], keyFn = r => r.id) {
    const seen = new Set(primary.map(keyFn));
    return primary.concat(secondary.filter(r => !seen.has(keyFn(r))));
  }

  window.addEventListener('beforeunload', e => { if (Object.values(pending).some(Boolean)) { Object.keys(pending).forEach(flush); e.preventDefault(); e.returnValue = ''; } });
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') Object.keys(pending).forEach(flush); });

  window.Vault = { unlock, load, save, flush, lock, replaceToken, mergeArrays, canWrite: () => !!token, status: 'idle', lastSaved: null };
})();
