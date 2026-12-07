/* Vault Links MVP — offline-first Firefox extension. No network calls are made here. */
(() => {
  'use strict';

  const STORAGE_KEY = 'vault-links-vault';
  const PBKDF2_ITERATIONS = 310000;
  const AUTO_LOCK_DEFAULT = 30;
  const LARGE_OPEN_THRESHOLD = 5;
  const IMPORT_MAX_CHARS = 5 * 1024 * 1024;
  const browserApi = globalThis.browser || globalThis.chrome || null;
  const sendRuntimeMessage = (message) => browserApi?.runtime?.sendMessage ? browserApi.runtime.sendMessage(message).catch(() => null) : Promise.resolve(null);
  const appRoot = document.querySelector('#app-root');
  const dialogLayer = document.querySelector('#dialog-layer');
  const toastRegion = document.querySelector('#toast-region');
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const coarseQuery = window.matchMedia('(pointer: coarse)');
  const isTouch = () => coarseQuery.matches;

  const session = {
    vault: null,
    cryptoKey: null,
    keyB64: null,
    selectedFolderId: null,
    modal: null,
    pendingAction: null,
    tabs: [],
    tabListeners: [],
    sidebarOpen: false,
    saveState: 'idle',
    lastActivity: Date.now()
  };

  const uid = (prefix) => `${prefix}_${crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}_${Math.random().toString(16).slice(2)}`}`;
  const now = () => Date.now();
  const clone = (value) => JSON.parse(JSON.stringify(value));
  const escapeHtml = (value = '') => String(value).replace(/[&<>'"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[char]));
  const formatDate = (timestamp) => new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: 'short', year: 'numeric' }).format(timestamp);
  const isValidUrl = (value) => {
    try {
      const url = new URL(value);
      return ['http:', 'https:', 'ftp:'].includes(url.protocol);
    } catch {
      return false;
    }
  };
  const normalizeUrl = (value) => value.trim();
  const getFolder = (id) => session.vault?.folders.find((folder) => folder.id === id) || null;
  const totalLinks = () => session.vault?.folders.reduce((sum, folder) => sum + folder.links.length, 0) || 0;

  function base64FromBytes(bytes) {
    let binary = '';
    bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
    return btoa(binary);
  }

  function bytesFromBase64(value) {
    const binary = atob(value);
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  }

  async function importAesKey(rawBytes) {
    return crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function deriveKey(password, salt) {
    const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' }, material, 256);
    const raw = new Uint8Array(bits);
    return { key: await importAesKey(raw), rawB64: base64FromBytes(raw) };
  }

  async function encryptData(data, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(data)));
    return { encryptedData: base64FromBytes(new Uint8Array(encrypted)), iv: base64FromBytes(iv) };
  }

  async function decryptData(envelope, key) {
    const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytesFromBase64(envelope.iv) }, key, bytesFromBase64(envelope.encryptedData));
    return JSON.parse(decoder.decode(decrypted));
  }

  async function readEnvelope() {
    if (browserApi?.storage?.local) {
      const stored = await browserApi.storage.local.get(STORAGE_KEY);
      return stored[STORAGE_KEY] || null;
    }
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null');
    } catch {
      return null;
    }
  }

  async function writeEnvelope(envelope) {
    if (browserApi?.storage?.local) {
      await browserApi.storage.local.set({ [STORAGE_KEY]: envelope });
      return;
    }
    localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
  }

  async function createVault(password) {
    if (await readEnvelope()) throw new Error('Já existe um vault neste perfil. Use a senha mestra para desbloqueá-lo.');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const { key, rawB64 } = await deriveKey(password, salt);
    const vault = {
      version: 1,
      folders: [],
      settings: { autoLockMinutes: AUTO_LOCK_DEFAULT }
    };
    const encrypted = await encryptData(vault, key);
    await writeEnvelope({ version: 1, salt: base64FromBytes(salt), ...encrypted });
    session.vault = vault;
    session.cryptoKey = key;
    session.lastActivity = now();
    session.keyB64 = rawB64;
    await sendRuntimeMessage({ type: 'session:start', vault: clone(vault), keyB64: rawB64 });
  }

  async function saveVault() {
    if (!session.vault || !session.cryptoKey) throw new Error('Vault bloqueado.');
    const envelope = await readEnvelope();
    if (!envelope?.salt) throw new Error('Não foi possível localizar o salt do vault.');
    const encrypted = await encryptData(session.vault, session.cryptoKey);
    await writeEnvelope({ version: 1, salt: envelope.salt, ...encrypted });
    touchActivity();
    await sendRuntimeMessage({ type: 'session:sync', vault: clone(session.vault), keyB64: session.keyB64 });
  }

  async function unlockVault(password) {
    const envelope = await readEnvelope();
    if (!envelope?.salt || !envelope?.iv || !envelope?.encryptedData) throw new Error('Vault inválido ou corrompido.');
    const { key, rawB64 } = await deriveKey(password, bytesFromBase64(envelope.salt));
    let vault;
    try {
      vault = await decryptData(envelope, key);
    } catch {
      throw new Error('Senha incorreta. O vault não pôde ser descriptografado.');
    }
    if (!Array.isArray(vault.folders)) throw new Error('Estrutura do vault inválida.');
    vault.settings = { autoLockMinutes: AUTO_LOCK_DEFAULT, ...(vault.settings || {}) };
    session.vault = vault;
    session.cryptoKey = key;
    session.selectedFolderId = null;
    session.lastActivity = now();
    session.keyB64 = rawB64;
    await sendRuntimeMessage({ type: 'session:start', vault: clone(vault), keyB64: rawB64 });
  }

  function lockVault() {
    envelopeHint = envelopeHint || { locked: true };
    session.vault = null;
    session.cryptoKey = null;
    session.keyB64 = null;
    session.selectedFolderId = null;
    session.saveState = 'idle';
    session.modal = null;
    session.pendingAction = null;
    session.tabs = [];
    stopTabListeners();
    sendRuntimeMessage({ type: 'session:lock' });
    closeModal();
    render();
    showToast('Vault bloqueado.', 'info');
  }

  function touchActivity() {
    session.lastActivity = now();
    if (session.vault && session.cryptoKey) sendRuntimeMessage({ type: 'session:touch' });
  }

  const TOAST_DURATION = 5000;
  const TOAST_MAX = 5;
  const TOAST_ICONS = {
    success: 'M12 2a10 10 0 100 20 10 10 0 000-20zm-1.5 14.5l-4-4 1.4-1.4 2.6 2.6 5.6-5.6 1.4 1.4-7 7z',
    error: 'M12 2a10 10 0 100 20 10 10 0 000-20zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z',
    info: 'M12 2a10 10 0 100 20 10 10 0 000-20zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z',
    warning: 'M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z'
  };

  const TOAST_GAP_REM = 0.375;
  const TOAST_PEEK_REM = 0.5;
  let toastsExpanded = false;

  function layoutToasts() {
    const list = [...toastRegion.querySelectorAll('.toast:not(.leaving)')];
    const n = list.length;
    if (n <= 1 && isTouch()) toastsExpanded = false;
    if (!n) { toastRegion.style.height = '0px'; toastRegion.style.width = '0px'; return; }
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
    const gap = TOAST_GAP_REM * rem;
    const peek = TOAST_PEEK_REM * rem;
    const frontHeight = list[n - 1]._h;
    const expanded = toastsExpanded && n > 1;
    let offset = 0;
    for (let i = n - 1; i >= 0; i--) {
      const toast = list[i];
      const depth = n - 1 - i;
      toast.style.zIndex = String(i + 1);
      if (expanded) {
        toast.style.height = `${toast._h}px`;
        toast.style.translate = `0 ${-offset}px`;
        toast.style.scale = '1';
        toast.style.opacity = '1';
        toast.style.pointerEvents = '';
        offset += toast._h + gap;
      } else {
        toast.style.height = `${depth === 0 ? toast._h : frontHeight}px`;
        toast.style.translate = `0 ${-Math.min(depth, 3) * peek}px`;
        toast.style.scale = String(1 - Math.min(depth, 3) * 0.06);
        toast.style.opacity = depth >= 3 ? '0' : String(1 - depth * 0.2);
        toast.style.pointerEvents = depth === 0 ? '' : 'none';
      }
    }
    toastRegion.style.height = `${expanded ? offset - gap : frontHeight + Math.min(n - 1, 3) * peek}px`;
    toastRegion.style.width = `${Math.max(...list.map((toast) => toast._w))}px`;
  }

  toastRegion.addEventListener('pointerenter', (event) => { if (event.pointerType === 'touch') return; toastsExpanded = true; layoutToasts(); });
  toastRegion.addEventListener('pointerleave', (event) => { if (event.pointerType === 'touch') return; toastsExpanded = false; layoutToasts(); });
  toastRegion.addEventListener('focusin', () => { toastsExpanded = true; layoutToasts(); });
  toastRegion.addEventListener('focusout', () => { toastsExpanded = false; layoutToasts(); });
  toastRegion.addEventListener('click', (event) => {
    if (!isTouch() || event.target.closest('.toast-close')) return;
    toastsExpanded = !toastsExpanded;
    layoutToasts();
  });

  function dismissToast(toast) {
    if (!toast.isConnected || toast.classList.contains('leaving')) return;
    toast.classList.add('leaving');
    const remove = () => { toast.remove(); layoutToasts(); };
    toast.addEventListener('animationend', (event) => { if (event.target === toast) remove(); });
    window.setTimeout(remove, 450);
    layoutToasts();
  }

  function showToast(message, type = 'success') {
    const kind = TOAST_ICONS[type] ? type : 'success';
    const toast = document.createElement('div');
    toast.className = `toast toast--${kind}`;
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    toast.style.setProperty('--toast-duration', `${TOAST_DURATION}ms`);

    const icon = document.createElement('div');
    icon.className = 'toast-icon';
    icon.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="${TOAST_ICONS[kind]}"/></svg>`;

    const content = document.createElement('div');
    content.className = 'toast-message';
    content.textContent = message;

    const closeButton = document.createElement('button');
    closeButton.className = 'toast-close';
    closeButton.type = 'button';
    closeButton.setAttribute('aria-label', 'Fechar notificação');
    closeButton.innerHTML = '<svg viewBox="0 0 14 16" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="M7.71 8.23l3.75 3.75-1.48 1.48-3.75-3.75-3.75 3.75L1 11.98l3.75-3.75L1 4.48 2.48 3l3.75 3.75L9.98 3l1.48 1.48-3.75 3.75z"/></svg>';
    closeButton.addEventListener('click', () => dismissToast(toast));

    const progress = document.createElement('div');
    progress.className = 'toast-progress';
    progress.addEventListener('animationend', () => dismissToast(toast));

    toast.append(icon, content, closeButton, progress);
    toastRegion.appendChild(toast);
    toast._h = toast.offsetHeight;
    toast._w = toast.offsetWidth;
    layoutToasts();
    const visible = [...toastRegion.querySelectorAll('.toast:not(.leaving)')];
    visible.slice(0, Math.max(0, visible.length - TOAST_MAX)).forEach(dismissToast);
  }

  function authView(hasVault) {
    return `<section class="auth-screen">
      <div class="auth-card">
        <div class="brand-lockup">
          <div class="brand-mark" aria-hidden="true">V</div>
          <div><p class="brand-name">Vault Links</p><p class="brand-caption">Privacidade por padrão</p></div>
        </div>
        <p class="eyebrow">${hasVault ? 'Vault protegido' : 'Primeiro acesso'}</p>
        <h1>${hasVault ? 'Desbloqueie seus links.' : 'Seu cofre, no seu dispositivo.'}</h1>
        <p class="lede">${hasVault ? 'A senha mestra descriptografa o vault somente nesta sessão. Ela nunca é armazenada.' : 'Crie uma senha mestra para proteger seus links localmente. Sem contas, sem nuvem e sem rastreamento.'}</p>
        <form class="form-stack" data-form="${hasVault ? 'unlock' : 'setup'}" novalidate>
          <div class="field"><label for="master-password">Senha mestra</label><input id="master-password" name="password" type="password" autocomplete="${hasVault ? 'current-password' : 'new-password'}" aria-describedby="auth-error" ${isTouch() ? '' : 'autofocus'} /></div>
          ${hasVault ? '' : '<div class="field"><label for="confirm-password">Confirme a senha</label><input id="confirm-password" name="confirmation" type="password" autocomplete="new-password" aria-describedby="auth-error" /></div>'}
          <p class="form-error auth-error" id="auth-error" data-auth-error role="alert" aria-live="polite"></p>
          <button class="primary-button" type="submit">${hasVault ? 'Desbloquear vault' : 'Criar vault local'}</button>
        </form>
        <div class="offline-note" style="padding-left:0;padding-right:0;margin-top:1.375rem;"><span aria-hidden="true">●</span><span>Armazenamento local criptografado. Nenhum dado sai do Firefox.</span></div>
      </div>
    </section>`;
  }

  function sidebar() {
    const folders = session.vault.folders;
    const autoLock = Number(session.vault.settings?.autoLockMinutes || AUTO_LOCK_DEFAULT);
    return `<aside class="sidebar ${session.sidebarOpen ? 'is-open' : ''}" id="sidebar">
      <div class="sidebar-header"><div class="sidebar-brand"><div class="brand-mark" aria-hidden="true">V</div><div><p class="brand-name">Vault Links</p><p class="brand-caption">Vault local criptografado</p></div><button class="icon-button sidebar-close" data-action="toggle-sidebar" aria-label="Fechar menu">×</button></div></div>
      <div class="settings-bar"><div><strong>Proteção de sessão</strong><span>Bloqueio automático por inatividade</span></div><label>Bloquear após <select data-autolock aria-label="Período de bloqueio automático"><option value="5" ${autoLock === 5 ? 'selected' : ''}>5 minutos</option><option value="15" ${autoLock === 15 ? 'selected' : ''}>15 minutos</option><option value="30" ${autoLock === 30 ? 'selected' : ''}>30 minutos</option><option value="60" ${autoLock === 60 ? 'selected' : ''}>60 minutos</option></select></label></div>
      <div class="sidebar-section">
        <div class="sidebar-section-heading"><span>Pastas</span><button class="icon-button" data-action="open-create-folder" aria-label="Criar pasta" title="Criar pasta">+</button></div>
        <nav class="folder-nav" aria-label="Pastas">
          ${folders.length ? folders.map((folder) => `<button class="${folder.id === session.selectedFolderId ? 'active' : ''}" data-action="select-folder" data-folder-id="${folder.id}"><span class="folder-label"><span aria-hidden="true">⌁</span><span>${escapeHtml(folder.name)}</span></span><span class="folder-count">${folder.links.length}</span></button>`).join('') : '<p class="offline-note">Crie sua primeira pasta para começar a salvar links.</p>'}
        </nav>
      </div>
      <div class="sidebar-footer"><div class="offline-note"><span aria-hidden="true">◉</span><span>Offline por design. Seus dados ficam no perfil local.</span></div><div class="backup-row"><button class="secondary-button" data-action="export-all">Exportar tudo</button><button class="secondary-button" data-action="import-all">Importar tudo</button></div><button class="secondary-button" data-action="lock">Bloquear vault</button></div>
    </aside>`;
  }

  function foldersView() {
    const folders = session.vault.folders;
    return `<div class="content-topline"><div><p class="page-kicker">Seu espaço local</p><h2>Pastas do vault</h2></div><div class="button-row">${folders.length ? '<button class="primary-button" data-action="open-create-folder">+ Nova pasta</button>' : ''}</div></div>
      ${folders.length ? `<div class="folder-grid">${folders.map((folder) => `<button class="folder-card" data-action="open-folder" data-folder-id="${folder.id}"><div class="folder-icon" aria-hidden="true">⌁</div><div><h3>${escapeHtml(folder.name)}</h3><p>${folder.links.length} ${folder.links.length === 1 ? 'link salvo' : 'links salvos'}</p></div></button>`).join('')}</div>` : `<div class="empty-state"><div><div class="empty-symbol" aria-hidden="true">+</div><h3>Nenhuma pasta ainda</h3><p>Crie uma pasta para começar a salvar as abas que você quer manter por perto.</p><button class="primary-button" data-action="open-create-folder">Criar primeira pasta</button></div></div>`}`;
  }

  function folderView(folder) {
    const toolbar = `<div class="folder-toolbar"><div class="button-row"><button class="quiet-button" data-action="import-folder">Importar</button><button class="quiet-button" data-action="export-folder">Exportar</button></div>${folder.links.length ? `<button class="quiet-button" data-action="open-all">Abrir todos (${folder.links.length})</button>` : ''}</div>`;
    return `<div class="folder-back-row"><button class="secondary-button folder-back-button" data-action="back-to-folders" aria-label="Voltar para todas as pastas">← <span>Voltar às pastas</span></button><div class="button-row folder-management"><button class="quiet-button" data-action="rename-folder">Renomear pasta</button><button class="quiet-button" data-action="delete-folder">Excluir pasta</button></div></div><div class="content-topline"><div class="folder-heading"><p class="page-kicker">Pasta selecionada</p><h2>${escapeHtml(folder.name)}</h2></div><div class="button-row folder-actions"><button class="primary-button" data-action="open-add-links"><span class="button-symbol" aria-hidden="true">+</span> Adicionar links</button></div></div>
      ${toolbar}${folder.links.length ? `<div class="link-list">${folder.links.map((link) => `<article class="link-item"><div class="link-main"><p class="link-title" title="${escapeHtml(link.title)}">${escapeHtml(link.title || link.url)}</p><code class="link-url" title="${escapeHtml(link.url)}">${escapeHtml(link.url)}</code></div><div class="link-actions"><div><small class="link-date">Salvo em ${formatDate(link.createdAt)}</small></div><div><button class="open-action" data-action="open-link" data-link-id="${link.id}">Abrir</button><button data-action="open-edit-link" data-link-id="${link.id}">Editar</button><button data-action="delete-link" data-link-id="${link.id}">Excluir</button></div></div></article>`).join('')}</div>` : `<div class="empty-state"><div><button class="empty-symbol empty-action" data-action="open-add-links" aria-label="Adicionar links" title="Adicionar links">+</button><h3>Esta pasta está vazia</h3><p>Clique no + para escolher uma aba aberta.</p></div></div>`}`;
  }

  function appView() {
    const folder = getFolder(session.selectedFolderId);
    return `<div class="app-shell">${session.sidebarOpen ? '<div class="sidebar-overlay" data-action="toggle-sidebar" aria-hidden="true"></div>' : ''}${sidebar()}<section class="content"><div class="content-inner"><div class="button-row" style="margin-bottom:0.875rem;"><button class="icon-button mobile-menu" data-action="toggle-sidebar" aria-label="${session.sidebarOpen ? 'Fechar menu' : 'Abrir menu'}" aria-expanded="${session.sidebarOpen}">${session.sidebarOpen ? '×' : '☰'}</button><span class="offline-note" style="padding:0;">${totalLinks()} ${totalLinks() === 1 ? 'link salvo' : 'links salvos'} · vault criptografado</span></div>${folder ? folderView(folder) : foldersView()}</div></section></div>`;
  }

  function render() {
    const hasVault = Boolean(readEnvelopeSyncHint());
    appRoot.innerHTML = session.vault ? appView() : authView(hasVault);
    if (session.modal) renderModal();
  }

  // A synchronous hint avoids flashing the setup screen while the async storage read completes.
  let envelopeHint = null;
  const readEnvelopeSyncHint = () => envelopeHint;

  async function bootstrap() {
    try {
      envelopeHint = await readEnvelope();
      const activeSession = await sendRuntimeMessage({ type: 'session:get' });
      if (activeSession?.unlocked && activeSession.vault && activeSession.keyB64) {
        session.vault = activeSession.vault;
        session.keyB64 = activeSession.keyB64;
        session.cryptoKey = await importAesKey(bytesFromBase64(activeSession.keyB64));
        sendRuntimeMessage({ type: 'session:touch' });
        session.selectedFolderId = null;
        session.lastActivity = now();
        render();
        return;
      }
      render();
    } catch {
      appRoot.innerHTML = authView(false);
      showToast('Erro ao acessar os dados.', 'error');
    }
  }

  function openModal(type, data = {}) {
    session.modal = { type, data };
    renderModal();
    const first = dialogLayer.querySelector('input, button');
    first?.focus();
  }

  function closeModal() {
    session.modal = null;
    session.pendingAction = null;
    stopTabListeners();
    dialogLayer.hidden = true;
    dialogLayer.innerHTML = '';
  }

  function modalShell(title, description, body, footer = '', wide = false) {
    dialogLayer.hidden = false;
    dialogLayer.innerHTML = `<div class="dialog-backdrop" data-action="close-modal"><section class="dialog ${wide ? 'wide' : ''}" role="dialog" aria-modal="true" aria-labelledby="dialog-title" data-dialog-content><div class="dialog-header"><div><h2 id="dialog-title">${title}</h2>${description ? `<p>${description}</p>` : ''}</div><button class="icon-button dialog-close" data-action="close-modal" aria-label="Fechar">×</button></div>${body}${footer ? `<div class="dialog-footer">${footer}</div>` : ''}</section></div>`;
  }

  function renderModal() {
    if (!session.modal) return closeModal();
    const { type, data } = session.modal;
    if (type === 'create-folder') {
      modalShell('Nova pasta', 'Dê um nome curto para encontrar seus links rapidamente.', `<form class="form-stack" data-form="create-folder"><div class="field"><label for="folder-name">Nome da pasta</label><input id="folder-name" name="name" maxlength="60" required autofocus placeholder="Ex.: Pesquisa, Trabalho..." /></div><p class="form-error" data-modal-error role="alert"></p><div class="dialog-footer"><button type="button" class="quiet-button" data-action="close-modal">Cancelar</button><button type="submit" class="primary-button">Criar pasta</button></div></form>`);
    } else if (type === 'rename-folder') {
      modalShell('Renomear pasta', 'O nome é salvo dentro do vault criptografado.', `<form class="form-stack" data-form="rename-folder"><div class="field"><label for="folder-name">Nome da pasta</label><input id="folder-name" name="name" maxlength="60" required value="${escapeHtml(data.folder.name)}" autofocus /></div><p class="form-error" data-modal-error role="alert"></p><div class="dialog-footer"><button type="button" class="quiet-button" data-action="close-modal">Cancelar</button><button type="submit" class="primary-button">Salvar nome</button></div></form>`);
    } else if (type === 'edit-link') {
      modalShell('Editar link', 'Atualize o título ou a URL desta entrada.', `<form class="form-stack" data-form="edit-link"><div class="field"><label for="link-title">Título</label><input id="link-title" name="title" maxlength="180" required value="${escapeHtml(data.link.title)}" /></div><div class="field"><label for="link-url">URL</label><input id="link-url" name="url" type="url" required value="${escapeHtml(data.link.url)}" /></div><p class="form-error" data-modal-error role="alert"></p><div class="dialog-footer"><button type="button" class="quiet-button" data-action="close-modal">Cancelar</button><button type="submit" class="primary-button">Salvar alterações</button></div></form>`);
    } else if (type === 'import') {
      const single = data.scope === 'folder';
      modalShell(single ? 'Importar pasta' : 'Importar tudo', single ? 'Escolha o arquivo exportado de uma pasta ou cole o conteúdo. Links repetidos são ignorados.' : 'Escolha um arquivo exportado ou cole o conteúdo. Pastas com o mesmo nome são mescladas.', `<form class="form-stack" data-form="import"><div class="button-row"><button type="button" class="secondary-button" data-action="pick-import-file">Escolher arquivo</button><input type="file" id="import-file" accept=".json,application/json" hidden /></div><div class="field"><label for="import-text">Conteúdo</label><textarea id="import-text" name="json" rows="8" spellcheck="false" placeholder="Cole aqui o JSON exportado"></textarea></div><p class="form-error" data-modal-error role="alert"></p><div class="dialog-footer"><button type="button" class="quiet-button" data-action="close-modal">Cancelar</button><button type="submit" class="primary-button">Importar</button></div></form>`);
    } else if (type === 'confirm') {
      modalShell(data.title, '', `<p class="confirm-copy">${data.message}</p><p class="form-error" data-modal-error role="alert"></p><form data-form="confirm-action"><div class="dialog-footer"><button type="button" class="quiet-button" data-action="close-modal">Cancelar</button><button type="submit" class="${data.danger ? 'danger-button' : 'primary-button'}">${data.confirmLabel || 'Confirmar'}</button></div></form>`);
    } else if (type === 'add-links') {
      const folder = getFolder(session.selectedFolderId);
      const savedUrls = new Set(folder?.links.map((link) => link.url) || []);
      session.tabs = session.tabs.filter((tab) => !savedUrls.has(tab.url));
      modalShell('Adicionar links', 'Escolha abas com URLs válidas. A lista acompanha as mudanças nas abas abertas.', `<div class="button-row spread"><span class="offline-note" style="padding:0;">${session.tabs.length} ${session.tabs.length === 1 ? 'aba válida' : 'abas válidas'}</span><button class="secondary-button" type="button" data-action="add-all-tabs" ${session.tabs.length ? '' : 'disabled'}>Adicionar todas</button></div><div class="tab-list" aria-live="polite">${session.tabs.length ? session.tabs.map((tab) => `<div class="tab-row"><div><p class="tab-title" title="${escapeHtml(tab.title)}">${escapeHtml(tab.title || 'Sem título')}</p><code class="tab-url" title="${escapeHtml(tab.url)}">${escapeHtml(tab.url)}</code></div><button class="secondary-button" data-action="add-tab" data-tab-url="${encodeURIComponent(tab.url)}" data-tab-title="${encodeURIComponent(tab.title || tab.url)}">Adicionar</button></div>`).join('') : '<div class="empty-state" style="min-height:9.375rem;"><div><div class="empty-symbol" aria-hidden="true">⌁</div><h3>Nenhuma aba válida encontrada</h3><p>Abra uma página HTTP, HTTPS ou FTP no Firefox para adicioná-la ao vault.</p></div></div>'}</div><div class="dialog-footer"><button type="button" class="quiet-button" data-action="close-modal">Fechar</button></div>`, '', true);
    }
  }

  async function queryTabs() {
    if (browserApi?.tabs?.query) {
      const tabs = await browserApi.tabs.query({});
      return tabs.filter((tab) => isValidUrl(tab.url || '')).map((tab) => ({ title: tab.title || tab.url, url: normalizeUrl(tab.url) }));
    }
    return [];
  }

  async function refreshTabs() {
    try {
      session.tabs = await queryTabs();
      if (session.modal?.type === 'add-links') renderModal();
    } catch {
      showToast('Não consegui ler as abas.', 'error');
    }
  }

  function startTabListeners() {
    stopTabListeners();
    if (!browserApi?.tabs) { refreshTabs(); return; }
    const update = () => refreshTabs();
    const events = [browserApi.tabs.onCreated, browserApi.tabs.onRemoved, browserApi.tabs.onUpdated, browserApi.tabs.onReplaced];
    events.forEach((event) => { if (event?.addListener) { event.addListener(update); session.tabListeners.push([event, update]); } });
    refreshTabs();
  }

  function stopTabListeners() {
    session.tabListeners.forEach(([event, listener]) => event.removeListener?.(listener));
    session.tabListeners = [];
  }

  async function addLinks(links, { closeAfterSave = true } = {}) {
    const folder = getFolder(session.selectedFolderId);
    if (!folder || session.saveState === 'saving') return;
    const previousTabs = clone(session.tabs);
    const selectedUrls = new Set(links.map((link) => link.url));
    const existing = new Set(folder.links.map((link) => link.url));
    const fresh = links.filter((link) => isValidUrl(link.url) && !existing.has(link.url));
    session.tabs = session.tabs.filter((tab) => !selectedUrls.has(tab.url));
    if (!fresh.length) {
      if (session.modal?.type === 'add-links') renderModal();
      return;
    }
    const previousLinks = clone(folder.links);
    fresh.forEach((link) => folder.links.push({ id: uid('link'), title: link.title || link.url, url: link.url, createdAt: now(), updatedAt: now() }));
    folder.updatedAt = now();
    session.saveState = 'saving';
    if (closeAfterSave) closeModal();
    render();
    try {
      await saveVault();
      session.saveState = 'saved';
      render();
      showToast(`${fresh.length} ${fresh.length === 1 ? 'link salvo' : 'links salvos'}.`);
    } catch (error) {
      folder.links = previousLinks;
      session.tabs = previousTabs;
      session.saveState = 'idle';
      render();
      showToast('Não foi possível salvar.', 'error');
    } finally {
      window.setTimeout(() => {
        if (session.saveState === 'saved') {
          session.saveState = 'idle';
          render();
        }
      }, 1200);
    }
  }

  async function openUrl(url) {
    if (browserApi?.tabs?.create) await browserApi.tabs.create({ url });
    else window.open(url, '_blank', 'noopener,noreferrer');
  }

  async function openAllLinks(folder) {
    if (!folder.links.length) return;
    for (const link of folder.links) await openUrl(link.url);
    showToast(`${folder.links.length} abas abertas.`);
  }

  async function handleAuth(form) {
    const data = new FormData(form);
    const password = String(data.get('password') || '');
    const error = form.querySelector('[data-auth-error]');
    const setError = (message, fields = []) => {
      error.textContent = message;
      form.querySelectorAll('input').forEach((input) => input.removeAttribute('aria-invalid'));
      fields.forEach((field) => field?.setAttribute('aria-invalid', 'true'));
    };
    error.textContent = '';
    form.querySelectorAll('input').forEach((input) => input.removeAttribute('aria-invalid'));
    if (!password) { setError('Digite uma senha mestra.', [form.querySelector('[name="password"]')]); return; }
    if (form.dataset.form === 'setup' && password.length < 8) { setError('A senha mestra precisa ter pelo menos 8 caracteres.', [form.querySelector('[name="password"]')]); return; }
    try {
      form.querySelector('button[type="submit"]').disabled = true;
      if (form.dataset.form === 'setup') {
        const confirmation = String(data.get('confirmation') || '');
        if (!confirmation) { setError('Confirme a senha mestra para continuar.', [form.querySelector('[name="confirmation"]')]); return; }
        if (password !== confirmation) { setError('As senhas mestras não coincidem.', [form.querySelector('[name="password"]'), form.querySelector('[name="confirmation"]')]); return; }
        await createVault(password);
        envelopeHint = await readEnvelope();
        session.selectedFolderId = null;
        render();
        showToast('Vault criado.');
      } else {
        await unlockVault(password);
        render();
        showToast('Vault desbloqueado.');
      }
    } catch (authError) {
      setError(authError.message || 'Não foi possível desbloquear o vault.', [form.querySelector('[name="password"]')]);
    } finally {
      form.querySelector('button[type="submit"]').disabled = false;
    }
  }

  async function handleSubmit(event) {
    const form = event.target.closest('form[data-form]');
    if (!form) return;
    event.preventDefault();
    touchActivity();
    const type = form.dataset.form;
    if (type === 'setup' || type === 'unlock') return handleAuth(form);
    const data = new FormData(form);
    const error = form.querySelector('[data-modal-error]');
    if (type === 'create-folder') {
      const name = String(data.get('name') || '').trim();
      if (!name) { error.textContent = 'Digite um nome para a pasta.'; return; }
      if (session.vault.folders.some((folder) => folder.name.trim().toLocaleLowerCase() === name.toLocaleLowerCase())) { error.textContent = 'Já existe uma pasta com esse nome.'; return; }
      const folder = { id: uid('folder'), name, links: [], createdAt: now(), updatedAt: now() };
      session.vault.folders.push(folder);
      session.selectedFolderId = null;
      await saveVault(); render(); closeModal(); showToast('Pasta criada.');
    } else if (type === 'rename-folder') {
      const folder = getFolder(session.selectedFolderId);
      const name = String(data.get('name') || '').trim();
      if (!folder || !name) { error.textContent = 'Digite um nome para a pasta.'; return; }
      if (session.vault.folders.some((item) => item.id !== folder.id && item.name.trim().toLocaleLowerCase() === name.toLocaleLowerCase())) { error.textContent = 'Já existe uma pasta com esse nome.'; return; }
      folder.name = name; folder.updatedAt = now(); await saveVault(); render(); closeModal(); showToast('Pasta renomeada.');
    } else if (type === 'edit-link') {
      const folder = getFolder(session.selectedFolderId);
      const link = folder?.links.find((item) => item.id === session.modal.data.link.id);
      const title = String(data.get('title') || '').trim();
      const url = normalizeUrl(String(data.get('url') || ''));
      if (!title || !isValidUrl(url)) { error.textContent = 'Informe um título e uma URL HTTP, HTTPS ou FTP válida.'; return; }
      if (folder.links.some((item) => item.id !== link.id && item.url === url)) { error.textContent = 'Esta URL já existe nesta pasta.'; return; }
      link.title = title; link.url = url; link.updatedAt = now(); folder.updatedAt = now(); await saveVault(); render(); closeModal(); showToast('Link atualizado.');
    } else if (type === 'import') {
      const scope = session.modal.data.scope;
      const parsed = parseImport(String(data.get('json') || ''), scope);
      if (parsed.error) { error.textContent = parsed.error; return; }
      const backup = clone(session.vault.folders);
      const { createdFolders, addedLinks, lastFolderId } = mergeImportedFolders(parsed.folders);
      try {
        await saveVault();
      } catch {
        session.vault.folders = backup;
        error.textContent = 'Não foi possível salvar.';
        return;
      }
      if (scope === 'folder') session.selectedFolderId = lastFolderId;
      closeModal();
      render();
      const parts = [];
      if (createdFolders) parts.push(plural(createdFolders, 'pasta', 'pastas'));
      if (addedLinks) parts.push(plural(addedLinks, 'link', 'links'));
      if (parts.length) showToast(`Importado: ${parts.join(' e ')}.`); else showToast('Nada novo para importar.', 'info');
    } else if (type === 'confirm-action') {
      const action = session.pendingAction;
      closeModal();
      if (action?.run) await action.run();
    }
  }

  const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;
  const exportDate = () => new Date().toISOString().slice(0, 10);
  const slugify = (value) => value.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'pasta';
  const exportFolderData = (folder) => ({ name: folder.name, links: folder.links.map(({ title, url, createdAt }) => ({ title, url, createdAt })) });

  function downloadJson(filename, payload) {
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportAll() {
    if (!session.vault.folders.length) { showToast('Nada para exportar.', 'info'); return; }
    downloadJson(`vault-links-${exportDate()}.json`, { app: 'vault-links', type: 'vault', version: 1, exportedAt: new Date().toISOString(), folders: session.vault.folders.map(exportFolderData) });
    showToast('Arquivo exportado.');
  }

  function exportFolder(folder) {
    downloadJson(`vault-links-${slugify(folder.name)}-${exportDate()}.json`, { app: 'vault-links', type: 'folder', version: 1, exportedAt: new Date().toISOString(), folder: exportFolderData(folder) });
    showToast('Pasta exportada.');
  }

  function sanitizeImportedFolder(raw) {
    const name = String(raw?.name ?? '').trim().slice(0, 60);
    if (!name || !Array.isArray(raw.links)) return null;
    const seen = new Set();
    const links = [];
    raw.links.forEach((item) => {
      const url = normalizeUrl(String(item?.url ?? ''));
      if (!isValidUrl(url) || seen.has(url)) return;
      seen.add(url);
      links.push({ title: String(item?.title ?? '').trim().slice(0, 180) || url, url, createdAt: Number.isFinite(item?.createdAt) ? item.createdAt : now() });
    });
    return { name, links };
  }

  function parseImport(text, scope) {
    if (!text.trim()) return { error: 'Escolha um arquivo ou cole o conteúdo.' };
    if (text.length > IMPORT_MAX_CHARS) return { error: 'Arquivo grande demais.' };
    let data;
    try { data = JSON.parse(text); } catch { return { error: 'O conteúdo não é um JSON válido.' }; }
    if (data?.app !== 'vault-links') return { error: 'Arquivo não reconhecido.' };
    let rawFolders;
    if (data.type === 'folder' && data.folder) rawFolders = [data.folder];
    else if (data.type === 'vault' && Array.isArray(data.folders)) {
      if (scope === 'folder') return { error: 'Este arquivo contém todas as pastas. Use “Importar tudo” no menu.' };
      rawFolders = data.folders;
    } else return { error: 'Arquivo não reconhecido.' };
    const folders = rawFolders.map(sanitizeImportedFolder).filter(Boolean);
    return folders.length ? { folders } : { error: 'Nenhuma pasta válida encontrada.' };
  }

  function mergeImportedFolders(incomingFolders) {
    let createdFolders = 0;
    let addedLinks = 0;
    let lastFolderId = null;
    incomingFolders.forEach((incoming) => {
      let folder = session.vault.folders.find((item) => item.name.trim().toLocaleLowerCase() === incoming.name.toLocaleLowerCase());
      if (!folder) {
        folder = { id: uid('folder'), name: incoming.name, links: [], createdAt: now(), updatedAt: now() };
        session.vault.folders.push(folder);
        createdFolders += 1;
      }
      const existing = new Set(folder.links.map((link) => link.url));
      incoming.links.forEach((link) => {
        if (existing.has(link.url)) return;
        existing.add(link.url);
        folder.links.push({ id: uid('link'), title: link.title, url: link.url, createdAt: link.createdAt, updatedAt: now() });
        addedLinks += 1;
      });
      folder.updatedAt = now();
      lastFolderId = folder.id;
    });
    return { createdFolders, addedLinks, lastFolderId };
  }

  function askConfirmation(title, message, run, danger = false, confirmLabel = 'Confirmar') {
    session.pendingAction = { run };
    openModal('confirm', { title, message, danger, confirmLabel });
  }

  async function handleClick(event) {
    const target = event.target.closest('[data-action]');
    if (!target) return;
    touchActivity();
    const action = target.dataset.action;
    if (action === 'close-modal') {
      if (target.classList.contains('dialog-backdrop') && event.target !== target) return;
      closeModal();
      return;
    }
    if (session.saveState === 'saving' && action !== 'toggle-sidebar') {
      showToast('Aguarde, salvando...', 'warning');
      return;
    }
    if (action === 'toggle-sidebar') { session.sidebarOpen = !session.sidebarOpen; render(); return; }
    if (action === 'lock') { lockVault(); return; }
    if (action === 'export-all') { exportAll(); return; }
    if (action === 'import-all') { openModal('import', { scope: 'all' }); return; }
    if (action === 'pick-import-file') { dialogLayer.querySelector('#import-file')?.click(); return; }
    if (action === 'open-create-folder') { openModal('create-folder'); return; }
    if (action === 'select-folder' || action === 'open-folder') { session.selectedFolderId = target.dataset.folderId; session.sidebarOpen = false; render(); return; }
    if (action === 'back-to-folders') { session.selectedFolderId = null; render(); return; }
    if (action === 'open-add-links') { session.tabs = []; openModal('add-links'); startTabListeners(); return; }
    if (action === 'add-tab') { await addLinks([{ title: decodeURIComponent(target.dataset.tabTitle), url: decodeURIComponent(target.dataset.tabUrl) }], { closeAfterSave: false }); return; }
    if (action === 'add-all-tabs') { await addLinks(session.tabs); return; }
    const folder = getFolder(session.selectedFolderId);
    if (action === 'open-all' && folder) {
      const open = () => openAllLinks(folder);
      if (folder.links.length > LARGE_OPEN_THRESHOLD) askConfirmation('Abrir várias abas?', `Isso abrirá ${folder.links.length} abas em janelas separadas. Seus links salvos não serão alterados.`, open, false, 'Abrir links'); else await open();
    } else if (action === 'open-link' && folder) {
      const link = folder.links.find((item) => item.id === target.dataset.linkId); if (link) await openUrl(link.url);
    } else if (action === 'open-edit-link' && folder) {
      const link = folder.links.find((item) => item.id === target.dataset.linkId); if (link) openModal('edit-link', { link: clone(link) });
    } else if (action === 'delete-link' && folder) {
      const link = folder.links.find((item) => item.id === target.dataset.linkId); if (!link) return;
      askConfirmation('Excluir este link?', `“${escapeHtml(link.title)}” será removido desta pasta. Esta ação não pode ser desfeita.`, async () => { folder.links = folder.links.filter((item) => item.id !== link.id); folder.updatedAt = now(); await saveVault(); render(); showToast('Link excluído.'); }, true, 'Excluir link');
    } else if (action === 'export-folder' && folder) {
      exportFolder(folder);
    } else if (action === 'import-folder' && folder) {
      openModal('import', { scope: 'folder' });
    } else if (action === 'rename-folder' && folder) {
      openModal('rename-folder', { folder: clone(folder) });
    } else if (action === 'delete-folder' && folder) {
      const remove = async () => { session.vault.folders = session.vault.folders.filter((item) => item.id !== folder.id); session.selectedFolderId = null; await saveVault(); render(); showToast('Pasta excluída.'); };
      if (folder.links.length) askConfirmation('Excluir pasta com links?', `A pasta “${escapeHtml(folder.name)}” contém ${folder.links.length} links que também serão removidos.`, remove, true, 'Excluir pasta'); else askConfirmation('Excluir esta pasta?', `A pasta “${escapeHtml(folder.name)}” será removida.`, remove, true, 'Excluir pasta');
    }
  }

  document.addEventListener('submit', handleSubmit);
  document.addEventListener('click', handleClick);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && session.modal) closeModal();
    touchActivity();
  });
  document.addEventListener('pointerdown', touchActivity, { passive: true });

  window.setInterval(() => {
    if (!session.vault) return;
    const minutes = Number(session.vault.settings?.autoLockMinutes || AUTO_LOCK_DEFAULT);
    if (minutes > 0 && now() - session.lastActivity >= minutes * 60 * 1000) {
      lockVault();
      showToast('Bloqueado por inatividade.', 'info');
    }
  }, 15000);

  // Expose no application data or keys; this helper only supports the visible setting in the shell.
  document.addEventListener('change', async (event) => {
    if (event.target.matches?.('#import-file')) {
      const file = event.target.files?.[0];
      const field = dialogLayer.querySelector('#import-text');
      if (!file || !field) return;
      if (file.size > IMPORT_MAX_CHARS) { showToast('Arquivo grande demais.', 'error'); return; }
      field.value = await file.text();
      return;
    }
    const select = event.target.closest('[data-autolock]');
    if (!select || !session.vault) return;
    session.vault.settings.autoLockMinutes = Number(select.value);
    await saveVault();
    showToast('Bloqueio automático atualizado.');
  });

  function setupViewport() {
    const vv = window.visualViewport;
    if (!vv) return;
    const root = document.documentElement;
    let maxHeight = vv.height;
    let lastWidth = vv.width;
    const update = () => {
      if (!isTouch()) {
        root.style.removeProperty('--app-h');
        root.classList.remove('keyboard-open');
        return;
      }
      if (Math.abs(vv.width - lastWidth) > 40) { maxHeight = vv.height; lastWidth = vv.width; }
      maxHeight = Math.max(maxHeight, vv.height);
      root.style.setProperty('--app-h', `${Math.round(vv.height)}px`);
      root.classList.toggle('keyboard-open', vv.height < maxHeight * 0.8);
    };
    vv.addEventListener('resize', update);
    coarseQuery.addEventListener?.('change', update);
    update();
  }

  document.addEventListener('focusin', (event) => {
    if (!isTouch()) return;
    const field = event.target;
    if (!field.matches?.('input, select, textarea')) return;
    window.setTimeout(() => field.scrollIntoView({ block: 'center', behavior: 'smooth' }), 320);
  });

  setupViewport();
  bootstrap();
})();
