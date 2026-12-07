/* Keeps only the active decrypted session in extension memory. Nothing here is persisted. */
(() => {
  'use strict';

  const AUTO_LOCK_DEFAULT = 30;
  const extensionApi = globalThis.browser || globalThis.chrome;
  const session = { vault: null, keyB64: null, lastActivity: 0 };

  const clearSession = () => {
    session.vault = null;
    session.keyB64 = null;
    session.lastActivity = 0;
  };

  const touch = () => { session.lastActivity = Date.now(); };
  const isUnlocked = () => Boolean(session.vault && session.keyB64);

  const expireIfIdle = () => {
    if (!isUnlocked()) return;
    const minutes = Number(session.vault.settings?.autoLockMinutes || AUTO_LOCK_DEFAULT);
    if (minutes > 0 && Date.now() - session.lastActivity >= minutes * 60 * 1000) clearSession();
  };

  extensionApi.runtime.onMessage.addListener((message) => {
    if (!message || typeof message.type !== 'string') return undefined;

    if (message.type === 'session:get') {
      expireIfIdle();
      return Promise.resolve({
        unlocked: isUnlocked(),
        vault: session.vault,
        keyB64: session.keyB64
      });
    }

    if (message.type === 'session:start' || message.type === 'session:sync') {
      session.vault = message.vault || null;
      session.keyB64 = message.keyB64 || null;
      touch();
      return Promise.resolve({ ok: true });
    }

    if (message.type === 'session:touch') {
      if (isUnlocked()) touch();
      return Promise.resolve({ ok: true });
    }

    if (message.type === 'session:lock') {
      clearSession();
      return Promise.resolve({ ok: true });
    }

    return undefined;
  });

  setInterval(expireIfIdle, 15000);
})();
