'use strict';
// Landing pages of the email links. Opening a page changes nothing (mail scanners fetch every
// link): the token is redeemed only when the person presses the button.

(function () {
  const TEXTS = {
    en: {
      verifyIntro: 'Press the button to confirm your email address.',
      verifyButton: 'Confirm email',
      verifyDone: 'Email confirmed. You can now log in from the game.',
      resetIntro: 'Choose a new password (at least 8 characters).',
      newPassword: 'New password',
      confirmPassword: 'Repeat the new password',
      resetButton: 'Set password',
      resetDone: 'Password changed. You can now log in from the game with the new password.',
      mismatch: 'The two passwords do not match.',
      tooShort: 'The password must be at least 8 characters.',
      invalidLink: 'This link is invalid or has expired. Request a new one from the game.',
      missingToken: 'This link is incomplete: open it again from the email.',
      rateLimited: 'Too many attempts, try again later.',
      failed: 'Something went wrong, try again in a moment.',
      working: 'Please wait...',
    },
    it: {
      verifyIntro: 'Premi il pulsante per confermare il tuo indirizzo email.',
      verifyButton: 'Conferma email',
      verifyDone: 'Email confermata. Ora puoi accedere dal gioco.',
      resetIntro: 'Scegli una nuova password (almeno 8 caratteri).',
      newPassword: 'Nuova password',
      confirmPassword: 'Ripeti la nuova password',
      resetButton: 'Imposta password',
      resetDone: 'Password cambiata. Ora puoi accedere dal gioco con la nuova password.',
      mismatch: 'Le due password non coincidono.',
      tooShort: 'La password deve avere almeno 8 caratteri.',
      invalidLink: 'Questo link non è valido o è scaduto. Richiedine uno nuovo dal gioco.',
      missingToken: 'Questo link è incompleto: aprilo di nuovo dalla email.',
      rateLimited: 'Troppi tentativi, riprova più tardi.',
      failed: 'Qualcosa è andato storto, riprova tra poco.',
      working: 'Attendere...',
    },
  };

  const params = new URLSearchParams(window.location.search);
  const lang = params.get('lang') === 'it' ? 'it' : 'en';
  const t = TEXTS[lang];
  const token = params.get('token') || '';
  const page = document.body.dataset.page;
  const button = document.getElementById('submit');
  const status = document.getElementById('status');

  document.documentElement.lang = lang;
  document.querySelectorAll('[data-text]').forEach((el) => { el.textContent = t[el.dataset.text]; });
  document.querySelectorAll('[data-placeholder]').forEach((el) => { el.placeholder = t[el.dataset.placeholder]; });

  function show(message, isError) {
    status.textContent = message;
    status.className = isError ? 'error' : '';
  }

  async function post(path, body) {
    button.disabled = true;
    show(t.working, false);
    try {
      const response = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (response.ok) return true;
      const data = await response.json().catch(() => ({}));
      show(response.status === 429 ? t.rateLimited : data.code === 'invalid_or_expired_token' ? t.invalidLink : t.failed, true);
    } catch {
      show(t.failed, true);
    }
    button.disabled = false;
    return false;
  }

  if (!token) {
    button.disabled = true;
    show(t.missingToken, true);
    return;
  }

  if (page === 'verify') {
    button.addEventListener('click', async () => {
      if (await post('/api/v1/auth/verify-email', { token })) {
        button.hidden = true;
        show(t.verifyDone, false);
      }
    });
  } else {
    const form = document.getElementById('form');
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const password = document.getElementById('password').value;
      if (password.length < 8) return show(t.tooShort, true);
      if (password !== document.getElementById('confirm').value) return show(t.mismatch, true);
      if (await post('/api/v1/auth/password-reset/confirm', { token, newPassword: password })) {
        form.hidden = true;
        show(t.resetDone, false);
      }
    });
  }
})();
