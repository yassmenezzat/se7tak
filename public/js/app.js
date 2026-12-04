// Se7tak client-side behaviour.
// All JS lives in this external file because the Content-Security-Policy
// blocks inline <script> (XSS protection). No innerHTML with user data is used.
(function () {
  'use strict';
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));

  // Splash -> login after a short delay (or on click)
  const splash = $('.splash');
  if (splash) {
    const go = () => { window.location.href = splash.dataset.next || '/login'; };
    setTimeout(go, 2200);
    splash.addEventListener('click', go);
  }

  // Show / hide password
  $$('[data-toggle-pw]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(btn.dataset.togglePw);
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      $('.eye-on', btn).classList.toggle('hidden', show);
      $('.eye-off', btn).classList.toggle('hidden', !show);
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    });
  });

  // Password strength meter (UX only — the server enforces the real policy)
  const pw = $('[data-strength]');
  if (pw) {
    const bar = $('.pw-meter span');
    const rules = {
      len: (v) => v.length >= 8, upper: (v) => /[A-Z]/.test(v), lower: (v) => /[a-z]/.test(v),
      num: (v) => /[0-9]/.test(v), special: (v) => /[^A-Za-z0-9]/.test(v), space: (v) => v.length > 0 && !/\s/.test(v),
    };
    const update = () => {
      let score = 0;
      Object.entries(rules).forEach(([k, fn]) => {
        const ok = fn(pw.value);
        if (ok) score++;
        const li = $(`[data-rule="${k}"]`);
        if (li) li.classList.toggle('ok', ok);
      });
      const pct = (score / 6) * 100;
      bar.style.width = pct + '%';
      bar.style.background = pct < 50 ? '#b42318' : pct < 100 ? '#f59e0b' : '#127a3e';
    };
    pw.addEventListener('input', update);
    update();
  }

  // Drawer menu
  const drawer = $('#drawer');
  const backdrop = $('#drawer-backdrop');
  const setDrawer = (open) => {
    if (!drawer) return;
    drawer.classList.toggle('open', open);
    backdrop.classList.toggle('hidden', !open);
    drawer.setAttribute('aria-hidden', String(!open));
  };
  $$('[data-open-drawer]').forEach((b) => b.addEventListener('click', () => setDrawer(true)));
  if (backdrop) backdrop.addEventListener('click', () => setDrawer(false));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setDrawer(false); });

  // Quantity stepper + live total on dish page
  const stepper = $('[data-stepper]');
  if (stepper) {
    const input = $('input', stepper);
    const price = parseFloat(stepper.dataset.price);
    const totalEl = $('[data-total]');
    const render = () => { if (totalEl) totalEl.textContent = 'EGP ' + (price * parseInt(input.value, 10)).toLocaleString('en-US'); };
    $$('[data-step]', stepper).forEach((b) => b.addEventListener('click', () => {
      const n = Math.min(20, Math.max(1, (parseInt(input.value, 10) || 1) + parseInt(b.dataset.step, 10)));
      input.value = n;
      render();
    }));
    input.addEventListener('input', render);
  }

  // Rate order panel
  const rateBtn = $('[data-show-rate]');
  if (rateBtn) rateBtn.addEventListener('click', () => {
    $('#rate-form').classList.remove('hidden');
    rateBtn.classList.add('hidden');
  });

  // Share button
  const share = $('[data-share]');
  if (share) share.addEventListener('click', async () => {
    const url = window.location.href;
    try {
      if (navigator.share) await navigator.share({ title: document.title, url });
      else { await navigator.clipboard.writeText(url); share.title = 'Link copied'; }
    } catch (e) { /* user cancelled */ }
  });

  // Confirmation for destructive actions
  $$('form[data-confirm]').forEach((f) => f.addEventListener('submit', (e) => {
    if (!window.confirm(f.dataset.confirm)) e.preventDefault();
  }));

  // Auto-submit avatar upload after picking a file
  const av = $('[data-autosubmit]');
  if (av) av.addEventListener('change', () => { if (av.files.length) av.form.requestSubmit(); });
})();
