// Two-factor setup page behaviour (kept out of the template for the CSP).

// Copy the key without the display spaces.
document.getElementById('copy-secret')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    try {
        await navigator.clipboard.writeText(btn.dataset.secret);
        btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
    } catch (err) {
        btn.textContent = 'Copy failed, select the key instead';
    }
});

// The key exists only on this page: warn before leaving it unfinished.
const setupForm = document.querySelector('form[action^="/rauthsetup2fa"]');
let submitting = false;
window.addEventListener('beforeunload', (e) => {
    if (submitting || !setupForm) return;
    e.preventDefault();
    e.returnValue = '';
});

setupForm?.addEventListener('submit', () => {
    submitting = true;
    const btn = setupForm.querySelector('button[type="submit"]');
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" aria-hidden="true"></span>Verifying…';
    }
});

// Six digits submit the form.
document.getElementById('setup_code')?.addEventListener('input', (e) => {
    if (/^\d{6}$/.test(e.target.value.replace(/\s+/g, ''))) setupForm.requestSubmit();
});

// Enrol a passkey instead of an authenticator app.
document.getElementById('setup-passkey')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const msg = document.getElementById('setup-passkey-msg');
    const csrf = document.querySelector('input[name="csrf"]')?.value || '';
    const rd = document.querySelector('input[name="rd"]')?.value || '';
    const q = rd ? '?' + new URLSearchParams({ rd }).toString() : '';
    btn.disabled = true;
    msg.className = 'extra-small mt-2 text-muted';
    msg.textContent = 'Waiting for your passkey…';
    try {
        const begin = await fetch('/rauthsetup2fa/passkey/begin', { method: 'POST', headers: { 'Accept': 'application/json', 'X-CSRF-Token': csrf } });
        if (!begin.ok) { const j = await begin.json().catch(() => ({})); throw new Error(j.error || j.message || 'Could not start passkey setup'); }
        const optionsJSON = await begin.json();
        const attestation = await SimpleWebAuthnBrowser.startRegistration({ optionsJSON });
        const finish = await fetch('/rauthsetup2fa/passkey/finish' + q, {
            method: 'POST',
            headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
            body: JSON.stringify(attestation)
        });
        const result = await finish.json().catch(() => ({}));
        if (!finish.ok) throw new Error(result.error || result.message || 'Passkey setup failed');
        submitting = true;
        window.location.href = result.redirect || '/rauthprofile';
    } catch (err) {
        btn.disabled = false;
        msg.className = 'extra-small mt-2 text-danger';
        msg.textContent = err.message || 'Passkey setup failed';
    }
});
