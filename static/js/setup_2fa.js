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
