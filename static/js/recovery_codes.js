// Recovery codes page: copy, print, and confirm before continuing.
(function () {
    const meta = document.getElementById('codes-meta')?.textContent.trim() || '';
    const codes = [...document.querySelectorAll('#recovery-codes div')].map((d) => d.textContent.trim());

    document.getElementById('copy-codes')?.addEventListener('click', async (e) => {
        const btn = e.currentTarget;
        try {
            await navigator.clipboard.writeText('RAuth recovery codes\n' + meta + '\n\n' + codes.join('\n') + '\n');
            btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
        } catch (err) {
            btn.textContent = 'Copy failed, select the codes instead';
        }
    });

    document.getElementById('print-codes')?.addEventListener('click', () => window.print());

    // Continue stays disabled until the user confirms the codes are stored.
    const box = document.getElementById('codes-saved');
    const next = document.getElementById('codes-continue');
    box?.addEventListener('change', () => {
        next.classList.toggle('disabled', !box.checked);
        next.setAttribute('aria-disabled', String(!box.checked));
        if (box.checked) next.removeAttribute('tabindex'); else next.setAttribute('tabindex', '-1');
    });
})();
