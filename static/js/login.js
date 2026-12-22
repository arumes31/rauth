// Login page behaviour. Kept out of the template so the CSP can forbid inline scripts.
// Set once the button ceremony starts, so a late autofill ceremony stands down.
let passkeyButtonStarted = false;
document.getElementById('webauthn-login')?.addEventListener('click', async () => {
    passkeyButtonStarted = true;
    const { startAuthentication } = SimpleWebAuthnBrowser;
    const username = document.querySelector('input[name="username"]').value;
    const msg = document.getElementById('webauthn-msg');

    // The server-rendered field keeps an unencoded proxy rd whole.
    const rd = document.querySelector('input[name="rd"]')?.value || '';

    msg.className = "text-center extra-small mt-2 text-primary animate-pulse-red";
    msg.textContent = "INITIALIZING SECURE HANDSHAKE...";

    try {
        // For nameless login, we don't send a username
        let beginUrl = '/webauthn/login/begin';
        if (username) {
            beginUrl += '?username=' + encodeURIComponent(username);
        }
        
        const response = await fetch(beginUrl);
        if (!response.ok) throw new Error("Could not start login");
        const optionsJSON = await response.json();

        msg.textContent = "WAITING FOR BIOMETRIC/HARDWARE KEY...";
        const assertion = await startAuthentication({ optionsJSON });

        msg.textContent = "VERIFYING CRYPTOGRAPHIC PROOF...";
        let finishUrl = '/webauthn/login/finish';
        const finishParams = new URLSearchParams();
        if (username) finishParams.append('username', username);
        if (rd) finishParams.append('rd', rd);
        
        const queryString = finishParams.toString();
        if (queryString) finishUrl += '?' + queryString;

        const finishResponse = await fetch(finishUrl, {
            method: 'POST',
            headers: { 
                'Content-Type': 'application/json',
                'X-CSRF-Token': document.querySelector('input[name="csrf"]')?.value || ''
            },
            body: JSON.stringify(assertion)
        });

        if (finishResponse.ok) {
            const result = await finishResponse.json().catch(() => ({}));
            rememberPasskeyUse();
            window.location.href = result.redirect || '/rauthprofile';
        } else {
            const errorData = await finishResponse.json().catch(() => ({}));
            msg.className = "text-center extra-small mt-2 text-danger";
            msg.textContent = errorData.error || errorData.message || "Authentication failed";
        }
    } catch (e) {
        msg.className = "text-center extra-small mt-2 text-danger";
        msg.textContent = "Error: " + e.message;
    }
});

(function() {
    const btn = document.getElementById('toggle-animations');
    const text = document.getElementById('anim-text');
    const canvas = document.getElementById('matrix-bg');
    
    function setCookie(name, value, days) {
        const expires = new Date(Date.now() + days * 864e5).toUTCString();
        document.cookie = name + '=' + encodeURIComponent(value) + '; expires=' + expires + '; path=/; SameSite=Lax; Secure';
    }

    function getCookie(name) {
        for (const pair of document.cookie.split('; ')) {
            const i = pair.indexOf('=');
            if (i < 0 || pair.slice(0, i) !== name) continue;
            try { return decodeURIComponent(pair.slice(i + 1)); } catch (_) { return ''; }
        }
        return '';
    }

    function applyPreference(disabled) {
        if (disabled === 'true') {
            document.body.classList.add('no-animations');
            text.textContent = 'Enable Animations';
            if (canvas) canvas.style.display = 'none';
        } else {
            document.body.classList.remove('no-animations');
            text.textContent = 'Disable Animations';
            if (canvas) canvas.style.display = 'block';
        }
    }

    // An explicit choice wins; without one, honour the system's reduced-motion setting.
    let currentPref = getCookie('rauth_no_anim');
    if (currentPref === '' && window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        currentPref = 'true';
    }
    applyPreference(currentPref);

    btn.addEventListener('click', () => {
        const isNowDisabled = !document.body.classList.contains('no-animations');
        setCookie('rauth_no_anim', isNowDisabled, 365);
        applyPreference(isNowDisabled.toString());
    });
})();

// Remember that this browser signed in with a passkey, to point at the
// security key button next time. Storage may be unavailable; that is fine.
function rememberPasskeyUse() {
    try { localStorage.setItem('rauth_last_method', 'passkey'); } catch (e) { /* storage blocked */ }
}
(function () {
    let last = '';
    try { last = localStorage.getItem('rauth_last_method') || ''; } catch (e) { /* storage blocked */ }
    const hint = document.getElementById('webauthn-last');
    if (hint && last === 'passkey') hint.hidden = false;
})();

// Show / hide the password.
document.getElementById('toggle-password')?.addEventListener('click', (e) => {
    const btn = e.currentTarget;
    const input = document.getElementById('password');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.setAttribute('aria-pressed', String(show));
    btn.querySelector('i').className = show ? 'bi bi-eye-slash' : 'bi bi-eye';
});

// Rate limited: keep the submit button disabled and count down. The server
// sends the length of the limit window, so this is an upper bound.
document.querySelectorAll('[data-retry-after]').forEach((btn) => {
    let left = parseInt(btn.dataset.retryAfter, 10);
    if (!(left > 0)) return;
    const label = btn.textContent.trim();
    const word = btn.dataset.retryLabel || 'retry in';
    const tick = () => {
        if (left <= 0) {
            btn.disabled = false;
            btn.textContent = label;
            return;
        }
        btn.disabled = true;
        btn.textContent = label + ' · ' + word + ' ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0');
        left--;
        setTimeout(tick, 1000);
    };
    tick();
});

// Language switch: remember the choice for a year and reload.
document.querySelectorAll('[data-lang]').forEach((btn) => {
    btn.addEventListener('click', () => {
        document.cookie = 'rauth_lang=' + btn.dataset.lang + '; max-age=31536000; path=/; SameSite=Lax; Secure';
        window.location.reload();
    });
});

// Passkey autofill: offer saved passkeys in the username field's autofill
// list (WebAuthn conditional mediation). Clicking the security key button
// starts a new ceremony, which aborts this one.
(async function () {
    const lib = window.SimpleWebAuthnBrowser;
    if (!lib || !document.getElementById('webauthn-login')) return;
    try {
        if (!(await lib.browserSupportsWebAuthnAutofill())) return;
        const response = await fetch('/webauthn/login/begin');
        if (!response.ok) return;
        const optionsJSON = await response.json();
        if (passkeyButtonStarted) return;
        const assertion = await lib.startAuthentication({ optionsJSON, useBrowserAutofill: true });
        if (passkeyButtonStarted) return;
        const rd = document.querySelector('input[name="rd"]')?.value || '';
        const finishUrl = '/webauthn/login/finish' + (rd ? '?' + new URLSearchParams({ rd }).toString() : '');
        const finish = await fetch(finishUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': document.querySelector('input[name="csrf"]')?.value || ''
            },
            body: JSON.stringify(assertion)
        });
        const msg = document.getElementById('webauthn-msg');
        if (finish.ok) {
            const result = await finish.json();
            rememberPasskeyUse();
            window.location.href = result.redirect || '/rauthprofile';
        } else if (msg) {
            const err = await finish.json().catch(() => ({}));
            msg.className = 'text-center extra-small mt-2 text-danger';
            msg.textContent = err.error || err.message || 'Authentication failed';
        }
    } catch (e) {
        // Aborted by the button flow or dismissed by the user: nothing to show.
        if (passkeyButtonStarted || e?.name === 'AbortError' || e?.name === 'NotAllowedError') return;
        const msg = document.getElementById('webauthn-msg');
        if (msg) {
            msg.className = 'text-center extra-small mt-2 text-danger';
            msg.textContent = 'Passkey sign-in did not complete. Try again.';
        }
    }
})();

// Proof of work: solve the challenge in a worker as soon as the page loads,
// so it is usually done before the password is typed. A submit that comes
// first waits for the answer, then sends the form.
(() => {
    const challenge = document.querySelector('input[name="pow_challenge"]');
    const solution = document.querySelector('input[name="pow_solution"]');
    if (!challenge || !solution || typeof Worker === 'undefined') return;
    const form = challenge.form;
    let waiting = false;
    const worker = new Worker('/static/js/pow-worker.js');
    worker.onmessage = (e) => {
        solution.value = e.data;
        worker.terminate();
        if (waiting) form.submit();
    };
    // A worker that cannot load must not leave the button spinning: send the
    // form and let the server answer with a fresh challenge.
    worker.onerror = () => {
        worker.terminate();
        if (waiting) form.submit();
        waiting = null; // failed: let later submits through unsolved
    };
    worker.postMessage(challenge.value);
    // Back/forward cache restores a spent challenge; fetch a fresh page.
    window.addEventListener('pageshow', (e) => {
        if (e.persisted) location.reload();
    });
    form.addEventListener('submit', (e) => {
        if (solution.value || waiting === null) return;
        e.preventDefault();
        waiting = true;
    });
})();

// Busy state: disable the submit button once the form is sent, so a slow
// link cannot double-submit.
document.querySelectorAll('form[action^="/rauthlogin"]').forEach((form) => {
    form.addEventListener('submit', () => {
        const btn = form.querySelector('button[type="submit"]');
        if (!btn || btn.disabled) return;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" aria-hidden="true"></span>';
        btn.append(btn.dataset.busyLabel || '…');
    });
});

// Six digits typed or pasted into the code field submit the form. Anything
// longer or with letters is a recovery code and waits for the button.
document.getElementById('totp_code')?.addEventListener('input', (e) => {
    const digits = e.target.value.replace(/\s+/g, '');
    const submit = e.target.form.querySelector('[type="submit"]');
    if (/^\d{6}$/.test(digits) && !submit?.disabled) e.target.form.requestSubmit();
});
