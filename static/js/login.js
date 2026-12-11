// Login page behaviour. Kept out of the template so the CSP can forbid inline scripts.
document.getElementById('webauthn-login')?.addEventListener('click', async () => {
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
            const result = await finishResponse.json();
            window.location.href = result.redirect || '/rauthprofile';
        } else {
            const errorData = await finishResponse.json();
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
        document.cookie = name + '=' + encodeURIComponent(value) + '; expires=' + expires + '; path=/; SameSite=Lax';
    }

    function getCookie(name) {
        return document.cookie.split('; ').reduce((r, v) => {
            const parts = v.split('=');
            return parts[0] === name ? decodeURIComponent(parts[1]) : r;
        }, '');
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

    const currentPref = getCookie('rauth_no_anim');
    applyPreference(currentPref);

    btn.addEventListener('click', () => {
        const isNowDisabled = !document.body.classList.contains('no-animations');
        setCookie('rauth_no_anim', isNowDisabled, 365);
        applyPreference(isNowDisabled.toString());
        if (!isNowDisabled && typeof initMatrix === 'function') {
            initMatrix(); // Restart matrix if it was disabled
        }
    });
})();
