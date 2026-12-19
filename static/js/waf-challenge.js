// Served under /_rauth/ because app hosts route only that prefix to RAuth.
// Solves the WAF proof of work in a worker and sends the form when done.
(() => {
    const form = document.getElementById('wafForm');
    if (!form || typeof Worker === 'undefined') return;
    const challenge = form.querySelector('input[name="pow_challenge"]');
    const solution = form.querySelector('input[name="pow_solution"]');
    const button = document.getElementById('wafSubmit');
    const status = document.getElementById('wafStatus');
    const worker = new Worker('/_rauth/pow-worker.js');
    worker.onmessage = (e) => {
        solution.value = e.data;
        worker.terminate();
        status.textContent = 'Done. Continuing…';
        form.submit();
    };
    worker.onerror = () => {
        worker.terminate();
        status.textContent = 'The check could not run. Press Continue to try again.';
        button.disabled = false;
    };
    worker.postMessage(challenge.value);
    window.addEventListener('pageshow', (e) => {
        if (e.persisted) location.reload();
    });
})();
