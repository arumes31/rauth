// Transient notifications in the bottom-right corner.

const ICONS = { success: 'bi-check-circle-fill', error: 'bi-x-octagon-fill', info: 'bi-info-circle-fill' };

function host() {
    let el = document.getElementById('toastHost');
    if (!el) {
        el = document.createElement('div');
        el.id = 'toastHost';
        el.className = 'toast-host';
        el.setAttribute('aria-live', 'polite');
        document.body.appendChild(el);
    }
    return el;
}

// An optional action ({ label, run }) adds a text button before the close button.
export function toast(message, variant = 'success', { action = null, timeout = 5000 } = {}) {
    const el = document.createElement('div');
    el.className = 'rauth-toast ' + variant;
    el.innerHTML = `<i class="bi ${ICONS[variant] || ICONS.info}"></i><span></span><button type="button" class="btn-close btn-close-white" aria-label="Close"></button>`;
    el.querySelector('span').textContent = message;
    const remove = () => { el.classList.remove('visible'); setTimeout(() => el.remove(), 250); };
    el.querySelector('.btn-close').addEventListener('click', remove);
    if (action) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-ghost btn-sm';
        button.textContent = action.label;
        button.addEventListener('click', () => { remove(); action.run(); });
        el.querySelector('.btn-close').before(button);
    }
    host().appendChild(el);
    requestAnimationFrame(() => el.classList.add('visible'));
    setTimeout(remove, timeout);
}
