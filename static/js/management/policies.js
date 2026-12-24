import { toast } from '../console/index.js';

// Country restrictions use the same control in the add and edit forms.
export function initPolicyForms() {
    document.querySelectorAll('[data-policy-fields]').forEach(fields => {
        const mode = fields.querySelector('[name="country_mode"]');
        const selection = fields.querySelector('[data-country-selection]');
        const count = fields.querySelector('[data-country-count]');
        const search = fields.querySelector('[data-country-search]');
        const countries = [...fields.querySelectorAll('[name="allowed_countries"]')];
        const sync = () => {
            const restricted = mode.value === 'selected';
            selection.hidden = !restricted;
            selection.querySelectorAll('input').forEach(input => { input.disabled = !restricted; });
            count.textContent = countries.filter(input => input.checked).length + ' selected';
        };
        const access = fields.form?.querySelector('[name="action"]');
        const defaultFeed = fields.querySelector('[data-default-feed]');
        // Only a new rule follows the action; an edit keeps the stored feed choice.
        if (fields.form?.getAttribute('action') === '/rauthmgmt/bypass/add') access?.addEventListener('change', () => {
            if (defaultFeed) defaultFeed.checked = access.value === 'allow';
        });
        mode.addEventListener('change', sync);
        fields.addEventListener('change', sync);
        search.addEventListener('input', () => {
            const query = search.value.trim().toLocaleLowerCase();
            fields.querySelectorAll('[data-country-option]').forEach(label => {
                label.hidden = !label.textContent.toLocaleLowerCase().includes(query);
            });
        });
        fields.form?.addEventListener('submit', event => {
            if (mode.value === 'selected' && !countries.some(input => input.checked)) {
                event.preventDefault();
                search.setCustomValidity('Select at least one allowed country.');
                search.reportValidity();
            }
        });
        fields.addEventListener('change', () => search.setCustomValidity(''));
        sync();
    });
}

// Every value the edit form submits, normalized so the original rule (filled
// from the row's data-* values) and the edited form compare field by field.
const FIELD_LABELS = {
    action: 'Access', rule: 'Rule', note: 'Note', country_mode: 'Countries mode',
    allowed_countries: 'Allowed countries', allow_private_networks: 'Private networks',
    blocked_feed_ids: 'Blocked feeds', require_passkey: 'Passkey required',
    window_start: 'Allow from', window_end: 'Until', window_zone: 'Time zone', dry_run: 'Dry run'
};

function formState(form) {
    const state = {};
    Object.keys(FIELD_LABELS).forEach(name => {
        const inputs = [...form.querySelectorAll(`[name="${name}"]`)];
        if (!inputs.length) return;
        if (inputs[0].type === 'checkbox') {
            const checked = inputs.filter(input => input.checked && !input.disabled);
            state[name] = inputs.length > 1 ? checked.map(input => input.value).sort().join(', ') : (checked.length ? 'yes' : 'no');
        } else {
            state[name] = inputs[0].value.trim();
        }
    });
    if (state.country_mode !== 'selected') state.allowed_countries = '';
    return state;
}

// Field-level diff shown in the edit modal before the change is saved. Returns
// the function the editor calls once it has filled the form from the row.
export function initBypassDiff() {
    const modal = document.querySelector('#editBypassModal');
    const form = modal?.querySelector('form');
    const box = modal?.querySelector('[data-bypass-diff]');
    if (!form || !box) return null;
    const list = box.querySelector('[data-bypass-diff-list]');
    let original = null;
    const render = () => {
        if (!original) return;
        const now = formState(form);
        list.replaceChildren();
        Object.keys(FIELD_LABELS).forEach(name => {
            if ((original[name] ?? '') === (now[name] ?? '')) return;
            const item = document.createElement('li');
            item.textContent = `${FIELD_LABELS[name]}: ${original[name] || '(none)'} → ${now[name] || '(none)'}`;
            list.append(item);
        });
        box.hidden = !list.children.length;
    };
    form.addEventListener('input', render);
    form.addEventListener('change', render);
    return () => { original = formState(form); render(); };
}

// Deletes happen at once; an Undo toast re-adds the rule for eight seconds.
export function initBypassUndo() {
    document.querySelectorAll('form[data-bypass-delete]').forEach(form => {
        form.addEventListener('submit', async event => {
            event.preventDefault();
            const button = form.querySelector('button');
            button.disabled = true;
            try {
                const response = await fetch(form.action, { method: 'POST', body: new URLSearchParams(new FormData(form)), headers: { Accept: 'application/json' }, credentials: 'same-origin' });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.message || data.error || 'Could not remove the rule');
                form.closest('tr')?.remove();
                const csrf = form.querySelector('[name="csrf"]').value;
                toast(`Rule ${data.rule} removed.`, 'info', {
                    timeout: (data.undo_seconds || 8) * 1000,
                    action: data.undo ? { label: 'Undo', run: () => restoreRule(data.undo, csrf) } : null
                });
            } catch (error) {
                toast(error.message || 'Could not remove the rule', 'error');
                button.disabled = false;
            }
        });
    });
}

async function restoreRule(undo, csrf) {
    try {
        const response = await fetch('/rauthmgmt/bypass/restore', { method: 'POST', body: new URLSearchParams({ csrf, undo }), headers: { Accept: 'application/json' }, credentials: 'same-origin' });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.message || data.error || 'Could not restore the rule');
        location.assign('/rauthmgmt?success=bypass_restored#bypass');
    } catch (error) {
        toast(error.message || 'Could not restore the rule', 'error');
    }
}
