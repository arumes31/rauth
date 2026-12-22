import { initAuditCsv } from './management/audit-csv.js';
import { initPolicySync } from './management/policy-sync.js';
import { initCluster } from './management/cluster.js';
import { initPolicyPreview } from './management/policy-preview.js';
import { initBypassDiff, initBypassUndo, initPolicyForms } from './management/policies.js';
import { initLiveFeed } from './management/live-feed.js';
// Management console (/rauthmgmt).
import { $, $$, alertDialog, initConsole, setFieldValue, showModal, showSection } from './console/index.js';

const messages = {
 'feed_added':'IP feed added. It must load before use.',
 'feed_updated':'IP feed updated.',
 'feed_deleted':'IP feed deleted.',
 'feed_refreshed':'IP feed refreshed.',
    '2fa_reset': 'Two-factor authentication was reset for the user.',
    '2fa_reminder_sent': 'Reminder email sent.',
    'reminder_failed': 'The reminder email could not be sent. Check the SMTP settings and the log.',
    'reminder_no_smtp': 'Email is not configured (SMTP_HOST is empty).',
    'reminder_recent': 'A reminder was sent recently. Try again later.',
    'reminder_no_email': 'This user has no email address.',
    'reminder_has_2fa': 'This user already has two-factor authentication.',
    'reminder_no_user': 'User not found.',
    'password_changed': 'The user\'s password was updated.',
    'email_updated': 'The user\'s email address was updated.',
    'user_created': 'User created.',
    'user_deleted': 'User deleted.',
    'bulk_done': 'The action was applied to the selected users.',
    'bulk_partial': 'The action failed for some of the selected users. Check the audit log.',
    'session_terminated': 'Session ended.',
    'sessions_revoked': 'Every session of the user was ended.',
    'bypass_added': 'Public access rule added.',
    'bypass_deleted': 'Public access rule removed.',
    'bypass_updated': 'Public access rule updated.',
    'bypass_restored': 'Public access rule restored.',
    'bypass_unlocked': 'Public access changes unlocked for 15 minutes.',
    'bypass_locked': 'Public access changes locked.',
    'waf_saved': 'WAF settings saved.'
};

const successSection = {
 'feed_added':'ip-feeds','feed_updated':'ip-feeds','feed_deleted':'ip-feeds','feed_refreshed':'ip-feeds',
    '2fa_reset': 'users', '2fa_reminder_sent': 'overview', 'password_changed': 'users', 'email_updated': 'users',
    'user_created': 'users', 'user_deleted': 'users', 'bulk_done': 'users', 'bulk_partial': 'users', 'session_terminated': 'sessions', 'sessions_revoked': 'sessions',
    'bypass_added': 'bypass', 'bypass_deleted': 'bypass', 'bypass_updated': 'bypass', 'bypass_restored': 'bypass',
    'bypass_unlocked': 'bypass', 'bypass_locked': 'bypass', 'waf_saved': 'waf'
};

// Bulk redirects carry per-user counts.
{
    const q = new URLSearchParams(location.search);
    if (q.has('done')) {
        const n = (k) => parseInt(q.get(k) || '0', 10) || 0;
        const text = `Applied to ${n('done')} user(s); failed for ${n('failed')}, skipped ${n('skipped')}.`;
        messages.bulk_done = text;
        messages.bulk_partial = text + ' Check the audit log.';
    }
}

function showAuditKind(kind) {
    setFieldValue($('#auditKind'), kind);
    showSection('audit');
}

function showSessionsFor(username) {
    setFieldValue($('#sessionSearch'), username);
    showSection('sessions');
}

const commands = [
    { name: 'Go to Overview', cmd: 'overview', icon: 'bi-grid-1x2', run: () => showSection('overview') },
    { name: 'Go to Users', cmd: 'users', icon: 'bi-people', run: () => showSection('users') },
    { name: 'Go to Sessions', cmd: 'sessions', icon: 'bi-broadcast', run: () => showSection('sessions') },
    { name: 'Go to Invitations', cmd: 'invites', icon: 'bi-envelope-plus', run: () => showSection('invites') },
    { name: 'Go to Public Access', cmd: 'public', icon: 'bi-globe2', run: () => showSection('bypass') },
    { name: 'Go to IP Feeds', cmd:'feeds', icon:'bi-shield-slash', run:()=>showSection('ip-feeds') },
    { name: 'Go to Live Feed', cmd: 'live', icon: 'bi-activity', run: () => showSection('live-feed') },
    { name: 'Go to Audit Log', cmd: 'audit', icon: 'bi-journal-text', run: () => showSection('audit') },
    { name: 'Add user', cmd: 'new', icon: 'bi-person-plus', run: () => showModal('createUserModal') },
    { name: 'Show failed sign-ins', cmd: 'failed', icon: 'bi-exclamation-octagon', run: () => showAuditKind('bad') },
    { name: 'My profile', cmd: 'profile', icon: 'bi-person-circle', run: () => { location.href = '/rauthprofile'; } },
    { name: 'Sign out', cmd: 'logout', icon: 'bi-box-arrow-right', run: () => $('form[action="/logout"]').submit() }
];

// Palette entries for the users, public access rules and sessions on this page.
function rowCommands() {
    const out = [];
    $$('[data-panel="users"] [data-edit-user]').forEach(btn => out.push({
        name: `User: ${btn.dataset.username}`, cmd: btn.dataset.username.toLowerCase(), icon: 'bi-person', run: () => btn.click()
    }));
    $$('[data-panel="bypass"] tr[data-row]').forEach(row => {
        const rule = row.querySelector('code')?.textContent.trim();
        if (rule) out.push({ name: `Rule: ${rule}`, cmd: rule.toLowerCase(), icon: 'bi-globe2', run: () => { showSection('bypass'); row.scrollIntoView({ block: 'center' }); } });
    });
    const seen = new Set();
    $$('[data-panel="sessions"] tr[data-row] .name').forEach(el => {
        const u = el.textContent.trim();
        if (u && !seen.has(u)) { seen.add(u); out.push({ name: `Sessions of ${u}`, cmd: u.toLowerCase(), icon: 'bi-broadcast', run: () => showSessionsFor(u) }); }
    });
    return out;
}

// Hide the "all clear" row when something needs attention.
function initAttentionList() {
    const list = $('[data-panel="overview"] .checklist');
    if (list && $$('li:not(.all-clear)', list).length) $('.all-clear', list).remove();
    $$('[data-audit-filter]').forEach(btn => btn.addEventListener('click', () => showAuditKind(btn.dataset.auditFilter)));
}

// Edit user modal, filled from the clicked row's data attributes.
function initUserEditor() {
    const modal = $('#editUserModal');
    $$('[data-edit-user]').forEach(btn => btn.addEventListener('click', () => {
        const u = btn.dataset.username;
        const sessions = parseInt(btn.dataset.sessions || '0', 10);
        const has2fa = btn.dataset.has2fa === '1';

        $('#editUserTitle').textContent = u;
        $('#editUserMeta').textContent = `${btn.dataset.email || 'No email'} \u00B7 ${sessions} active session(s)`;
        $('#editUserAvatar').src = $(`img[data-identicon="${CSS.escape(u)}"]`)?.src || '';
        ['#emailUsernameInput', '#passwordUsernameInput', '#reset2faUsernameInput', '#revokeSessionsUsernameInput', '#deleteUsernameInput'].forEach(id => { $(id).value = u; });
        $('#emailInput').value = btn.dataset.email || '';
        $('#adminNewPassword').value = '';

        const chip = $('#edit2faChip');
        chip.className = 'chip ms-1 ' + (has2fa ? 'ok' : 'warn');
        chip.textContent = has2fa ? 'Enabled' : 'Not set up';
        $('#reset2faBtn').disabled = !has2fa;
        // The root administrator and your own account cannot be deleted (the server refuses too).
        $('#deleteUserBtn').disabled = u === modal.dataset.rootUser || u === modal.dataset.self;

        const tab = btn.dataset.editTab || '#editTabEmail';
        bootstrap.Tab.getOrCreateInstance($(`[data-bs-target="${tab}"]`, modal)).show();
        showModal('editUserModal');
    }));

    // Sessions table: open the user's editor on the tab with "End all sessions" (it needs step-up).
    $$('[data-revoke-user]').forEach(btn => btn.addEventListener('click', () => {
        const editor = $$('[data-panel="users"] [data-edit-user]').find(b => b.dataset.username === btn.dataset.revokeUser);
        if (!editor) return alertDialog({ title: 'User not listed', message: 'This user is not on the current page of the user list.' });
        editor.click();
        bootstrap.Tab.getOrCreateInstance($('[data-bs-target="#editTabSecurity"]', modal)).show();
    }));

    $$('[data-sessions-for]').forEach(btn => btn.addEventListener('click', () => showSessionsFor(btn.dataset.sessionsFor)));
}

// Bulk bar of the user directory: checkboxes belong to #bulkUsersForm.
function initBulkUsers() {
    const form = $('#bulkUsersForm');
    if (!form) return;
    const picks = $$('[data-bulk-pick]');
    const all = $('[data-bulk-all]');
    const update = () => {
        const n = picks.filter(p => p.checked).length;
        $('[data-bulk-count]', form).textContent = n;
        form.hidden = n === 0;
        const visible = picks.filter(p => !p.closest('[data-row]').hidden);
        all.checked = visible.length > 0 && visible.every(p => p.checked);
    };
    picks.forEach(p => p.addEventListener('change', update));
    // Never act on users the current filter hides.
    form.addEventListener('submit', (e) => {
        picks.forEach(p => { if (p.closest('[data-row]').hidden) p.checked = false; });
        update();
        if (!picks.some(p => p.checked)) { e.preventDefault(); e.stopImmediatePropagation(); }
    }, true);
    all.addEventListener('change', () => {
        picks.forEach(p => { if (!p.closest('[data-row]').hidden) p.checked = all.checked; });
        update();
    });
}

function initBypassEditor() {
    const resetDiff = initBypassDiff();
    initBypassUndo();
    $$('.bypass-edit').forEach(btn => btn.addEventListener('click', () => {
        $('#editBypassOriginal').value = btn.dataset.rule;
        $('#editBypassRule').value = btn.dataset.rule;
        $('#editBypassAction').value = btn.dataset.action;
        $('#editBypassNote').value = btn.dataset.note || '';
        const fields = $('#editBypassModal [data-policy-fields]');
        fields.querySelector('[name="country_mode"]').value = btn.dataset.countryMode || 'all';
        const selected = new Set((btn.dataset.countries || '').split(','));
        const feeds = new Set((btn.dataset.feeds || '').split(','));
        fields.querySelectorAll('[name="blocked_feed_ids"]').forEach(input => { input.checked = feeds.has(input.value); });
        fields.querySelectorAll('[name="allowed_countries"]').forEach(input => { input.checked = selected.has(input.value); });
        fields.querySelector('[name="allow_private_networks"]').checked = btn.dataset.privateNetworks === 'true';
        fields.querySelector('[data-country-search]').value = '';
        fields.querySelectorAll('[data-country-option]').forEach(label => { label.hidden = false; });
        fields.querySelector('[data-country-search]').setCustomValidity('');
        const v2 = $('#editBypassModal [data-policy-v2]');
        if (v2) {
            v2.querySelector('[name="require_passkey"]').checked = btn.dataset.passkey === 'true';
            v2.querySelector('[name="window_start"]').value = btn.dataset.windowStart || '';
            v2.querySelector('[name="window_end"]').value = btn.dataset.windowEnd || '';
            v2.querySelector('[name="window_zone"]').value = btn.dataset.windowZone || '';
            v2.querySelector('[name="dry_run"]').checked = btn.dataset.dryRun === 'true';
        }
        fields.querySelector('[name="country_mode"]').dispatchEvent(new Event('change'));
        resetDiff?.();
        showModal('editBypassModal');
    }));
}

// Invitations are created over fetch so the link can be copied right away.
function initInvites() {
    const form = $('#inviteForm');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const submit = $('#inviteSubmit');
        submit.disabled = true;
        try {
            const response = await fetch('/rauthmgmt/invite/create', { method: 'POST', headers: { 'Accept': 'application/json' }, body: new FormData(form) });
            if (!response.ok) {
                let msg = 'The server rejected the request.';
                try { const j = await response.json(); msg = j.error || j.message || msg; } catch (_) { /* not JSON */ }
                alertDialog({ title: 'Invitation failed', message: msg, icon: 'bi-envelope-x', variant: 'danger' });
                return;
            }
            const data = await response.json();
            $('#inviteUrl').value = data.url;
            $('#inviteFor').textContent = $('#inviteEmail').value;
            $('#inviteResult').hidden = false;
            form.reset();
        } catch (_) {
            alertDialog({ title: 'Network error', message: 'Could not reach the server. Please try again.', icon: 'bi-wifi-off', variant: 'danger' });
        } finally {
            submit.disabled = false;
        }
    });
}

if (document.querySelector('[data-policy-sync]')) {
 for (const key of ['feed_added','feed_updated','feed_deleted','feed_refreshed','bypass_added','bypass_updated','bypass_deleted']) messages[key] += ' Check Policy Sync for node confirmations.';
 commands.push({ name: 'Go to Policy Sync', cmd: 'sync', icon: 'bi-hdd-network', run: () => showSection('policy-sync') });
}
initConsole({ messages, successSection, commands: [...commands, ...rowCommands()] });
initAttentionList();
initUserEditor();
initBulkUsers();
initPolicyForms();
initPolicyPreview();
initBypassEditor();
initInvites();

initLiveFeed();
initAuditCsv();

initPolicySync();
initCluster();
