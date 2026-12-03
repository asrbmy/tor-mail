/*
 * Operator page. It only ever calls /api/admin/*, which returns counts, health and account status. It has no
 * way to ask for messages, files or keys because the server has no such endpoint for anybody.
 * All text from the server is inserted with textContent.
 */
(function () {
  'use strict';
  window.TorAdminUI = { install: function (h) {
    var M = window.TorMail, role = h.role, clone = h.clone, clear = h.clear, el = h.el, say = h.say;

    function dur(sec) { var d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60); return d ? d + ' d ' + h + ' h' : h ? h + ' h ' + m + ' min' : m ? m + ' min' : sec + ' s'; }
    function mb(n) { return n >= 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n >= 1e3 ? Math.round(n / 1e3) + ' kB' : n + ' B'; }
    function num(n) { return Number(n).toLocaleString(); }
    var SECTIONS = [
      ['dashboard', 'Dashboard', 'overview'], ['users', 'Users', 'users.view'], ['security', 'Security', 'security.view'], ['health', 'Health', 'health'],
      ['delivery', 'Delivery', 'delivery.view'], ['backups', 'Backups', 'backups.view'], ['releases', 'Releases', 'releases.view'],
      ['federation', 'Federation', 'federation.view'], ['audit', 'Audit log', 'audit.view'], ['admins', 'Administrators', 'admins.view']
    ];
    var ROLE_NAMES = { owner: 'Owner', security: 'Security administrator', support: 'Support administrator', operator: 'System operator' };
    function nice(k) { return String(k).replace(/_/g, ' '); }
    function api(path) { return M.request('GET', '/api/admin' + path); }
    function post(path, body) { return M.request('POST', '/api/admin' + path, body); }
    function state(kind, text) { var d = el('p', 'state state-' + kind, text); if (kind === 'error') { d.setAttribute('role', 'alert'); } else { d.setAttribute('role', 'status'); } return d; }
    function skeleton() { var d = el('div', 'skeleton'); d.setAttribute('aria-hidden', 'true'); d.appendChild(el('span')); d.appendChild(el('span')); d.appendChild(el('span')); return d; }
    function table(caption, cols, rows, emptyText) {
      if (!rows.length) { return state('empty', emptyText); }
      var wrap = el('div', 'table-wrap'), t = el('table', 'data'), cap = el('caption', 'sr-only', caption), thead = el('thead'), tr = el('tr');
      t.appendChild(cap);
      cols.forEach(function (c) { var th = el('th', '', c); th.scope = 'col'; tr.appendChild(th); });
      thead.appendChild(tr); t.appendChild(thead);
      var tb = el('tbody');
      rows.forEach(function (r) { var row = el('tr'); r.forEach(function (c) { var td = el('td'); if (c && c.nodeType) { td.appendChild(c); } else { td.textContent = c == null ? '' : String(c); } row.appendChild(td); }); tb.appendChild(row); });
      t.appendChild(tb); wrap.appendChild(t); return wrap;
    }
    function tiles(items) {
      var grid = el('div', 'tiles');
      items.forEach(function (t) {
        var tile = el('div', 'tile' + (t[2] ? ' tile-' + t[2] : ''));
        tile.appendChild(el('span', 'tile-label', t[0]));
        tile.appendChild(el('strong', 'tile-value', (t[2] === 'bad' ? '✖ ' : t[2] === 'warn' ? '⚠ ' : t[2] === 'good' ? '✔ ' : '') + t[1]));
        grid.appendChild(tile);
      });
      return grid;
    }
    function toneOf(st) { return st === 'ok' ? 'good' : (st === 'unknown' || st === 'degraded') ? 'warn' : 'bad'; }
    function button(label, cls, fn) { var b = el('button', 'button small ' + (cls || ''), label); b.type = 'button'; b.addEventListener('click', h.guard(fn)); return b; }

    async function viewAdmin() {
      var node = clone('v-admin'), me = await api('/me'), perms = me.permissions, current = '';
      var tabs = role(node, 'tabs'), panel = role(node, 'panel'), dlg = role(node, 'dialog');
      role(node, 'whoami').textContent = 'Signed in as ' + me.username + ', role: ' + (ROLE_NAMES[me.role] || me.role) + '. Your role decides which sections appear; the server checks it again on every request.';

      function confirmDialog(title, text, typedWord, okLabel, askPassword) {
        return new Promise(function (resolve) {
          role(node, 'dlgtitle').textContent = title; role(node, 'dlgtext').textContent = text;
          var box = role(node, 'dlgtyped'), input = node.querySelector('#admin-dlg-typed'), ok = role(node, 'dlgok'), cancel = role(node, 'dlgcancel');
          box.hidden = !typedWord; input.value = '';
          var pwBox = role(node, 'dlgpw'), pw = node.querySelector('#admin-dlg-pw'); pwBox.hidden = !askPassword; pw.value = '';
          role(node, 'dlgtypedlabel').textContent = typedWord ? 'Type ' + typedWord + ' to confirm' : '';
          ok.textContent = okLabel || 'Confirm'; ok.disabled = !!typedWord || !!askPassword;
          function sync() { ok.disabled = (!!typedWord && input.value.trim() !== typedWord) || (!!askPassword && !pw.value); }
          function done(v) { dlg.removeEventListener('close', onClose); input.removeEventListener('input', sync); pw.removeEventListener('input', sync); cancel.removeEventListener('click', onCancel); if (dlg.open) { dlg.close(); } resolve(v); }
          function onClose() { done(dlg.returnValue === 'ok' ? { typed: input.value.trim(), password: pw.value } : false); }
          function onCancel() { dlg.returnValue = 'cancel'; done(false); }
          input.addEventListener('input', sync); pw.addEventListener('input', sync); cancel.addEventListener('click', onCancel); dlg.addEventListener('close', onClose);
          dlg.returnValue = ''; dlg.showModal(); (typedWord ? input : askPassword ? pw : cancel).focus();
        });
      }

      // ---- sections ----
      var RENDER = {
        dashboard: async function (box) {
          var d = await api('/overview'), c = d.counts, r = d.resources, t = d.traffic;
          box.appendChild(el('h2', '', 'Accounts'));
          box.appendChild(tiles([['Registered', num(c.accounts)], ['Active (30 days)', num(c.active_accounts_30d)], ['Suspended', num(c.suspended_accounts), c.suspended_accounts ? 'warn' : ''],
            ['New (24 h / 7 d)', c.new_accounts_24h + ' / ' + c.new_accounts_7d], ['Deleted (30 days)', num(c.deleted_accounts_30d)], ['Signed in now', num(c.active_sessions)]]));
          box.appendChild(el('h2', '', 'Communication (counts only)'));
          box.appendChild(tiles([['Chats', num(c.chats)], ['Chat messages', num(c.chat_messages)], ['Mail messages', num(c.mail_messages)], ['Stored (encrypted)', mb(c.stored_bytes)],
            ['Attachments (encrypted)', mb(c.attachment_bytes)], ['Open live connections', num(r.open_long_polls)]]));
          box.appendChild(el('h2', '', 'Service'));
          box.appendChild(tiles([['Database', d.health.database === 'ok' ? 'OK (' + d.health.database_latency_ms + ' ms)' : 'Problem', d.health.database === 'ok' ? 'good' : 'bad'], ['Uptime', dur(d.health.uptime_seconds)],
            ['Registration', d.service.registration_open ? 'Open' : 'Closed'], ['Environment', d.service.environment, d.service.environment === 'production' ? 'good' : 'warn'],
            ['Disk free', r.disk_free_gb + ' of ' + r.disk_total_gb + ' GB', r.disk_free_gb < 2 ? 'bad' : r.disk_free_gb < 10 ? 'warn' : 'good'], ['Database size', r.database_bytes == null ? 'unknown' : mb(r.database_bytes)],
            ['Memory (app)', r.process_max_rss_mb + ' MB'], ['Host memory free', Math.round(r.host_memory_available_mb) + ' of ' + Math.round(r.host_memory_total_mb) + ' MB'],
            ['Requests since start', num(t.requests_since_start)], ['Server errors', num(t.responses['5xx']), t.responses['5xx'] ? 'warn' : 'good'], ['Rate limited', num(t.rate_limited_429)],
            ['Response p50 / p95', t.latency_ms_p50 + ' / ' + t.latency_ms_p95 + ' ms']]));
          if (d.backups !== null || d.release !== null) {
            box.appendChild(el('h2', '', 'Backups and releases'));
            box.appendChild(tiles([['Last backup', d.backups ? (d.backups.ok ? 'OK, ' + d.backups.at : 'FAILED, ' + d.backups.at) : 'None recorded', d.backups ? (d.backups.ok ? 'good' : 'bad') : 'warn'],
              ['Restore tested', d.backups && d.backups.restore_verified_at ? d.backups.restore_verified_at : 'Never recorded', d.backups && d.backups.restore_verified_at ? 'good' : 'warn'],
              ['Installed release', d.release ? d.release.installed : 'None recorded', d.release && !d.release.ok ? 'bad' : '']]));
          }
          if (perms.indexOf('settings.registration') >= 0) {
            var open = !!d.service.registration_open;
            box.appendChild(el('h2', '', 'Service settings'));
            var p = el('p'); p.appendChild(button(open ? 'Close registration' : 'Open registration', '', async function () {
              if (!await confirmDialog(open ? 'Close registration?' : 'Open registration?', open ? 'New people will not be able to create accounts until you open it again.' : 'Anyone who can reach the address will be able to register.', '', 'Yes')) { return; }
              await M.request('PUT', '/api/admin/settings/registration', { open: !open }); say(open ? 'Registration closed.' : 'Registration opened.'); show('dashboard');
            })); box.appendChild(p);
          }
        },
        users: async function (box) {
          var q = '', status = '', offset = 0, PAGE = 25;
          var form = el('form', 'inline'); form.setAttribute('role', 'search');
          var lab = el('label', '', 'Username starts with'); lab.htmlFor = 'admin-q';
          var inp = el('input'); inp.id = 'admin-q'; inp.type = 'search'; inp.maxLength = 32; inp.autocomplete = 'off';
          var sel = el('select'); sel.id = 'admin-status'; sel.setAttribute('aria-label', 'Filter by status');
          [['', 'All accounts'], ['active', 'Active'], ['suspended', 'Suspended'], ['admin', 'Administrators']].forEach(function (o) { var op = el('option', '', o[1]); op.value = o[0]; sel.appendChild(op); });
          var go = el('button', 'button small', 'Search'); go.type = 'submit';
          form.appendChild(lab); form.appendChild(inp); form.appendChild(sel); form.appendChild(go); box.appendChild(form);
          var list = el('div', 'list'); box.appendChild(list);
          var pager = el('p', 'pager'); box.appendChild(pager);
          var detail = el('div', 'detail'); box.appendChild(detail);
          async function load() {
            clear(list); list.appendChild(skeleton());
            try {
              var d = await api('/users?limit=' + PAGE + '&offset=' + offset + '&status=' + encodeURIComponent(status) + '&q=' + encodeURIComponent(q));
              clear(list);
              list.appendChild(table('Accounts', ['Username', 'Created', 'Last sign-in', 'Status', ''], d.items.map(function (u) {
                var act = button('Details', '', function () { return open(u.username); }); act.setAttribute('aria-label', 'Details for ' + u.username);
                return [u.username, h.fmt(u.created_at), u.last_login_at ? h.fmt(u.last_login_at) : 'never', (u.role ? ROLE_NAMES[u.role] || u.role : u.suspended ? 'Suspended' : 'Active'), act];
              }), 'No accounts match.'));
              clear(pager);
              if (offset > 0) { pager.appendChild(button('Previous', '', function () { offset = Math.max(0, offset - PAGE); return load(); })); }
              if (d.has_more) { pager.appendChild(button('Next', '', function () { offset += PAGE; return load(); })); }
            } catch (e) { clear(list); list.appendChild(state('error', 'Could not load accounts: ' + e.message)); }
          }
          async function open(name) {
            clear(detail); detail.appendChild(skeleton());
            var d = await api('/users/' + encodeURIComponent(name)), canSusp = perms.indexOf('users.suspend') >= 0 && !d.role;
            clear(detail);
            detail.appendChild(el('h3', '', 'Account ' + d.username));
            detail.appendChild(tiles([['Status', d.role ? ROLE_NAMES[d.role] : d.suspended ? 'Suspended' : 'Active', d.suspended ? 'warn' : 'good'], ['Created', h.fmt(d.created_at)], ['Active sessions', String(d.sessions)],
              ['Mail stored (encrypted)', mb(d.storage.mail_received_bytes + d.storage.mail_sent_bytes)], ['Attachments (encrypted)', mb(d.storage.chat_attachment_bytes)], ['Total stored', mb(d.storage.total_bytes)]]));
            var acts = el('p');
            if (canSusp) {
              acts.appendChild(button(d.suspended ? 'Restore account' : 'Suspend account', '', async function () {
                if (!await confirmDialog(d.suspended ? 'Restore ' + d.username + '?' : 'Suspend ' + d.username + '?', d.suspended ? 'They will be able to sign in again.' : 'They are signed out everywhere and cannot sign in until restored. Their messages and keys are not touched.', '', d.suspended ? 'Restore' : 'Suspend')) { return; }
                await post('/users/' + encodeURIComponent(d.username) + (d.suspended ? '/unsuspend' : '/suspend')); say(d.suspended ? 'Account restored.' : 'Account suspended.'); await load(); await open(name);
              }));
            }
            if (perms.indexOf('users.revoke_sessions') >= 0) {
              acts.appendChild(button('Sign out everywhere', '', async function () {
                if (!await confirmDialog('Sign ' + d.username + ' out everywhere?', 'Every open session ends. They can sign in again with their password.', '', 'Sign out')) { return; }
                var r = await post('/users/' + encodeURIComponent(d.username) + '/revoke-sessions'); say(r.revoked + ' session(s) ended.'); await open(name);
              }));
            }
            if (perms.indexOf('users.delete') >= 0 && !d.role) {
              var del = button('Delete account', 'danger', async function () {
                var typed = await confirmDialog('Delete ' + d.username + ' permanently?', 'Removes the account, keys, sessions, folders and mailbox. Messages they sent remain as encrypted data in other people\'s mailboxes and chats with the sender cleared. This cannot be undone.', d.username, 'Delete permanently', true);
                if (!typed) { return; }
                await post('/users/' + encodeURIComponent(d.username) + '/delete', { confirm: typed.typed, password: typed.password }); say('Account deleted.'); clear(detail); await load();
              }); acts.appendChild(del);
            }
            detail.appendChild(acts);
            detail.appendChild(el('h4', '', 'Administrative actions on this account'));
            detail.appendChild(table('Actions on this account', ['When', 'Action', 'By', 'Result'], d.actions_on_this_account.map(function (e) { return [h.fmt(e.at), nice(e.action), e.actor, e.result]; }), 'None recorded.'));
          }
          form.addEventListener('submit', h.guard(async function () { q = inp.value.trim(); status = sel.value; offset = 0; await load(); }));
          await load();
        },
        security: async function (box) {
          var s = await api('/security'), kinds = {};
          Object.keys(s.last_7d).concat(Object.keys(s.last_24h)).forEach(function (k) { kinds[k] = 1; });
          (s.alerts || []).forEach(function (a) { var n = state('error', '\u26a0 ' + a.message + ' (' + a.count + ')'); box.appendChild(n); });
          box.appendChild(el('h2', '', 'Last 24 hours / 7 days'));
          var items = Object.keys(kinds).sort().map(function (k) { return [nice(k), (s.last_24h[k] || 0) + ' / ' + (s.last_7d[k] || 0), ''] ; });
          box.appendChild(items.length ? tiles(items) : state('empty', 'No security events recorded yet.'));
          box.appendChild(tiles([['Audit log integrity', s.audit_chain.ok ? 'Verified (' + s.audit_chain.rows + ' entries)' : 'BROKEN: ' + s.audit_chain.reason, s.audit_chain.ok ? 'good' : 'bad'],
            ['Dependency status', 'Not checked by the app', 'warn'], ['Encryption', 'Done in the browser; the server only stores ciphertext', '']]));
          box.appendChild(el('p', 'hint', 'Dependency and update-signature checks run on the host (see the Releases section and docs/SECURITY.md). The app cannot observe them, so it does not claim a result.'));
          box.appendChild(el('h2', '', 'Event timeline'));
          var form = el('form', 'inline'); form.setAttribute('role', 'search');
          var sel = el('select'); sel.id = 'ev-kind'; sel.setAttribute('aria-label', 'Event type');
          var all = el('option', '', 'All types'); all.value = ''; sel.appendChild(all);
          Object.keys(kinds).sort().forEach(function (k) { var o = el('option', '', nice(k)); o.value = k; sel.appendChild(o); });
          var txt = el('input'); txt.type = 'search'; txt.placeholder = 'Search this page'; txt.setAttribute('aria-label', 'Search events on this page'); txt.maxLength = 40;
          form.appendChild(sel); form.appendChild(txt); box.appendChild(form);
          var list = el('div'); box.appendChild(list); var pager = el('p', 'pager'); box.appendChild(pager);
          var offset = 0, PAGE = 25, rows = [];
          function paint() {
            var needle = txt.value.trim().toLowerCase(); clear(list);
            list.appendChild(table('Security events', ['When', 'Event', 'Count', 'Detail'], rows.filter(function (e) { return !needle || (nice(e.kind) + ' ' + (e.detail || '')).toLowerCase().indexOf(needle) >= 0; })
              .map(function (e) { return [h.fmt(e.at), nice(e.kind), e.count, e.detail || '']; }), 'Nothing recorded for this filter.'));
          }
          async function load() {
            clear(list); list.appendChild(skeleton());
            try {
              var d = await api('/events?limit=' + PAGE + '&offset=' + offset + '&kind=' + encodeURIComponent(sel.value)); rows = d.items; paint(); clear(pager);
              if (offset > 0) { pager.appendChild(button('Newer', '', function () { offset = Math.max(0, offset - PAGE); return load(); })); }
              if (d.has_more) { pager.appendChild(button('Older', '', function () { offset += PAGE; return load(); })); }
            } catch (e) { clear(list); list.appendChild(state('error', 'Could not load events: ' + e.message)); }
          }
          sel.addEventListener('change', h.guard(function () { offset = 0; return load(); })); txt.addEventListener('input', paint); form.addEventListener('submit', function (e) { e.preventDefault(); });
          await load();
        },
        health: async function (box) {
          var d = await api('/health');
          box.appendChild(tiles(d.services.map(function (x) { return [x.name, nice(x.state) + ' - ' + x.detail, toneOf(x.state)]; })));
          box.appendChild(el('h2', '', 'Load'));
          box.appendChild(tiles([['Error rate (5xx)', d.error_rate.percent_5xx + ' % of ' + num(d.error_rate.requests), d.error_rate.server_errors ? 'warn' : 'good'], ['Latency p50 / p95', d.latency_ms.p50 + ' / ' + d.latency_ms.p95 + ' ms'],
            ['Memory (app)', d.resources.process_max_rss_mb + ' MB'], ['Host memory free', Math.round(d.resources.host_memory_available_mb) + ' MB'], ['Load average', d.resources.load_average.join(' / ')],
            ['Release', d.version.installed || 'not recorded', d.version.installed ? '' : 'warn']]));
          box.appendChild(el('p', 'hint', 'Checked ' + h.fmt(d.checked_at) + '. "Unknown" means the app cannot observe that from inside its container; it is never shown as OK.'));
          box.appendChild(button('Check again', '', function () { return show('health'); }));
        },
        delivery: async function (box) {
          var d = await api('/delivery');
          box.appendChild(el('p', '', d.model));
          box.appendChild(tiles([['Pending delivery', String(d.pending_delivery)], ['Failed attempts (24 h)', String(d.failed_delivery_attempts_24h), d.failed_delivery_attempts_24h ? 'warn' : 'good'],
            ['Chat messages (24 h)', num(d.stored.chat_messages_last_24h)], ['Mail messages (24 h)', num(d.stored.mail_messages_last_24h)], ['Offline storage (attachments)', mb(d.stored.attachment_bytes)],
            ['Unattached uploads', mb(d.stored.unattached_attachment_bytes)], ['Expired, not yet purged', num(d.expiry_backlog.expired_not_yet_purged), d.expiry_backlog.expired_not_yet_purged ? 'warn' : 'good'],
            ['Oldest overdue', dur(d.expiry_backlog.oldest_overdue_seconds)], ['Open live connections', num(d.connections.open_long_polls)], ['Server errors since start', num(d.errors.server_errors_since_start)],
            ['Latency p50 / p95', d.latency_ms.p50 + ' / ' + d.latency_ms.p95 + ' ms']]));
        },
        backups: async function (box) { var d = await api('/backups'); status(box, d.status, 'Last backup'); box.appendChild(el('p', '', d.encryption)); box.appendChild(el('p', '', d.schedule)); box.appendChild(el('p', 'hint', d.manage));
          box.appendChild(el('h2', '', 'History')); box.appendChild(table('Backup history', ['When', 'Result', 'Size', 'Restore verified'], d.history.map(function (r) { return [r.at, r.ok ? 'OK' : 'FAILED', r.bytes != null ? mb(r.bytes) : '', r.restore_verified_at || '']; }), 'No backups recorded yet. The host script writes this history.')); },
        federation: async function (box) {
          var d = await api('/federation'), canManage = perms.indexOf('federation.manage') >= 0;
          box.appendChild(tiles([['Federation', d.enabled ? 'Enabled' : 'Off on this server', d.enabled ? 'good' : 'warn'], ['This server', d.onion || 'not configured'],
            ['Identity fingerprint', d.identity_fingerprint || 'no key loaded']]));
          box.appendChild(el('p', 'hint', 'Share your onion address, public identity key and fingerprint with the other operator, and compare their fingerprint with them over a channel you trust before approving. A server that answers at an onion address is never trusted for that reason alone. Federation shows other servers the sender, recipient names, message sizes and times; it does not make anyone anonymous.'));
          if (d.identity_key) { var k = el('p', 'mono', d.identity_key); k.setAttribute('aria-label', 'This server\'s public identity key'); box.appendChild(k); }
          box.appendChild(el('h2', '', 'Connected servers'));
          async function act(srv, verb, title, text, typed, ok) {
            var r = await confirmDialog(title, text, typed, ok, true); if (!r) { return; }
            var body = { password: r.password }; if (verb === 'approve') { body.fingerprint = r.typed; }
            await post('/federation/servers/' + encodeURIComponent(srv.onion) + '/' + verb, body); say('Done.'); await show('federation');
          }
          box.appendChild(table('Remote servers', ['Server', 'Status', 'Identity fingerprint', 'Waiting / sent / failed', 'Actions'], d.servers.map(function (x) {
            var a = el('span', 'actions');
            if (canManage) {
              if (x.status === 'pending') { a.appendChild(button('Approve', '', function () { return act(x, 'approve', 'Approve ' + x.onion + '?', 'Only approve after comparing this fingerprint with the other operator over a channel you trust. Type it to confirm.', x.identity_fingerprint, 'Approve'); })); }
              if (x.status !== 'blocked') { a.appendChild(button('Block', 'danger', function () { return act(x, 'block', 'Block ' + x.onion + '?', 'No messages are sent to or accepted from this server.', '', 'Block'); })); }
              if (x.status === 'trusted') { a.appendChild(button('Revoke trust', 'danger', function () { return act(x, 'revoke', 'Revoke trust in ' + x.onion + '?', 'Immediate. To trust it again you must add it with a freshly verified key.', '', 'Revoke'); })); }
            }
            return [x.onion, nice(x.status), x.identity_fingerprint, x.queued + ' / ' + x.delivered + ' / ' + x.dead, a];
          }), 'No remote servers yet.'));
          if (canManage) {
            box.appendChild(el('h2', '', 'Add a server'));
            var f = el('form', 'inline'), o = el('input'), kk = el('input'), n = el('input');
            o.placeholder = 'Onion address (xxxx.onion)'; o.setAttribute('aria-label', 'Onion address'); o.maxLength = 100; o.required = true;
            kk.placeholder = 'Public identity key'; kk.setAttribute('aria-label', 'Public identity key'); kk.maxLength = 64; kk.required = true;
            n.placeholder = 'Note (optional)'; n.setAttribute('aria-label', 'Note'); n.maxLength = 120;
            var go = el('button', 'button small', 'Add'); go.type = 'submit'; f.appendChild(o); f.appendChild(kk); f.appendChild(n); f.appendChild(go); box.appendChild(f);
            f.addEventListener('submit', h.guard(async function () {
              var r = await confirmDialog('Add ' + o.value.trim() + '?', 'It starts as pending and cannot send or receive until you approve it.', '', 'Add', true); if (!r) { return; }
              var res = await post('/federation/servers', { onion: o.value.trim(), public_key: kk.value.trim(), note: n.value.trim(), password: r.password });
              say('Added. Compare the fingerprint ' + res.identity_fingerprint + ' with the other operator, then approve.'); await show('federation');
            }));
          }
          box.appendChild(el('h2', '', 'Delivery queue'));
          var jobs = await api('/federation/jobs?limit=50');
          if (canManage && jobs.jobs.some(function (j) { return j.status === 'dead'; })) {
            var bar = el('div', 'actions');
            [['Retry failed', 'retry', 'Retry all failed deliveries?', 'They get a fresh set of attempts.'], ['Forget failed', 'purge', 'Forget all failed deliveries?', 'They will not be sent. The senders keep their own copies.']].forEach(function (c) {
              bar.appendChild(button(c[0], c[1] === 'purge' ? 'danger' : '', async function () {
                var r = await confirmDialog(c[2], c[3], '', c[0], true); if (!r) { return; }
                await post('/federation/jobs/' + c[1], { password: r.password }); say('Done.'); await show('federation');
              }));
            });
            box.appendChild(bar);
          }
          box.appendChild(table('Recent delivery jobs', ['Server', 'State', 'Attempts', 'Last error', 'Next attempt'], jobs.jobs.map(function (j) { return [j.server, nice(j.status), j.attempts, j.last_error ? nice(j.last_error) : '', j.status === 'queued' ? h.fmt(j.next_attempt_at) : '']; }), 'No deliveries yet.'));
        },
        releases: async function (box) { var d = await api('/releases'); status(box, d.installed, 'Installed release'); box.appendChild(el('p', '', d.latest_note)); box.appendChild(el('p', '', d.policy)); box.appendChild(el('p', 'hint', d.migrations));
          box.appendChild(el('h2', '', 'Update history')); box.appendChild(table('Update history', ['When', 'Release', 'Result'], d.history.map(function (r) { return [r.at, r.installed || '', r.ok ? 'OK' : 'FAILED / rolled back']; }), 'No updates recorded yet.')); },
        audit: async function (box) {
          var v = await api('/audit/verify');
          box.appendChild(tiles([['Integrity', v.ok ? 'Verified (' + v.rows + ' entries)' : 'BROKEN: ' + v.reason, v.ok ? 'good' : 'bad']]));
          box.appendChild(el('p', 'hint', 'Each entry contains the hash of the one before it. Editing or removing an entry breaks the chain and is detected here. The log holds who did what to which account, never message content, keys or passwords.'));
          var form = el('form', 'inline'); form.setAttribute('role', 'search');
          var act = el('select'); act.id = 'au-action'; act.setAttribute('aria-label', 'Action');
          var a0 = el('option', '', 'All actions'); a0.value = ''; act.appendChild(a0);
          ['admin_login', 'admin_login_failed', 'denied', 'account_suspend', 'account_unsuspend', 'account_delete', 'sessions_revoke', 'setting_change', 'role_grant', 'role_remove'].forEach(function (k) { var o = el('option', '', nice(k)); o.value = k; act.appendChild(o); });
          var tg = el('input'); tg.type = 'search'; tg.placeholder = 'Target username'; tg.setAttribute('aria-label', 'Target username'); tg.maxLength = 64; form.appendChild(act); form.appendChild(tg); form.appendChild(el('button', 'button small', 'Filter')); box.appendChild(form);
          var list = el('div'); box.appendChild(list); var pager = el('p', 'pager'); box.appendChild(pager); var offset = 0, PAGE = 25;
          async function load() {
            clear(list); list.appendChild(skeleton());
            try {
              var d = await api('/audit?limit=' + PAGE + '&offset=' + offset + '&action=' + encodeURIComponent(act.value) + '&target=' + encodeURIComponent(tg.value.trim())); clear(list); clear(pager);
              list.appendChild(table('Audit log', ['#', 'When', 'Actor', 'Role', 'Action', 'Target', 'Result', 'Note'], d.items.map(function (e) { return [e.seq, h.fmt(e.at), e.actor, e.role, nice(e.action), e.target, e.result, e.meta]; }), 'No entries for this filter.'));
              if (offset > 0) { pager.appendChild(button('Newer', '', function () { offset = Math.max(0, offset - PAGE); return load(); })); }
              if (d.has_more) { pager.appendChild(button('Older', '', function () { offset += PAGE; return load(); })); }
            } catch (e) { clear(list); list.appendChild(state('error', 'Could not load the audit log: ' + e.message)); }
          }
          form.addEventListener('submit', h.guard(function () { offset = 0; return load(); })); await load();
        },
        admins: async function (box) {
          var d = await api('/admins');
          box.appendChild(el('p', 'hint', 'Roles are granted only from the server command line (python -m scripts.admin promote NAME ROLE). This page can only remove an administrator.'));
          box.appendChild(table('Administrators', ['Username', 'Role', 'Last sign-in', ''], d.items.map(function (a) {
            var cell = el('span');
            if (a.username !== me.username) { var b = button('Remove role', 'danger', async function () {
              var ok = await confirmDialog('Remove ' + a.username + ' as administrator?', 'The account stays; it loses all administrator access.', a.username, 'Remove role', true);
              if (!ok) { return; }
              await post('/admins/' + encodeURIComponent(a.username) + '/remove', { password: ok.password }); say('Administrator role removed.'); show('admins'); }); b.setAttribute('aria-label', 'Remove role from ' + a.username); cell.appendChild(b); }
            return [a.username, ROLE_NAMES[a.role] || a.role, a.last_login_at ? h.fmt(a.last_login_at) : 'never', cell];
          }), 'No administrators.'));
        }
      };
      function status(box, st, label) {
        box.appendChild(tiles(st ? [[label, st.ok ? 'OK' : 'FAILED', st.ok ? 'good' : 'bad'], ['Recorded', st.at || st.installed || '-'], ['Size', st.bytes != null ? mb(st.bytes) : '-'],
          ['Restore verified', st.restore_verified_at || 'never recorded', st.restore_verified_at ? 'good' : 'warn']] : [[label, 'None recorded by the host scripts yet', 'warn']]));
      }

      async function show(id) {
        current = id;
        Array.prototype.forEach.call(tabs.children, function (b) { var on = b.dataset.id === id; b.setAttribute('aria-selected', on ? 'true' : 'false'); b.tabIndex = on ? 0 : -1; });
        clear(panel); panel.appendChild(skeleton());
        var box = el('div');
        try { await RENDER[id](box); clear(panel); panel.appendChild(box); }
        catch (e) { clear(panel); panel.appendChild(state('error', 'Could not load this section: ' + e.message)); panel.appendChild(button('Try again', '', function () { return show(id); })); }
      }
      var allowed = SECTIONS.filter(function (x) { return perms.indexOf(x[2]) >= 0; });
      allowed.forEach(function (x) {
        var b = el('button', 'tab', x[1]); b.type = 'button'; b.setAttribute('role', 'tab'); b.dataset.id = x[0]; b.id = 'admintab-' + x[0];
        b.addEventListener('click', h.guard(function () { return show(x[0]); }));
        b.addEventListener('keydown', function (ev) {
          var i = allowed.findIndex(function (y) { return y[0] === x[0]; }), n = ev.key === 'ArrowRight' ? i + 1 : ev.key === 'ArrowLeft' ? i - 1 : null;
          if (n === null) { return; } ev.preventDefault(); var t = tabs.children[(n + allowed.length) % allowed.length]; t.focus(); t.click();
        });
        tabs.appendChild(b);
      });
      await show(allowed[0][0]);
      return { node: node, title: 'Administration' };
    }

    return [{ re: /^\/admin$/, view: viewAdmin, auth: true }];
  } };
})();
