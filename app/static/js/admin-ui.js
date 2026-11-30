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
    // [section, [label, getter(d) -> text, optional tone getter]]
    var TILES = [
      ['Health', [
        ['Database', function (d) { return d.health.database === 'ok' ? 'OK (' + d.health.database_latency_ms + ' ms)' : 'Problem'; }, function (d) { return d.health.database === 'ok' ? 'good' : 'bad'; }],
        ['Uptime', function (d) { return dur(d.health.uptime_seconds); }],
        ['Shutting down', function (d) { return d.health.shutting_down ? 'Yes' : 'No'; }, function (d) { return d.health.shutting_down ? 'bad' : 'good'; }],
        ['Registration', function (d) { return d.service.registration_open ? 'Open' : 'Closed'; }],
        ['Environment', function (d) { return d.service.environment; }, function (d) { return d.service.environment === 'production' ? 'good' : 'warn'; }]]],
      ['Accounts and content (counts only)', [
        ['Accounts', function (d) { return num(d.counts.accounts); }], ['Suspended', function (d) { return num(d.counts.suspended_accounts); }],
        ['Signed in now', function (d) { return num(d.counts.active_sessions); }], ['Chats', function (d) { return num(d.counts.chats); }],
        ['Chat messages', function (d) { return num(d.counts.chat_messages); }], ['Mail messages', function (d) { return num(d.counts.mail_messages); }],
        ['Stored (encrypted)', function (d) { return mb(d.counts.stored_bytes); }]]],
      ['Server resources', [
        ['Memory used by app', function (d) { return d.resources.process_max_rss_mb + ' MB'; }],
        ['Host memory free', function (d) { return Math.round(d.resources.host_memory_available_mb) + ' of ' + Math.round(d.resources.host_memory_total_mb) + ' MB'; }],
        ['Load (1/5/15 min)', function (d) { return d.resources.load_average.join(' / '); }],
        ['Disk free', function (d) { return d.resources.disk_free_gb + ' of ' + d.resources.disk_total_gb + ' GB'; }, function (d) { return d.resources.disk_free_gb < 2 ? 'bad' : d.resources.disk_free_gb < 10 ? 'warn' : 'good'; }],
        ['Database size', function (d) { return mb(d.resources.database_bytes); }], ['Open live connections', function (d) { return num(d.resources.open_long_polls); }],
        ['DB connections in use', function (d) { return d.resources.db_pool.checked_out + ' of ' + d.resources.db_pool.size; }]]],
      ['Traffic since start', [
        ['Requests', function (d) { return num(d.traffic.requests_since_start); }], ['Successful', function (d) { return num(d.traffic.responses['2xx']); }],
        ['Client errors', function (d) { return num(d.traffic.responses['4xx']); }], ['Server errors', function (d) { return num(d.traffic.responses['5xx']); }, function (d) { return d.traffic.responses['5xx'] ? 'warn' : 'good'; }],
        ['Rate limited', function (d) { return num(d.traffic.rate_limited_429); }], ['In flight', function (d) { return num(d.traffic.in_flight); }],
        ['Response time p50 / p95', function (d) { return d.traffic.latency_ms_p50 + ' / ' + d.traffic.latency_ms_p95 + ' ms'; }]]],
      ['Backups and updates', [
        ['Last backup', function (d) { return d.backups ? (d.backups.ok ? 'OK, ' + d.backups.at + ' (' + mb(d.backups.bytes) + ', encrypted)' : 'FAILED, ' + d.backups.at) : 'None recorded'; }, function (d) { return d.backups ? (d.backups.ok ? 'good' : 'bad') : 'warn'; }],
        ['Restore tested', function (d) { return d.backups && d.backups.restore_verified_at ? d.backups.restore_verified_at : 'Never recorded'; }, function (d) { return d.backups && d.backups.restore_verified_at ? 'good' : 'warn'; }],
        ['Installed release', function (d) { return d.release ? d.release.installed + (d.release.ok ? '' : ' (last update failed)') : 'None recorded'; }, function (d) { return d.release && !d.release.ok ? 'bad' : ''; }]]]
    ];

    async function viewAdmin() {
      var node = clone('v-admin'), offset = 0, query = '', open = true;
      var ov = role(node, 'overview'), users = role(node, 'users'), more = role(node, 'more'), reg = role(node, 'regtoggle');

      async function loadOverview() {
        var d = await M.request('GET', '/api/admin/overview');
        clear(ov);
        TILES.forEach(function (sec) {
          ov.appendChild(el('h3', 'tiles-title', sec[0]));
          var grid = el('div', 'tiles');
          sec[1].forEach(function (t) {
            var tone = t[2] ? t[2](d) : '', tile = el('div', 'tile' + (tone ? ' tile-' + tone : ''));
            tile.appendChild(el('span', 'tile-label', t[0]));
            var v = '-'; try { v = t[1](d); } catch (e) { /* field absent on this server version */ }
            tile.appendChild(el('strong', 'tile-value', (tone === 'bad' ? '\u2716 ' : tone === 'warn' ? '\u26a0 ' : tone === 'good' ? '\u2714 ' : '') + v));
            grid.appendChild(tile);
          });
          ov.appendChild(grid);
        });
        open = !!d.service.registration_open;
        reg.textContent = open ? 'Close registration' : 'Open registration';
      }
      async function loadEvents() {
        var d = await M.request('GET', '/api/admin/events'), ul = role(node, 'events');
        clear(ul);
        if (!d.items.length) { ul.appendChild(el('li', '', 'Nothing recorded.')); }
        d.items.forEach(function (e) { ul.appendChild(el('li', '', h.fmt(e.at) + ' - ' + e.kind.replace(/_/g, ' ') + (e.detail ? ' (' + e.detail + ')' : ''))); });
      }
      function row(u) {
        var li = el('li', 'admin-user');
        li.appendChild(el('span', '', u.username + (u.admin ? ' (operator)' : '') + (u.suspended ? ' - suspended' : '')));
        if (!u.admin) {
          var b = el('button', 'button small', u.suspended ? 'Restore' : 'Suspend'); b.type = 'button';
          b.addEventListener('click', h.guard(async function () {
            await M.request('POST', '/api/admin/users/' + encodeURIComponent(u.username) + (u.suspended ? '/unsuspend' : '/suspend'));
            u.suspended = !u.suspended; var n = row(u); li.replaceWith(n);
            say(u.suspended ? 'Account suspended. Its sessions were ended.' : 'Account restored.'); loadEvents();
          }));
          li.appendChild(b);
        }
        return li;
      }
      async function loadUsers(reset) {
        if (reset) { offset = 0; clear(users); }
        var d = await M.request('GET', '/api/admin/users?limit=50&offset=' + offset + '&q=' + encodeURIComponent(query));
        d.items.forEach(function (u) { users.appendChild(row(u)); });
        offset += d.items.length; more.hidden = !d.has_more;
      }

      role(node, 'reload').addEventListener('click', h.guard(async function () { await loadOverview(); await loadEvents(); }));
      reg.addEventListener('click', h.guard(async function () {
        await M.request('PUT', '/api/admin/settings/registration', { open: !open });
        await loadOverview(); await loadEvents();
        say(open ? 'Registration is open.' : 'Registration is closed.');
      }));
      role(node, 'userform').addEventListener('submit', h.guard(async function () { query = node.querySelector('#admin-q').value.trim(); await loadUsers(true); }));
      more.addEventListener('click', h.guard(function () { return loadUsers(false); }));
      await Promise.all([loadOverview(), loadEvents(), loadUsers(true)]);
      return { node: node, title: 'Operator' };
    }

    return [{ re: /^\/admin$/, view: viewAdmin, auth: true }];
  } };
})();
