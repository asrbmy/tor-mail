/*
 * Tor-Mail single-page UI: client-side routing and all views.
 * Why a single page: the unlocked private key lives in memory only, so navigating with full page loads
 * would force the passphrase to be typed again on every click. The server serves the same shell for every
 * UI path, so reloads and direct links work (a reload locks the key, by design).
 *
 * Safety rules for this file: untrusted text (usernames, subjects, bodies) is only ever assigned with
 * textContent / value, never innerHTML; markup comes from the <template> elements in views.html.
 */
(function () {
  'use strict';
  var C = window.TorMailCrypto, M = window.TorMail, T = window.TorChat;

  // ---- helpers ------------------------------------------------------------------------------------------
  function $(sel, root) { return (root || document).querySelector(sel); }
  function role(node, name) { return node.querySelector('[data-role="' + name + '"]'); }
  function clone(id) { return document.getElementById(id).content.firstElementChild.cloneNode(true); }
  function clear(n) { while (n.firstChild) { n.removeChild(n.firstChild); } }
  function say(msg, isErr) { var s = $('#status'); s.textContent = msg || ''; s.className = msg ? (isErr ? 'err' : 'ok') : ''; }
  function errText(e) { return e && e.message ? e.message : 'Something went wrong.'; }
  function fmt(ts) { try { return new Date(ts).toLocaleString(); } catch (e) { return ''; } }
  function fmtSize(n) { return n < 1024 ? n + ' B' : (n / 1024).toFixed(1) + ' KB'; }
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) { n.className = cls; } if (text) { n.textContent = text; } return n; }
  function link(href, text) { var a = el('a', '', text); a.href = href; a.setAttribute('data-link', ''); return a; }
  function download(name, text) {
    var url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    var a = document.createElement('a');
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  var app = { keyInfo: undefined, sessionChecked: false, flash: null, rid: 0, cleanup: null };

  function flash(msg, isErr) { app.flash = { msg: msg, err: !!isErr }; }

  // ---- session + chrome -----------------------------------------------------------------------------------
  async function refreshKeyInfo() {
    app.keyInfo = M.state.username ? await M.getMyKey() : null;
    updateChrome();
  }

  async function checkSession() {
    if (app.sessionChecked) { return; }
    app.sessionChecked = true;
    try { await M.session(); await refreshKeyInfo(); } catch (e) { /* not signed in */ }
  }

  function sessionExpired() {
    M.state.username = null; M.state.csrf = null; M.lock(); app.keyInfo = null;
    flash('Your session has ended. Please sign in again.', true);
    navigate('/login?next=' + encodeURIComponent(location.pathname + location.search), true);
  }

  function updateChrome() {
    var signedIn = !!M.state.username;
    Array.prototype.forEach.call(document.querySelectorAll('[data-auth]'), function (n) {
      n.hidden = n.getAttribute('data-auth') === 'in' ? !signedIn : signedIn;
    });
    document.body.classList.toggle('signed-in', signedIn);
    if (!signedIn) { document.body.classList.remove('nav-open'); }
    $('#nav-admin').hidden = !(signedIn && M.state.isAdmin);
    $('#who').textContent = signedIn ? '(' + M.state.username + ')' : '';
    var bar = $('#keybar'), st = $('#keystate');
    bar.hidden = !signedIn;
    if (signedIn && !app.chatOn) { app.chatOn = true; T.start(); }
    if (!signedIn && app.chatOn) { app.chatOn = false; T.stop(); }
    updateBadge();
    if (signedIn) { refreshSummary(); }
    if (!signedIn) { return; }
    clear(st);
    // These words describe the real state of your key in this browser. They are not a claim about the connection.
    if (!app.keyInfo) {
      st.appendChild(document.createTextNode('Encryption key: not set up. '));
      st.appendChild(link('/keys', 'Create your key'));
    } else if (M.state.unlocked.length) {
      st.appendChild(document.createTextNode('Encryption key: unlocked in this browser.'));
    } else {
      st.appendChild(document.createTextNode('Encryption key: locked. '));
      if (M.localKeys(M.state.username).length) { st.appendChild(link('/keys', 'Unlock')); } else { st.appendChild(link('/keys', 'Import your key')); }
    }
  }
  M.onChange(updateChrome);
  function updateBadge() {
    var b = $('#chat-badge'), n = M.state.username ? T.unreadTotal() : 0;
    if (!b) { return; }
    b.hidden = !n; b.textContent = n > 99 ? '99+' : String(n);
    b.setAttribute('aria-label', n + ' chats with unread messages');
  }
  T.onChange(function (type) { if (type === 'signedout') { sessionExpired(); } else if (type === 'chats') { updateBadge(); } });

  // Sidebar: drawer on small screens, collapsible on large ones (the collapsed state is remembered in this browser only).
  function setupShell() {
    var body = document.body, menu = $('#menu-btn'), scrim = $('#scrim'), col = $('#collapse'), KEY = 'tormail:nav-collapsed';
    function drawer(open) {
      body.classList.toggle('nav-open', open); menu.setAttribute('aria-expanded', String(open)); scrim.hidden = !open;
    }
    function collapsed(on) {
      body.classList.toggle('nav-collapsed', on); col.setAttribute('aria-pressed', String(on));
      col.setAttribute('aria-label', on ? 'Expand sidebar' : 'Collapse sidebar');
      try { localStorage.setItem(KEY, on ? '1' : '0'); } catch (e) { /* storage unavailable */ }
    }
    var saved = null; try { saved = localStorage.getItem(KEY); } catch (e) { saved = null; }
    if (saved === '1') { collapsed(true); }
    menu.addEventListener('click', function () { drawer(!body.classList.contains('nav-open')); });
    scrim.addEventListener('click', function () { drawer(false); });
    col.addEventListener('click', function () { collapsed(!body.classList.contains('nav-collapsed')); });
    document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && body.classList.contains('nav-open')) { drawer(false); menu.focus(); } });
    $('#nav').addEventListener('click', function (ev) { if (ev.target.closest && ev.target.closest('a')) { drawer(false); } });
  }

  // Unread count for the sidebar (a number only; the server never sees mail text).
  function refreshSummary() {
    if (!M.state.username) { return Promise.resolve(); }
    return M.request('GET', '/api/summary').then(function (d) {
      var b = $('#inbox-badge'); if (!b) { return; }
      b.hidden = !d.inbox_unread; b.textContent = d.inbox_unread > 99 ? '99+' : String(d.inbox_unread);
      b.setAttribute('aria-label', d.inbox_unread + ' unread messages');
    }).catch(function () { /* the badge is a convenience */ });
  }

  function onError(e) {
    if (e && e.status === 401) { sessionExpired(); return; }
    say(errText(e), true);
  }
  // wraps an event handler: prevents default, catches errors, shows them in the status line
  function guard(fn) {
    return function (ev) {
      if (ev && ev.preventDefault) { ev.preventDefault(); }
      return Promise.resolve().then(function () { return fn(ev); }).catch(onError);
    };
  }

  // Unlock panel used by views that need the key. Shows nothing when already unlocked.
  function mountUnlock(container, onDone) {
    clear(container);
    if (M.state.unlocked.length) { return; }
    if (!M.localKeys(M.state.username).length) {
      var box = el('div', 'notice');
      box.appendChild(document.createTextNode('This browser does not hold your encryption key, so messages cannot be read or sent here. '));
      box.appendChild(link('/keys', app.keyInfo ? 'Import your key backup' : 'Create your key'));
      box.appendChild(document.createTextNode('.'));
      container.appendChild(box);
      return;
    }
    var form = clone('t-unlock');
    form.addEventListener('submit', guard(async function () {
      var input = $('#unlock-pass-inline', form);
      await M.unlockLocal(input.value);
      input.value = '';
      clear(container); say('Unlocked.');
      if (onDone) { await onDone(); }
    }));
    container.appendChild(form); addPasswordToggles(form.parentNode);
  }

  // ---- router -----------------------------------------------------------------------------------------------
  var routes = [
    { re: /^\/$/, view: viewWelcome, auth: null },
    { re: /^\/register$/, view: viewRegister, auth: false },
    { re: /^\/login$/, view: viewLogin, auth: false },
    { re: /^\/(inbox|starred|archive|important|spam|sent|trash)$/, view: viewMailbox, auth: true },
    { re: /^\/compose$/, view: viewCompose, auth: true },
    { re: /^\/drafts$/, view: viewDrafts, auth: true },
    { re: /^\/message\/(inbox|starred|archive|important|spam|sent|trash)\/([0-9a-f-]{36})$/, view: viewMessage, auth: true },
    { re: /^\/settings$/, view: viewSettings, auth: true },
    { re: /^\/keys$/, view: viewKeys, auth: true },
    { re: /^\/contacts$/, view: viewContacts, auth: true },
    { re: /^\/scheduled$/, view: viewScheduled, auth: true },
    { re: /^\/search$/, view: viewSearch, auth: true },
    { re: /^\/privacy$/, view: viewPrivacy, auth: null },
  ];

  var helpers = { $: $, role: role, clone: clone, clear: clear, el: el, say: say, fmt: fmt, fmtSize: fmtSize, guard: guard,
    mountUnlock: mountUnlock, navigate: function (p, r) { return navigate(p, r); }, onError: function (e) { return onError(e); } };
  routes = routes.concat(window.TorChatUI.install(helpers)).concat(window.TorAdminUI.install(helpers));

  function match(path) {
    for (var i = 0; i < routes.length; i++) {
      var m = path.match(routes[i].re);
      if (m) { return { route: routes[i], args: m.slice(1) }; }
    }
    return null;
  }

  function safeNext(n) {
    return typeof n === 'string' && n.charAt(0) === '/' && n.charAt(1) !== '/' && n.length < 300 && !!match(n.split('?')[0]) ? n : null;
  }

  async function navigate(url, replace) {
    history[replace ? 'replaceState' : 'pushState'](null, '', url);
    return render();
  }

  // Light/dark switch. Tor Browser reports a light colour scheme to every site (fingerprinting protection), so the
  // operating-system setting cannot be relied on. The choice is stored only in this browser.
  function setupTheme() {
    var btn = document.getElementById('theme-toggle'), root = document.documentElement, KEY = 'tormail:theme';
    if (!btn) { return; }
    function isDark() {
      var t = root.getAttribute('data-theme');
      if (t) { return t === 'dark'; }
      return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    }
    function paint() { btn.setAttribute('aria-pressed', String(isDark())); }
    var saved = null;
    try { saved = localStorage.getItem(KEY); } catch (e) { saved = null; }
    if (saved === 'dark' || saved === 'light') { root.setAttribute('data-theme', saved); }
    paint();
    window.TorTheme = {
      mode: function () { var t = root.getAttribute('data-theme'); return t === 'dark' || t === 'light' ? t : 'system'; },
      set: function (m) {
        if (m === 'system') { root.removeAttribute('data-theme'); try { localStorage.removeItem(KEY); } catch (e) { /* storage unavailable */ } }
        else { root.setAttribute('data-theme', m); try { localStorage.setItem(KEY, m); } catch (e) { /* storage unavailable */ } }
        paint();
      }
    };
    btn.addEventListener('click', function () {
      var next = isDark() ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem(KEY, next); } catch (e) { /* storage unavailable: the choice lasts until the page closes */ }
      paint();
    });
  }

  // Marks the nav link for the current page (screen readers and a visual highlight).
  function markCurrentNav() {
    Array.prototype.forEach.call(document.querySelectorAll('#nav a'), function (a) {
      var href = a.getAttribute('href'), here = href === location.pathname || location.pathname.indexOf('/message' + href + '/') === 0;
      if (here) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
  }

  // One "Show password" checkbox per form that has password fields. Typing a password blind on a phone is the
  // most common cause of failed sign-ups, and the field is never shown unless the person asks.
  var toggleSeq = 0;
  function addPasswordToggles(root) {
    Array.prototype.forEach.call(root.querySelectorAll('form'), function (form) {
      var fields = form.querySelectorAll('input[type=password]');
      if (!fields.length || form.querySelector('[data-role=showpw]')) { return; }
      var id = 'showpw-' + (++toggleSeq), label = document.createElement('label'), box = document.createElement('input');
      label.className = 'check'; label.setAttribute('for', id); label.setAttribute('data-role', 'showpw');
      box.type = 'checkbox'; box.id = id;
      label.appendChild(box); label.appendChild(document.createTextNode('Show password' + (fields.length > 1 ? 's' : '')));
      box.addEventListener('change', function () {
        Array.prototype.forEach.call(fields, function (f) { f.type = box.checked ? 'text' : 'password'; });
      });
      fields[fields.length - 1].insertAdjacentElement('afterend', label);
      // keep hints that belong to the last field above the toggle
      var next = label.nextElementSibling;
      while (next && next.classList.contains('hint')) { var h = next; next = next.nextElementSibling; label.insertAdjacentElement('beforebegin', h); }
    });
  }

  async function render() {
    var id = ++app.rid;
    if (app.cleanup) { try { app.cleanup(); } catch (e) { /* ignore */ } app.cleanup = null; }
    await checkSession();
    if (id !== app.rid) { return; }
    var found = match(location.pathname);
    var view;
    if (!found) {
      view = { node: clone('v-404'), title: 'Page not found' };
    } else if (found.route.auth === true && !M.state.username) {
      return navigate('/login?next=' + encodeURIComponent(location.pathname + location.search), true);
    } else if (found.route.auth === false && M.state.username) {
      return navigate('/inbox', true);
    } else {
      try { view = await found.route.view(found.args); } catch (e) {
        if (e && e.status === 401) { return sessionExpired(); }
        view = { node: el('p', 'notice warn', 'This page could not be loaded: ' + errText(e)), title: 'Error' };
      }
    }
    if (id !== app.rid) { return; }
    var root = $('#view');
    clear(root); root.appendChild(view.node);
    app.cleanup = view.cleanup || null;
    document.title = view.title + ' - Tor-Mail';
    if (app.flash) { say(app.flash.msg, app.flash.err); app.flash = null; } else { say(''); }
    updateChrome();
    addPasswordToggles(root);
    markCurrentNav();
    var h1 = $('h1', root);
    if (h1) { h1.focus(); }
    window.scrollTo(0, 0);
    if (view.after) { view.after(); }
  }

  document.addEventListener('click', function (ev) {
    var a = ev.target.closest && ev.target.closest('a[data-link]');
    if (!a || ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) { return; }
    ev.preventDefault();
    navigate(a.getAttribute('href'));
  });
  window.addEventListener('popstate', render);
  $('#logout').addEventListener('click', guard(async function () {
    try { await M.logout(); } catch (e) { /* already signed out */ }
    app.keyInfo = null; flash('You have been signed out.'); await navigate('/');
  }));

  // ---- welcome / privacy ----------------------------------------------------------------------------------------
  function viewWelcome() {
    var node = clone('v-welcome');
    role(node, 'example').textContent = 'username@' + location.hostname;
    return { node: node, title: 'Welcome' };
  }
  function viewPrivacy() { return { node: clone('v-privacy'), title: 'Privacy policy' }; }

  // ---- register / login --------------------------------------------------------------------------------------------
  function viewRegister() {
    var node = clone('v-register'), form = role(node, 'form');
    form.addEventListener('submit', guard(async function () {
      var u = $('#reg-user', node).value.trim(), p = $('#reg-pass', node).value, p2 = $('#reg-pass2', node).value;
      if (p !== p2) { throw new Error('The passwords do not match.'); }
      if (p.length < 12) { throw new Error('Use a password of at least 12 characters.'); }
      var btn = role(node, 'submit'), work = role(node, 'work');
      btn.disabled = true; work.hidden = false; say('');
      try {
        await M.register(u, p);
      } finally { btn.disabled = false; work.hidden = true; }
      await refreshKeyInfo();
      flash('Account created. Next step: create your encryption key.');
      await navigate('/keys');
    }));
    return { node: node, title: 'Create an account' };
  }

  function viewLogin() {
    var node = clone('v-login'), form = role(node, 'form');
    form.addEventListener('submit', guard(async function () {
      var codeBox = role(node, 'mfa'), code = $('#login-code', node);
      try {
        await M.login($('#login-user', node).value.trim(), $('#login-pass', node).value, codeBox.hidden ? '' : code.value.trim());
      } catch (e) {
        if (e && e.message === 'mfa_required') {          // only said after the password was right
          codeBox.hidden = false; code.required = true; code.focus();
          throw new Error('Enter the 6-digit code from your authenticator app.');
        }
        if (e && e.status === 401) { throw new Error(e.message); }       // a failed sign-in is not an expired session: stay on this page and keep what was typed
        throw e;
      }
      await refreshKeyInfo();
      var next = safeNext(new URLSearchParams(location.search).get('next'));
      if (!app.keyInfo) { flash('You have not created an encryption key yet.'); return navigate('/keys'); }
      return navigate(next || '/inbox');
    }));
    return { node: node, title: 'Sign in' };
  }

  // ---- mailbox ---------------------------------------------------------------------------------------------------------
  var MAIL_VIEWS = ['inbox', 'archive', 'starred', 'important', 'spam'];
  function isMail(f) { return MAIL_VIEWS.indexOf(f) !== -1; }
  var EMPTY = { inbox: 'Your inbox is empty.', starred: 'No starred messages. Use the star on a message to keep it here.', archive: 'Nothing archived. Archive messages you want out of the inbox but not deleted.', sent: 'You have not sent anything yet.', trash: 'Trash is empty.', important: 'Nothing marked important. Mark messages you want to find quickly.', spam: 'No spam. Messages you mark as spam are kept here and do not count as unread.' };
  var FOLDER_TITLE = { inbox: 'Inbox', starred: 'Starred', archive: 'Archive', sent: 'Sent', trash: 'Trash', important: 'Important', spam: 'Spam' };

  function viewMailbox(args) {
    var folder = args[0], node = clone('v-mailbox');
    role(node, 'title').textContent = FOLDER_TITLE[folder];
    var listEl = role(node, 'list'), countEl = role(node, 'count'), emptyEl = role(node, 'empty'), moreBtn = role(node, 'more');
    var items = [], nodes = {}, cursor = null, loaded = false, query = '', unread = null, dead = false, decrypting = false, lab = { labels: [], assign: {} }, labelPick = '', labelsTried = false, grouped = false;

    function matches(it, q) {
      var v = it.view, raw = it.raw;
      var hay = [(lab.assign[raw.id] || []).join(' '), raw.sender || '', (raw.recipients || []).join(' '), v ? v.subject + ' ' + v.body + ' ' + v.to.join(' ') : ''].join('\n').toLowerCase();
      return hay.indexOf(q) !== -1;
    }

    function fill(li, it) {
      var raw = it.raw, v = it.view;
      var subject = v ? (v.subject || '(no subject)') : it.error ? '(cannot decrypt)' : M.state.unlocked.length ? '(decrypting...)' : '(locked: unlock to read)';
      var a = role(li, 'subject').parentNode;
      role(li, 'subject').textContent = subject;
      a.setAttribute('href', '/message/' + folder + '/' + raw.id);
      var who = folder === 'sent' ? 'To ' + ((v ? v.to : raw.recipients).join(', ') || '(no recipients left)')
        : 'From ' + (raw.sender || '(deleted account)');
      var when = fmt(raw.delivered_at || raw.created_at);
      role(li, 'meta').textContent = who + ' · ' + when + ' · ' + fmtSize(raw.size_bytes);
      var mailFolder = isMail(folder);
      var isUnread = mailFolder && !raw.is_read;
      li.classList.toggle('is-unread', isUnread); li.classList.toggle('is-read', mailFolder && !isUnread);
      role(li, 'unread').hidden = !isUnread;
      var star = li.querySelector('[data-act=star]');
      star.hidden = !mailFolder; star.setAttribute('aria-pressed', String(!!raw.starred)); star.setAttribute('aria-label', raw.starred ? 'Unstar' : 'Star');
      var rt = li.querySelector('[data-act=readtoggle]'); rt.hidden = !mailFolder; rt.textContent = raw.is_read ? 'Mark unread' : 'Mark read';
      var ar = li.querySelector('[data-act=archive]'); ar.hidden = !mailFolder || folder === 'spam'; ar.textContent = raw.archived ? 'Move to inbox' : 'Archive';
      var im = li.querySelector('[data-act=important]'); im.hidden = !mailFolder || folder === 'spam'; im.textContent = raw.important ? 'Not important' : 'Mark important';
      var chips = role(li, 'labels'), mine = isMail(folder) ? (lab.assign[raw.id] || []) : [];
      chips.hidden = !mine.length;
      if (chips.getAttribute('data-sig') !== mine.join('\u0001')) {
        chips.setAttribute('data-sig', mine.join('\u0001')); chips.textContent = '';
        mine.forEach(function (l) { var b = document.createElement('span'); b.className = 'badge'; b.textContent = l; chips.appendChild(b); });
      }
      var sp = li.querySelector('[data-act=spam]'); sp.hidden = !mailFolder; sp.textContent = raw.spam ? 'Not spam' : 'Mark as spam';
    }

    function refresh() {
      var q = query.trim().toLowerCase(), shown = 0, okFlags = [], newest = {}, size = {};
      items.forEach(function (it) {
        var ok = (!q || matches(it, q)) && !(onlyUnread && it.raw.is_read) && (!labelPick || (lab.assign[it.raw.id] || []).indexOf(labelPick) !== -1);
        okFlags.push(ok);
        var t = grouped && ok && it.view && it.view.thread;
        if (t) {
          size[t] = (size[t] || 0) + 1;
          var when = Date.parse(it.raw.delivered_at || it.raw.created_at) || 0;
          if (!newest[t] || when > newest[t].when) { newest[t] = { when: when, id: it.raw.id }; }
        }
      });
      items.forEach(function (it, i) {
        var li = nodes[it.raw.id];
        if (!li) { return; }
        fill(li, it);
        var t = grouped && it.view && it.view.thread, ok = okFlags[i] && !(t && newest[t] && newest[t].id !== it.raw.id);
        var tc = role(li, 'threadcount'), n = t && ok ? size[t] : 0;
        tc.hidden = n < 2; tc.textContent = n >= 2 ? n + ' in conversation' : '';
        li.hidden = !ok;
        if (ok) { shown++; }
      });
      var extra = unread !== null ? ' (' + unread + ' unread)' : '';
      countEl.textContent = loaded ? (q ? shown + ' of ' + items.length + ' loaded messages match' : items.length + ' message' + (items.length === 1 ? '' : 's') + ' loaded' + extra) : 'Loading...';
      moreBtn.hidden = !cursor;
      emptyEl.textContent = !loaded ? '' : (q || onlyUnread || labelPick) && items.length ? 'No messages match.' : EMPTY[folder];
      emptyEl.hidden = !(loaded && (items.length === 0 || shown === 0));
      if (typeof syncBulk === 'function') { syncBulk(); }
    }

    var MAIL = isMail(folder);
    var selected = {}, onlyUnread = false;
    var bulk = role(node, 'bulkbar'), selAll = role(node, 'selall'), selCount = role(node, 'selcount');

    function belongs(raw) {
      if (folder === 'spam') { return raw.spam; }
      if (!isMail(folder)) { return true; }
      if (raw.spam) { return false; }
      return folder === 'archive' ? raw.archived : folder === 'starred' ? raw.starred : folder === 'important' ? raw.important : !raw.archived;
    }
    function drop(it) { var i = items.indexOf(it); if (i >= 0) { items.splice(i, 1); } var li = nodes[it.raw.id]; if (li && li.parentNode) { li.parentNode.removeChild(li); } delete nodes[it.raw.id]; delete selected[it.raw.id]; }
    function selectedItems() { return items.filter(function (it) { return selected[it.raw.id]; }); }
    function syncBulk() {
      var n = selectedItems().length;
      bulk.hidden = !loaded || items.length === 0;
      selCount.textContent = n ? n + ' selected' : '';
      selAll.checked = n > 0 && n === items.filter(function (it) { return !nodes[it.raw.id].hidden; }).length;
      var inTrash = folder === 'trash', inSent = folder === 'sent';
      Array.prototype.forEach.call(bulk.querySelectorAll('[data-bulk]'), function (b) {
        var k = b.getAttribute('data-bulk');
        b.disabled = !n;
        b.hidden = (inSent && k !== 'delete') || (inTrash && k !== 'restore' && k !== 'delete') || (MAIL && k === 'restore') || (k === 'unarchive' && folder === 'inbox') || (k === 'archive' && folder === 'archive') || (folder === 'spam' && ['archive', 'unarchive', 'important', 'unimportant', 'spam'].indexOf(k) !== -1) || (k === 'notspam' && folder !== 'spam');
        if (k === 'delete') { b.textContent = inTrash ? 'Delete permanently' : MAIL ? 'Move to Trash' : 'Delete'; }
      });
    }

    // One place applies a change to the server and the list, for a single message or a whole selection.
    async function apply(kind, targets) {
      var done = 0, failed = 0;
      for (var i = 0; i < targets.length; i++) {
        var it = targets[i], raw = it.raw, id = raw.id;
        try {
          if (kind === 'read' || kind === 'unread') { await M.request('POST', '/api/mailbox/inbox/' + id + '/read', { is_read: kind === 'read' }); raw.is_read = kind === 'read'; }
          else if (kind === 'star' || kind === 'unstar') { await M.request('POST', '/api/mailbox/inbox/' + id + '/flags', { starred: kind === 'star' }); raw.starred = kind === 'star'; }
          else if (kind === 'archive' || kind === 'unarchive') { await M.request('POST', '/api/mailbox/inbox/' + id + '/flags', { archived: kind === 'archive' }); raw.archived = kind === 'archive'; }
          else if (kind === 'important' || kind === 'unimportant') { await M.request('POST', '/api/mailbox/inbox/' + id + '/flags', { important: kind === 'important' }); raw.important = kind === 'important'; }
          else if (kind === 'spam' || kind === 'notspam') { await M.request('POST', '/api/mailbox/inbox/' + id + '/flags', { spam: kind === 'spam' }); raw.spam = kind === 'spam'; if (kind === 'spam') { raw.archived = false; } }
          else if (kind === 'restore') { await M.request('POST', '/api/mailbox/trash/' + id + '/restore'); drop(it); }
          else if (kind === 'delete') { await M.del(folder, id); drop(it); }
          if (MAIL && !belongs(raw) && nodes[id]) { drop(it); }
          done++;
        } catch (e) { if (e && e.status === 401) { throw e; } failed++; }
      }
      refresh(); syncBulk(); refreshSummary();
      var word = { read: 'marked read', unread: 'marked unread', star: 'starred', unstar: 'unstarred', archive: 'archived', unarchive: 'moved to the inbox', important: 'marked important', unimportant: 'no longer marked important', spam: 'moved to Spam', notspam: 'moved back to the inbox', restore: 'restored to the inbox', delete: folder === 'trash' ? 'deleted permanently' : 'deleted' };
      if (kind === 'delete' && MAIL) { word.delete = 'moved to Trash (deleted permanently after the retention period)'; }
      say((done ? done + ' message' + (done === 1 ? '' : 's') + ' ' + word[kind] + '.' : '') + (failed ? ' ' + failed + ' could not be changed; try again.' : ''), !!failed);
    }

    function addItem(raw) {
      var it = { raw: raw, view: null, error: false }, li = clone('t-msgitem');
      items.push(it); nodes[raw.id] = li; listEl.appendChild(li);
      var sel = role(li, 'sel');
      sel.addEventListener('change', function () { if (sel.checked) { selected[raw.id] = true; } else { delete selected[raw.id]; } li.classList.toggle('is-selected', sel.checked); syncBulk(); });
      var del = li.querySelector('[data-act="delete"]'), res = li.querySelector('[data-act="restore"]');
      del.textContent = folder === 'trash' ? 'Delete permanently' : (MAIL ? 'Move to Trash' : 'Delete');
      res.hidden = folder !== 'trash';
      li.querySelector('[data-act=star]').addEventListener('click', guard(function () { return apply(raw.starred ? 'unstar' : 'star', [it]); }));
      li.querySelector('[data-act=readtoggle]').addEventListener('click', guard(function () { return apply(raw.is_read ? 'unread' : 'read', [it]); }));
      li.querySelector('[data-act=important]').addEventListener('click', guard(function () { return apply(raw.important ? 'unimportant' : 'important', [it]); }));
      li.querySelector('[data-act=spam]').addEventListener('click', guard(function () { return apply(raw.spam ? 'notspam' : 'spam', [it]); }));
      li.querySelector('[data-act=archive]').addEventListener('click', guard(function () { return apply(raw.archived ? 'unarchive' : 'archive', [it]); }));
      del.addEventListener('click', guard(async function () {
        if (!MAIL && !window.confirm('Delete this message permanently? This cannot be undone.')) { return; }
        await apply('delete', [it]);
      }));
      res.addEventListener('click', guard(function () { return apply('restore', [it]); }));
    }

    selAll.addEventListener('change', function () {
      items.forEach(function (it) { var li = nodes[it.raw.id]; if (li.hidden) { return; } role(li, 'sel').checked = selAll.checked; li.classList.toggle('is-selected', selAll.checked); if (selAll.checked) { selected[it.raw.id] = true; } else { delete selected[it.raw.id]; } });
      syncBulk();
    });
    Array.prototype.forEach.call(bulk.querySelectorAll('[data-bulk]'), function (b) {
      b.addEventListener('click', guard(async function () {
        var targets = selectedItems(), kind = b.getAttribute('data-bulk');
        if (!targets.length) { return; }
        if (kind === 'label' || kind === 'unlabel') { await applyLabel(kind, targets); return; }
        if (kind === 'delete' && !MAIL && !window.confirm('Delete ' + targets.length + ' message' + (targets.length === 1 ? '' : 's') + ' permanently? This cannot be undone.')) { return; }
        await apply(kind, targets);
      }));
    });
    role(node, 'unreadwrap').hidden = !MAIL;
    role(node, 'group').addEventListener('change', function (ev) { grouped = ev.target.checked; role(node, 'grouphint').hidden = !grouped; refresh(); });
    role(node, 'unreadonly').addEventListener('change', function (ev) { onlyUnread = ev.target.checked; refresh(); });

    var labelWrap = role(node, 'labelfilterwrap'), labelSel = role(node, 'labelfilter'), labelBox = role(node, 'labelbox'), labelName = role(node, 'labelname'), labelList = role(node, 'labellist'), delLabel = role(node, 'dellabel');
    function syncLabelUi() {
      if (!MAIL) { return; }
      labelWrap.hidden = !lab.labels.length; labelBox.hidden = folder === 'sent' || folder === 'trash';
      if (labelPick && lab.labels.indexOf(labelPick) === -1) { labelPick = ''; }
      labelSel.textContent = '';
      [''].concat(lab.labels).forEach(function (l) { var o = document.createElement('option'); o.value = l; o.textContent = l || 'All messages'; labelSel.appendChild(o); });
      labelSel.value = labelPick; delLabel.hidden = !labelPick;
      labelList.textContent = '';
      lab.labels.forEach(function (l) { var o = document.createElement('option'); o.value = l; labelList.appendChild(o); });
    }
    async function loadLabelDoc() {
      if (!MAIL) { return; }
      try { var d = await M.loadLabels(); lab = { labels: d.labels, assign: d.assign }; } catch (e) { /* keep the empty view; labels need the unlocked key */ }
      syncLabelUi(); refresh();
    }
    labelSel.addEventListener('change', function () { labelPick = labelSel.value; delLabel.hidden = !labelPick; refresh(); });
    delLabel.addEventListener('click', guard(async function () {
      if (!labelPick || !window.confirm('Delete the label "' + labelPick + '"? Messages stay where they are.')) { return; }
      var d = await M.deleteLabel(labelPick); lab = { labels: d.labels, assign: d.assign }; labelPick = ''; syncLabelUi(); refresh();
    }));
    async function applyLabel(kind, targets) {
      var d = await M.setLabel(targets.map(function (t) { return t.raw.id; }), labelName.value, kind === 'label');
      lab = { labels: d.labels, assign: d.assign }; syncLabelUi(); refresh();
      if (kind === 'label') { labelName.value = ''; }
    }

    async function decryptPending() {
      if (decrypting || !M.state.unlocked.length) { return; }
      decrypting = true;
      try {
        if (MAIL && !labelsTried) { labelsTried = true; await loadLabelDoc(); }
        for (var i = 0; i < items.length && !dead; i++) {
          var it = items[i];
          if (it.view || it.error) { continue; }
          try { it.view = await M.open(it.raw, folder); } catch (e) { it.error = true; }
          if (i % 5 === 4) { refresh(); }
        }
      } finally { decrypting = false; refresh(); }
    }

    async function load() {
      var page = await M.list(folder, cursor, 25);
      page.items.forEach(addItem);
      cursor = page.next_cursor; loaded = true;
      if (typeof page.unread === 'number') { unread = page.unread; }
      refresh();
      await decryptPending();
    }

    mountUnlock(role(node, 'unlock'), decryptPending);
    role(node, 'searchform').addEventListener('submit', function (ev) { ev.preventDefault(); });
    $('#search', node).addEventListener('input', function (ev) { query = ev.target.value; refresh(); });
    moreBtn.addEventListener('click', guard(load));
    load().catch(function (e) { if (!dead) { onError(e); } });
    return { node: node, title: FOLDER_TITLE[folder], cleanup: function () { dead = true; } };
  }

  // ---- compose -------------------------------------------------------------------------------------------------------------
  var NAME_RE = /^[a-z0-9][a-z0-9._-]{2,31}(@[a-z2-7]{56}\.onion)?$/;     // `name` or `name@server.onion` (the server also checks the onion checksum)

  function viewCompose() {
    var node = clone('v-compose'), form = role(node, 'form');
    var to = $('#compose-to', node), subj = $('#compose-subject', node), body = $('#compose-body', node);
    var params = new URLSearchParams(location.search);
    to.value = (params.get('to') || '').slice(0, 200); subj.value = (params.get('subject') || '').slice(0, 300);
    role(node, 'nokey').hidden = !!app.keyInfo;
    var changed = [];       // recipients whose key changed since you last wrote to them
    var draftId = (params.get('draft') || '').slice(0, 40) || null, saveBtn = role(node, 'save'), discardBtn = role(node, 'discard');
    discardBtn.hidden = !draftId;
    async function loadDraft() {
      if (!draftId || !M.state.unlocked.length) { return; }
      var d = await M.openDraft(await M.getDraft(draftId));
      to.value = d.to; subj.value = d.subject; body.value = d.body; threadId = d.thread || threadId; say('Draft loaded.');
    }
    var contactList = document.createElement('datalist'); contactList.id = 'contact-suggest'; node.appendChild(contactList); to.setAttribute('list', 'contact-suggest');
    function loadContacts() {       // suggestions come from your encrypted contacts, read only after the key is unlocked
      if (!M.state.unlocked.length) { return Promise.resolve(); }
      return M.loadDoc('contacts').then(function (d) {
        clear(contactList);
        ((d.data && d.data.list) || []).forEach(function (c) { var o = document.createElement('option'); o.value = c.address; o.label = c.name; contactList.appendChild(o); });
      }, function () { /* suggestions are optional */ });
    }
    loadContacts();
    var threadId = C.isThreadId(params.get('thread')) ? params.get('thread') : null;     // set when replying: keeps the conversation together
    mountUnlock(role(node, 'unlock'), function () { loadContacts(); return loadDraft(); });
    loadDraft().catch(onError);
    saveBtn.addEventListener('click', guard(async function () {
      if (!M.state.unlocked.length) { throw new Error('Unlock your key first (see the box above).'); }
      if (!to.value.trim() && !subj.value.trim() && !body.value.trim()) { throw new Error('There is nothing to save yet.'); }
      var r = await M.saveDraft(draftId, { to: to.value, subject: subj.value, body: body.value, thread: threadId });
      if (!draftId) { draftId = r.id; discardBtn.hidden = false; history.replaceState(null, '', '/compose?draft=' + encodeURIComponent(draftId)); }
      say('Draft saved (encrypted to your key).');
    }));
    discardBtn.addEventListener('click', guard(async function () {
      if (!draftId) { return; }
      await M.deleteDraft(draftId); draftId = null; discardBtn.hidden = true; to.value = ''; subj.value = ''; body.value = '';
      history.replaceState(null, '', '/compose'); say('Draft discarded.');
    }));
    var undoSel = role(node, 'undoseconds'), undoBar = role(node, 'undobar'), undoText = role(node, 'undotext'), undoBtn = role(node, 'undo'), whenIn = role(node, 'when');
    try { var savedUndo = window.localStorage.getItem('tm_undo_seconds'); undoSel.value = savedUndo !== null && /^(0|5|10|20|30)$/.test(savedUndo) ? savedUndo : '10'; } catch (e0) { undoSel.value = '10'; }
    undoSel.addEventListener('change', function () { try { window.localStorage.setItem('tm_undo_seconds', undoSel.value); } catch (e1) { /* a per-browser convenience only */ } });
    var undoTimer = null, undoCancel = null;
    // Holds the message in this tab for the undo window. Nothing has been encrypted or sent yet; closing the tab during the window discards it.
    function undoWindow(seconds) {
      return new Promise(function (resolve) {
        if (!seconds) { resolve(true); return; }
        var left = seconds;
        function tick() { undoText.textContent = 'Sending in ' + left + ' s. Closing this tab now would discard the message.'; }
        undoBar.hidden = false; tick(); form.querySelectorAll('input,textarea,select').forEach(function (x) { x.disabled = true; });
        function finish(go) {
          clearInterval(undoTimer); undoBar.hidden = true; undoCancel = null;
          form.querySelectorAll('input,textarea,select').forEach(function (x) { x.disabled = false; });
          resolve(go);
        }
        undoCancel = function () { finish(false); };
        undoTimer = setInterval(function () { left--; if (left <= 0) { finish(true); } else { tick(); } }, 1000);
      });
    }
    undoBtn.addEventListener('click', function () { if (undoCancel) { undoCancel(); say('Cancelled. Nothing was sent.'); } });

    function readRecipients() {
      var seen = {}, names = to.value.split(/[\s,;]+/).map(function (s) { return s.toLowerCase(); }).filter(function (s) {
        if (!s || seen[s]) { return false; } seen[s] = 1; return true;
      });
      if (!names.length) { throw new Error('Enter at least one recipient.'); }
      var bad = names.filter(function (n) { return !NAME_RE.test(n); });
      if (bad.length) { throw new Error('Not a valid username: ' + bad[0]); }
      if (!body.value.trim()) { throw new Error('The message is empty.'); }
      return names;
    }

    role(node, 'schedule').addEventListener('click', guard(async function () {
      if (!M.state.unlocked.length) { throw new Error('Unlock your key first (see the box above).'); }
      var names = readRecipients();
      if (!whenIn.value) { throw new Error('Choose when to send it.'); }
      var at = new Date(whenIn.value);           // the browser's local time
      if (isNaN(at.getTime()) || at.getTime() < Date.now() + 60000) { throw new Error('Choose a time at least a minute from now.'); }
      var accept = role(node, 'keychange-ok').checked ? changed.slice() : [];
      var res = await M.send(names, subj.value, body.value, { acceptKeyChange: accept, thread: threadId, scheduleAt: at });
      threadId = null; to.value = ''; subj.value = ''; body.value = ''; whenIn.value = '';
      if (draftId) { try { await M.deleteDraft(draftId); } catch (e2) { /* already gone */ } draftId = null; discardBtn.hidden = true; history.replaceState(null, '', '/compose'); }
      say('Scheduled for ' + fmt(Date.parse(res.deliver_at)) + '. It is encrypted already; you can cancel it on the Scheduled page until then.');
    }));

    form.addEventListener('submit', guard(async function () {
      if (!M.state.unlocked.length) { throw new Error('Unlock your key first (see the box above).'); }
      if (undoCancel) { return; }
      var names = readRecipients();
      if (whenIn.value) { throw new Error('You chose a time: use "Encrypt and schedule", or clear the time to send now.'); }
      var go = await undoWindow(parseInt(undoSel.value, 10) || 0);
      if (!go) { return; }
      var accept = role(node, 'keychange-ok').checked ? changed.slice() : [];
      var btn = role(node, 'send');
      btn.disabled = true; say('Encrypting and sending...');
      try {
        var res = await M.send(names, subj.value, body.value, { acceptKeyChange: accept, thread: threadId });
        threadId = null;
        to.value = ''; subj.value = ''; body.value = '';
        if (draftId) { try { await M.deleteDraft(draftId); } catch (e2) { /* the draft may already be gone */ } draftId = null; discardBtn.hidden = true; history.replaceState(null, '', '/compose'); }
        role(node, 'keychange').hidden = true; role(node, 'keychange-ok').checked = false; changed = [];
        say((res.delivered_to.length ? 'Delivered to ' + res.delivered_to.join(', ') + '. ' : '') + (res.queued_for ? 'Queued for ' + res.queued_for.join(', ') + ' on another server: it is sent in the background and may take a while. ' : '') + 'The subject and text were encrypted in your browser first.');
      } catch (e) {
        if (e && e.name === 'KeyChangedError') {
          changed.push(e.username);
          role(node, 'keychange-text').textContent = 'The encryption key for ' + e.username + ' has changed since you last wrote to them. ' +
            'Old fingerprint: ' + C.formatFingerprint(e.oldFingerprint) + '. New fingerprint: ' + C.formatFingerprint(e.newFingerprint) + '. ' +
            'This is normal if they created a new key, but it is also what a key substitution by the server would look like.';
          role(node, 'keychange').hidden = false;
          throw new Error('Review the key change below, then send again.');
        }
        throw e;
      } finally { btn.disabled = false; }
    }));
    return { node: node, title: 'New message' };
  }

  // ---- contacts (one encrypted document; see mail.js loadDoc/changeDoc) ---------------------------------------------------
  var CONTACT_MAX = 500;
  function viewContacts() {
    var node = clone('v-contacts'), listEl = role(node, 'list'), countEl = role(node, 'count');
    var form = role(node, 'form'), nameIn = role(node, 'name'), addrIn = role(node, 'address'), noteIn = role(node, 'note');
    var saveBtn = role(node, 'save'), cancelBtn = role(node, 'cancel'), contacts = [], editing = null;
    function normalize(a) { return String(a || '').trim().toLowerCase(); }
    function render() {
      clear(listEl);
      contacts.slice().sort(function (x, y) { return x.name.toLowerCase() < y.name.toLowerCase() ? -1 : 1; }).forEach(function (c) {
        var li = el('li', 'contact'), who = el('span', 'contact-name', c.name), addr = el('span', 'contact-addr', ' ' + c.address);
        var write = el('a', 'button secondary small', 'Write'); write.href = '/compose?to=' + encodeURIComponent(c.address); write.setAttribute('data-link', '');
        var edit = el('button', 'secondary small', 'Edit'); edit.type = 'button';
        var del = el('button', 'secondary small', 'Delete'); del.type = 'button';
        edit.addEventListener('click', function () { editing = c.address; nameIn.value = c.name; addrIn.value = c.address; noteIn.value = c.note || ''; saveBtn.textContent = 'Save changes'; cancelBtn.hidden = false; nameIn.focus(); });
        del.addEventListener('click', guard(async function () {
          if (!window.confirm('Delete the contact "' + c.name + '"?')) { return; }
          await save(function (list) { return list.filter(function (x) { return x.address !== c.address; }); }); say('Contact deleted.');
        }));
        li.appendChild(who); li.appendChild(addr); if (c.note) { li.appendChild(el('span', 'contact-note', ' — ' + c.note)); }
        li.appendChild(write); li.appendChild(edit); li.appendChild(del); listEl.appendChild(li);
      });
      countEl.textContent = contacts.length ? contacts.length + ' contact' + (contacts.length === 1 ? '' : 's') : 'No contacts yet.';
    }
    // the document is {list: [...]}; mutate functions work on the array
    async function save(mutate) {
      var r = await M.changeDoc('contacts', function (data) { return { list: mutate((data && data.list) || []) }; });
      contacts = r.data.list; render();
    }
    async function load() {
      if (!M.state.unlocked.length) { countEl.textContent = 'Unlock your key to see your contacts.'; clear(listEl); return; }
      var d = await M.loadDoc('contacts'); contacts = (d.data && d.data.list) || []; render();
    }
    function resetForm() { editing = null; form.reset(); saveBtn.textContent = 'Add contact'; cancelBtn.hidden = true; }
    cancelBtn.addEventListener('click', resetForm);
    form.addEventListener('submit', guard(async function (ev) {
      ev.preventDefault();
      var c = { name: nameIn.value.trim().slice(0, 60), address: normalize(addrIn.value), note: noteIn.value.trim().slice(0, 200) };
      if (!c.name) { throw new Error('Give the contact a name.'); }
      if (!NAME_RE.test(c.address)) { throw new Error('That address does not look right. Use name or name@server.onion.'); }
      var was = editing;
      await save(function (list) {
        var rest = list.filter(function (x) { return x.address !== (was || c.address) && x.address !== c.address; });
        if (rest.length >= CONTACT_MAX) { throw new Error('You can keep at most ' + CONTACT_MAX + ' contacts.'); }
        rest.push(c); return rest;
      });
      resetForm(); say('Contact saved.');
    }));
    mountUnlock(role(node, 'unlock'), load);
    return load().then(function () { return { node: node, title: 'Contacts' }; });
  }

  // ---- global search (mail + chats), entirely in this browser ----------------------------------------------------------
  var SEARCH_MAIL_FOLDERS = ['inbox', 'sent', 'archive', 'spam'], SEARCH_MAIL_LIMIT = 100, SEARCH_CHATS = 40, SEARCH_CHAT_OLDER_PAGES = 2, SEARCH_MAX_HITS = 100;
  function snippet(text, q) {
    var i = String(text).toLowerCase().indexOf(q);
    if (i < 0) { return null; }
    var start = Math.max(0, i - 60), end = Math.min(text.length, i + q.length + 90);
    return { before: (start > 0 ? '...' : '') + text.slice(start, i), hit: text.slice(i, i + q.length), after: text.slice(i + q.length, end) + (end < text.length ? '...' : '') };
  }
  function hitItem(link, headText, metaText, sn) {
    var li = el('li', 'msg'), head = el('div', 'msg-main'), a = el('a', 'msg-subject', headText);
    a.href = link; a.setAttribute('data-link', ''); head.appendChild(a); li.appendChild(head);
    li.appendChild(el('p', 'msg-meta', metaText));
    if (sn) {
      var p = el('p', 'snippet'); p.appendChild(document.createTextNode(sn.before));
      var m = document.createElement('mark'); m.textContent = sn.hit; p.appendChild(m); p.appendChild(document.createTextNode(sn.after)); li.appendChild(p);
    }
    return li;
  }
  function viewSearch() {
    var node = clone('v-search'), form = role(node, 'form'), qIn = role(node, 'q'), go = role(node, 'go'), stopBtn = role(node, 'stop');
    var prog = role(node, 'progress'), mailUl = role(node, 'mailhits'), chatUl = role(node, 'chathits');
    var mailHead = role(node, 'mailhead'), chatHead = role(node, 'chathead'), cancelled = false, running = false;
    stopBtn.addEventListener('click', function () { cancelled = true; });
    form.addEventListener('submit', guard(async function (ev) {
      ev.preventDefault();
      if (running) { return; }
      if (!M.state.unlocked.length) { throw new Error('Unlock your key first (see the box above).'); }
      var q = qIn.value.trim().toLowerCase();
      if (q.length < 2) { throw new Error('Type at least two characters.'); }
      var inMail = role(node, 'inmail').checked, inChat = role(node, 'inchat').checked;
      if (!inMail && !inChat) { throw new Error('Choose mail, chats or both.'); }
      running = true; cancelled = false; go.disabled = true; stopBtn.hidden = false;
      clear(mailUl); clear(chatUl); mailHead.hidden = true; chatHead.hidden = true;
      var hits = 0, scanned = 0, capped = false;
      function room() { if (hits >= SEARCH_MAX_HITS) { capped = true; } return !capped && !cancelled; }
      try {
        if (inMail) {
          for (var fi = 0; fi < SEARCH_MAIL_FOLDERS.length && room(); fi++) {
            var f = SEARCH_MAIL_FOLDERS[fi];
            prog.textContent = 'Reading ' + f + '...';
            var page = await M.list(f, null, SEARCH_MAIL_LIMIT);
            for (var i = 0; i < page.items.length && room(); i++) {
              scanned++;
              if (i % 10 === 0) { prog.textContent = 'Reading ' + f + ': ' + (i + 1) + ' of ' + page.items.length + ' (' + hits + ' found)'; }
              var v;
              try { v = await M.open(page.items[i], f); } catch (e) { continue; }       // unreadable with the keys in this browser
              var who = f === 'sent' ? (v.to || []).join(', ') : v.from;
              var sn = snippet(v.subject || '', q) || snippet(v.body || '', q) || snippet(who || '', q);
              if (!sn) { continue; }
              hits++; mailHead.hidden = false;
              mailUl.appendChild(hitItem('/message/' + f + '/' + page.items[i].id, v.subject || '(no subject)',
                (f === 'sent' ? 'To ' : 'From ') + who + ' · ' + f + ' · ' + fmt(v.sentAt || Date.parse(page.items[i].created_at)), sn));
            }
          }
        }
        if (inChat && room()) {
          var chats = T.list().slice(0, SEARCH_CHATS);
          for (var ci = 0; ci < chats.length && room(); ci++) {
            var chat = chats[ci];
            prog.textContent = 'Reading chat ' + (ci + 1) + ' of ' + chats.length + ' (' + hits + ' found)';
            try {
              await T.loadLatest(chat.id);
              for (var pg = 0; pg < SEARCH_CHAT_OLDER_PAGES && T.hasMore(chat.id) && !cancelled; pg++) { await T.loadOlder(chat.id); }
            } catch (e) { continue; }
            var tl = T.timeline(chat.id).filter(function (b) { return b.text; });
            for (var ti = tl.length - 1; ti >= 0 && room(); ti--) {
              scanned++;
              var m = tl[ti], s2 = snippet(m.text, q) || snippet(m.from || '', q);
              if (!s2) { continue; }
              hits++; chatHead.hidden = false;
              chatUl.appendChild(hitItem('/chats/' + chat.id, T.title(chat), (m.mine ? 'You' : m.from) + ' · ' + fmt(m.ts), s2));
            }
          }
        }
        prog.textContent = (cancelled ? 'Stopped. ' : '') + hits + ' result' + (hits === 1 ? '' : 's') + ' in ' + scanned + ' messages' + (capped ? ' (showing the first ' + SEARCH_MAX_HITS + '; narrow your search)' : '') + '.';
      } finally { running = false; go.disabled = false; stopBtn.hidden = true; }
    }));
    mountUnlock(role(node, 'unlock'), function () { /* nothing to reload: search runs on demand */ });
    return Promise.resolve({ node: node, title: 'Search' });
  }

  // ---- scheduled mail --------------------------------------------------------------------------------------------------------
  function viewScheduled() {
    var node = clone('v-scheduled'), listEl = role(node, 'list'), emptyEl = role(node, 'empty');
    var STATE = { pending: 'Waiting', sending: 'Sending', sent: 'Sent', failed: 'Failed', cancelled: 'Cancelled' };
    async function paint() {
      clear(listEl);
      var data = await M.listScheduled();
      emptyEl.hidden = data.items.length > 0;
      for (var i = 0; i < data.items.length; i++) {
        var it = data.items[i], li = el('li', 'msg'), head = el('div', 'msg-main');
        var subject = '(unlock to see the subject)';
        if (it.ciphertext && M.state.unlocked.length) {
          try { var v = await M.open({ ciphertext: it.ciphertext, sender: null }, 'sent'); subject = v.subject || '(no subject)'; } catch (e) { subject = '(cannot decrypt)'; }
        } else if (!it.ciphertext) { subject = '(contents removed after sending)'; }
        head.appendChild(el('span', 'msg-subject', subject));
        li.appendChild(head);
        li.appendChild(el('p', 'msg-meta', 'To ' + it.recipients.join(', ') + ' · ' + (it.state === 'sent' ? 'sent ' : 'sends ') + fmt(Date.parse(it.deliver_at)) + ' · ' + (STATE[it.state] || it.state) + (it.error ? ' (' + it.error + ')' : '')));
        if (it.state === 'pending' || it.state === 'failed') {
          var b = el('button', 'secondary small', it.state === 'failed' ? 'Remove' : 'Cancel'); b.type = 'button';
          b.addEventListener('click', guard(async function (id) { await M.cancelScheduled(id); say('Removed.'); await paint(); }.bind(null, it.id)));
          li.appendChild(b);
        }
        listEl.appendChild(li);
      }
    }
    mountUnlock(role(node, 'unlock'), paint);
    return paint().then(function () { return { node: node, title: 'Scheduled' }; });
  }

  function viewDrafts() {
    var node = clone('v-drafts'), listEl = role(node, 'list'), emptyEl = role(node, 'empty');
    async function paint() {
      clear(listEl);
      var data = await M.listDrafts();
      emptyEl.hidden = data.items.length > 0;
      if (!M.state.unlocked.length) {
        data.items.forEach(function () { /* nothing readable until the key is unlocked */ });
        if (data.items.length) { say(data.items.length + ' saved draft(s). Unlock your key to read them.'); }
        return;
      }
      for (var i = 0; i < data.items.length; i++) {
        var it = data.items[i], li = el('li', 'msg'), title, a;
        try { var d = await M.openDraft(it); title = d.subject || d.to || '(empty draft)'; } catch (e) { title = '(cannot be read with this key)'; }
        a = el('a', '', title); a.href = '/compose?draft=' + encodeURIComponent(it.id); a.setAttribute('data-link', '');
        li.appendChild(a); li.appendChild(el('span', 'meta', ' \u00b7 ' + fmt(it.updated_at) + ' \u00b7 ' + fmtSize(it.size)));
        var del = el('button', 'secondary small', 'Delete'); del.type = 'button'; del.setAttribute('aria-label', 'Delete draft ' + title);
        (function (id) { del.addEventListener('click', guard(async function () { await M.deleteDraft(id); say('Draft deleted.'); await paint(); })); })(it.id);
        li.appendChild(del); listEl.appendChild(li);
      }
    }
    mountUnlock(role(node, 'unlock'), paint);
    paint().catch(onError);
    return { node: node, title: 'Drafts' };
  }

  // ---- read a message ----------------------------------------------------------------------------------------------------
  function viewMessage(args) {
    var folder = args[0], id = args[1], node = clone('v-message');
    var trust = role(node, 'trust'), raw = null, gone = false, pollTimer = null;

    function line(kind, strong, text) {
      var li = el('li', kind); li.appendChild(el('strong', '', strong)); li.appendChild(document.createTextNode(text)); trust.appendChild(li);
    }

    function renderOpened(v) {
      clear(trust);
      role(node, 'subject').textContent = v.subject || '(no subject)';
      role(node, 'from').textContent = v.from + (v.senderMismatch ? ' (as written inside the message; the server delivered it from ' + (raw.sender || 'unknown') + ')' : '');
      role(node, 'to').textContent = v.to.join(', ');
      role(node, 'written').textContent = fmt(v.sentAt) + ' (the sender\'s clock, inside the signed message)';
      role(node, 'body').textContent = v.body;
      line('good', 'Decrypted in your browser. ', 'The server only holds the encrypted form.');
      var who = folder === 'sent' ? 'you' : v.from;
      if (folder === 'sent' && v.remote && v.remote.length) {
        var WORDS = { queued: 'waiting to be sent', retrying: 'their server is not reachable yet, retrying', delivered: 'delivered to their server (this does not mean it was read)',
          not_accepted: 'their server did not accept it (no such user, or no key)', failed: 'not delivered: gave up after several tries' };
        v.remote.forEach(function (r) { line(r.state === 'delivered' ? 'ok' : r.state === 'not_accepted' || r.state === 'failed' ? 'warn' : 'info', r.address + ': ', WORDS[r.state] || r.state); });
      }
      if (v.senderServer) { line('warn', 'From another server. ', 'This sender is on ' + v.senderServer + '. Their server, not yours, vouches for their key until you compare fingerprints.'); }
      if (v.senderMismatch) { line('bad', 'Sender mismatch. ', 'The server says this came from ' + (raw.sender || 'an unknown account') + ' but the signed contents say ' + v.from + '. Do not trust it.'); }
      if (v.signature === 'valid') {
        line('good', 'Signature valid. ', 'Signed by the key ' + who + ' currently has on the server.');
        if (v.senderKeyVerified) { line('good', 'Key verified. ', 'You confirmed this key\'s fingerprint yourself.'); }
        else if (folder !== 'sent') { line('warn', 'Key not verified. ', 'Whoever controls the server could substitute keys. Compare fingerprints below to be sure.'); }
      } else if (v.signature === 'invalid') {
        line('bad', 'Signature invalid. ', 'This was not signed by ' + who + '\'s current key. Do not trust who it is from.');
      } else if (v.signature === 'unsigned') {
        line('bad', 'Not signed. ', 'The sender cannot be confirmed.');
      } else {
        line('warn', 'Signature not checked. ', 'The sender\'s key is unavailable (the account may have been deleted).');
      }
      if (v.senderKeyChanged) { line('warn', 'Key changed. ', v.from + '\'s key is different from the one you saved earlier.'); }
      var box = role(node, 'verify');
      box.hidden = !(folder !== 'sent' && v.senderFingerprint && !v.senderKeyVerified && !v.senderMismatch);
      if (!box.hidden) {
        role(node, 'fpr').textContent = C.formatFingerprint(v.senderFingerprint);
        role(node, 'markverified').onclick = guard(async function () {
          M.markVerified(raw.sender, v.senderFingerprint);
          renderOpened(await M.open(raw, folder)); say('Saved: you verified ' + raw.sender + '\'s key.');
        });
      }
      var reply = role(node, 'reply');
      reply.hidden = folder === 'sent' || !raw.sender;
      if (!reply.hidden) {
        var subject = /^re:/i.test(v.subject) ? v.subject : 'Re: ' + v.subject;
        reply.setAttribute('href', '/compose?to=' + encodeURIComponent(raw.sender) + '&subject=' + encodeURIComponent(subject.slice(0, 300)) + (v.thread ? '&thread=' + v.thread : ''));
      }
    }

    function setupConversation(v) {
      var box = role(node, 'convo'), btn = role(node, 'loadconvo'), listEl = role(node, 'convolist');
      box.hidden = !v.thread; clear(listEl); btn.hidden = false;
      if (!v.thread) { return; }
      btn.onclick = guard(async function () {
        btn.disabled = true; say('Reading your recent messages...');
        try {
          var r = await M.conversation(v.thread, folder, id);
          clear(listEl);
          r.items.forEach(function (m) {
            var li = el('li', 'convoitem'), a = el('a', '', (m.folder === 'sent' ? 'You' : m.from) + ' · ' + fmt(m.when));
            a.href = '/message/' + m.folder + '/' + m.id; a.setAttribute('data-link', '');
            li.appendChild(a);
            if (m.signature !== 'valid') { li.appendChild(el('span', 'badge', m.signature === 'invalid' ? ' signature invalid' : ' not verified')); }
            li.appendChild(el('p', 'snippet', m.body.length > 200 ? m.body.slice(0, 200) + '...' : m.body));
            listEl.appendChild(li);
          });
          say(r.items.length ? r.items.length + ' other message(s) in this conversation.' : 'No other messages with this conversation id among your newest ' + r.limit + ' in Inbox and Sent.');
        } finally { btn.disabled = false; }
      });
    }

    // While a sent message still has recipients on other servers that have not confirmed, re-check every 8 s so the line updates by itself.
    function watchDelivery(v) {
      clearTimeout(pollTimer);
      var pending = folder === 'sent' && (v.remote || []).some(function (r) { return r.state === 'queued' || r.state === 'retrying'; });
      if (!pending || gone) { return; }
      pollTimer = setTimeout(async function () {
        if (gone) { return; }
        try {
          raw = await M.request('GET', '/api/mailbox/' + folder + '/' + id);
          var nv = await M.open(raw, folder);
          if (gone) { return; }
          renderOpened(nv); watchDelivery(nv);
        } catch (e) { watchDelivery(v); }          // a failed check just tries again later
      }, 8000);
    }

    async function decryptAndShow() {
      var v;
      try { v = await M.open(raw, folder); } catch (e) {
        role(node, 'subject').textContent = '(cannot decrypt)';
        say('This message cannot be decrypted with the keys in this browser. It may have been encrypted to an older key: import that key\'s backup on the Keys page.', true);
        return;
      }
      renderOpened(v); setupConversation(v);
      watchDelivery(v);
      if ((isMail(folder)) && !raw.is_read) { raw.is_read = true; M.setRead(id, true).then(updateChrome, function () { /* non-fatal */ }); }
    }

    async function init() {
      raw = await M.request('GET', '/api/mailbox/' + folder + '/' + id);
      role(node, 'subject').textContent = M.state.unlocked.length ? '' : '(locked)';
      role(node, 'from').textContent = folder === 'sent' ? M.state.username : (raw.sender || '(deleted account)');
      role(node, 'to').textContent = folder === 'sent' ? (raw.recipients || []).join(', ') : M.state.username;
      role(node, 'written').textContent = '(unlock to see)';
      role(node, 'delivered').textContent = fmt(raw.delivered_at || raw.created_at);
      mountUnlock(role(node, 'unlock'), decryptAndShow);
      if (M.state.unlocked.length) { await decryptAndShow(); }
    }

    var del = role(node, 'delete'), restore = role(node, 'restore');
    var mailF = isMail(folder);
    del.textContent = folder === 'trash' ? 'Delete permanently' : (mailF ? 'Move to Trash' : 'Delete');
    restore.hidden = folder !== 'trash';
    del.addEventListener('click', guard(async function () {
      if (!mailF && !window.confirm('Delete this message permanently? This cannot be undone.')) { return; }
      var r = await M.del(folder, id);
      flash(r.result === 'trashed' ? 'Moved to Trash.' : 'Deleted.'); await navigate('/' + folder);
    }));
    restore.addEventListener('click', guard(async function () {
      await M.request('POST', '/api/mailbox/trash/' + id + '/restore'); flash('Restored to your inbox.'); await navigate('/inbox');
    }));
    return init().then(function () { return { node: node, title: 'Message', cleanup: function () { gone = true; clearTimeout(pollTimer); } }; });
  }

  // ---- settings --------------------------------------------------------------------------------------------------------------
  function viewSettings() {
    var node = clone('v-settings');
    role(node, 'address').textContent = M.state.username + '@' + location.hostname;
    var CATS = [['general', 'General'], ['appearance', 'Appearance'], ['privacy', 'Privacy'], ['security', 'Security'], ['encryption', 'Encryption'], ['account', 'Account'], ['about', 'About']];
    var tabsEl = role(node, 'tabs'), tabBtns = {};
    function showCat(c, focus) {
      CATS.forEach(function (x) { var on = x[0] === c; tabBtns[x[0]].setAttribute('aria-selected', String(on)); tabBtns[x[0]].tabIndex = on ? 0 : -1; });
      Array.prototype.forEach.call(node.querySelectorAll('[data-cat]'), function (sec) { sec.hidden = sec.getAttribute('data-cat') !== c; });
      if (focus) { tabBtns[c].focus(); }
    }
    CATS.forEach(function (x, i) {
      var b = el('button', 'tab secondary', x[1]); b.type = 'button'; b.setAttribute('role', 'tab'); b.id = 'tab-' + x[0];
      b.addEventListener('click', function () { showCat(x[0], false); });
      b.addEventListener('keydown', function (ev) {
        var n = ev.key === 'ArrowRight' ? i + 1 : ev.key === 'ArrowLeft' ? i - 1 : ev.key === 'Home' ? 0 : ev.key === 'End' ? CATS.length - 1 : null;
        if (n === null) { return; } ev.preventDefault(); showCat(CATS[(n + CATS.length) % CATS.length][0], true);
      });
      tabBtns[x[0]] = b; tabsEl.appendChild(b);
    });
    showCat('general', false);
    ['system', 'light', 'dark'].forEach(function (m) {
      var r = role(node, 'theme-' + m); r.checked = window.TorTheme.mode() === m;
      r.addEventListener('change', function () { if (r.checked) { window.TorTheme.set(m); say('Theme: ' + (m === 'system' ? 'same as your device.' : m + '.')); } });
    });
    var compact = role(node, 'compact'); compact.checked = document.body.classList.contains('nav-collapsed');
    compact.addEventListener('change', function () { if (document.body.classList.contains('nav-collapsed') !== compact.checked) { $('#collapse').click(); } });

    function lockState() {
      role(node, 'lockstate').textContent = M.state.unlocked.length ? 'Your key is unlocked in this browser.' : 'Your key is locked.';
      role(node, 'lock').hidden = !M.state.unlocked.length;
    }
    lockState();
    role(node, 'lock').addEventListener('click', function () { M.lock(); lockState(); say('Key locked.'); });
    var rc = role(node, 'receipts'); rc.checked = T.prefs().receipts;
    rc.addEventListener('change', function () { T.setPref('receipts', rc.checked); say(rc.checked ? 'Read receipts are on.' : 'Read receipts are off.'); });

    role(node, 'pwform').addEventListener('submit', guard(async function () {
      var cur = $('#pw-current', node), n1 = $('#pw-new', node), n2 = $('#pw-new2', node);
      if (n1.value !== n2.value) { throw new Error('The new passwords do not match.'); }
      if (n1.value.length < 12) { throw new Error('Use a password of at least 12 characters.'); }
      await M.request('POST', '/api/account/password', { current_password: cur.value, new_password: n1.value });
      cur.value = n1.value = n2.value = '';
      say('Password changed. Your other sessions were signed out.'); await loadSessions();
    }));

    var sessEl = role(node, 'sessions');
    async function loadSessions() {
      var list = await M.request('GET', '/api/account/sessions');
      clear(sessEl);
      list.forEach(function (s) {
        var li = clone('t-session');
        role(li, 'info').textContent = 'Started ' + fmt(s.created_at) + ', last active ' + fmt(s.last_seen_at) + (s.current ? ' (this session)' : '');
        var btn = role(li, 'revoke');
        btn.hidden = s.current;
        btn.addEventListener('click', guard(async function () {
          await M.request('DELETE', '/api/account/sessions/' + s.id); say('That session was signed out.'); await loadSessions();
        }));
        sessEl.appendChild(li);
      });
    }
    role(node, 'logout-all').addEventListener('click', guard(async function () {
      await M.request('POST', '/api/auth/logout-all');
      M.state.username = null; M.state.csrf = null; M.lock(); app.keyInfo = null;
      flash('You were signed out of every session.'); await navigate('/');
    }));

    role(node, 'delform').addEventListener('submit', guard(async function () {
      var pw = $('#del-pass', node);
      if (!$('#del-ack', node).checked) { throw new Error('Tick the box to confirm.'); }
      var name = M.state.username, wipe = $('#del-wipe', node).checked;
      await M.request('POST', '/api/account/delete', { password: pw.value });
      if (wipe) { M.forgetLocalData(name); }
      M.state.username = null; M.state.csrf = null; M.lock(); app.keyInfo = null;
      flash('Your account was deleted.'); await navigate('/');
    }));

    return loadSessions().then(function () { return { node: node, title: 'Settings' }; });
  }

  // ---- encryption keys -------------------------------------------------------------------------------------------------------
  function viewKeys() {
    var node = clone('v-keys');
    function q(id) { return node.querySelector('#' + id); }
    function show(id, on) { q(id).hidden = !on; }
    var server = null;

    async function localKeyFor(fpr) {
      var list = M.localKeys(M.state.username);
      for (var i = 0; i < list.length; i++) { if ((await C.privateFingerprint(list[i])) === fpr) { return list[i]; } }
      return null;
    }

    async function refresh() {
      await refreshKeyInfo();
      server = app.keyInfo;
      var haveLocal = server ? await localKeyFor(server.fingerprint) : null;
      q('fingerprint').textContent = server ? C.formatFingerprint(server.fingerprint) : 'none yet';
      q('local-state').textContent = !server ? 'No key has been created for this account.'
        : haveLocal ? 'This browser holds your private key (passphrase-protected).'
        : 'This browser does not hold the private key for your current key. Import your backup to read or send mail here.';
      q('unlock-state').textContent = M.state.unlocked.length ? 'Unlocked for this session.' : 'Locked.';
      show('s-create', true);
      q('h-create').textContent = server ? 'Create a new key (rotate)' : 'Create your encryption key';
      q('create-btn').textContent = server ? 'Replace my key' : 'Create key';
      show('rotate-warning', !!server);
      show('s-unlock', !!haveLocal && !M.state.unlocked.length);
      show('s-export', !!server);
      show('s-revoke', !!server);
      q('dl-backup').hidden = !haveLocal;
      if (server) {
        var days = Math.floor((Date.now() - Date.parse(server.created_at)) / 86400000);
        q('key-age').hidden = days < 365;
        q('key-age').textContent = days >= 365 ? 'This key is ' + days + ' days old. Replacing keys now and then is good practice; nothing breaks if you do not.' : '';
      }
      try {
        var hist = (await M.keyHistory()).keys, hl = q('key-history'); clear(hl);
        hist.forEach(function (k) {
          hl.appendChild(el('li', '', C.formatFingerprint(k.fingerprint) + ' - ' + (k.revoked_at ? 'revoked ' + fmt(Date.parse(k.revoked_at)) : k.active ? 'current' : 'replaced') + ', created ' + fmt(Date.parse(k.created_at))));
        });
        show('s-history', hist.length > 0);
      } catch (e) { show('s-history', false); }
      show('s-import', !!server);
      var syncAllowed = q('s-sync').dataset.allowed === '1';
      show('s-sync', !!server && (syncAllowed || server.has_server_backup));       // an existing copy can always be removed
      if (server) {
        q('sync-state').textContent = server.has_server_backup ? 'An encrypted backup is stored on the server.' : 'No backup is stored on the server.';
        show('f-sync-on', syncAllowed && !server.has_server_backup && !!haveLocal);
        show('sync-off', server.has_server_backup);
        show('sync-restore', server.has_server_backup && !haveLocal);
      }
    }

    q('f-create').addEventListener('submit', guard(async function () {
      var p1 = q('create-pass').value, p2 = q('create-pass2').value;
      if (p1 !== p2) { throw new Error('The passphrases do not match.'); }
      var chk = C.checkPassphrase(p1);
      if (!chk.ok) { throw new Error(chk.reason); }
      say('Generating key...');
      var k = await C.generateKey(M.state.username, p1);
      if (!(await C.isPassphraseProtected(k.privateKey))) { throw new Error('Internal error: key is not protected. Nothing was saved.'); }
      if (!(await M.addLocalKey(M.state.username, k.privateKey))) { throw new Error('This browser cannot store the key (storage disabled?). Nothing was uploaded.'); }
      await M.putMyKey(k.publicKey, k.fingerprint, null);      // public key only; the private key never leaves the browser
      download('tormail-private-key-backup-' + k.fingerprint.slice(-8) + '.asc', k.privateKey);
      await M.unlockLocal(p1);
      q('create-pass').value = ''; q('create-pass2').value = ''; q('create-ack').checked = false;
      await refresh();
      say('Key created (' + k.kdf + '). A backup file was downloaded: keep it safe, it is the only way to recover your key.');
    }));

    q('f-unlock').addEventListener('submit', guard(async function () {
      await M.unlockLocal(q('unlock-pass').value);
      q('unlock-pass').value = '';
      await refresh(); say('Unlocked.');
    }));

    q('dl-public').addEventListener('click', function () {
      if (server) { download('tormail-public-key-' + server.fingerprint.slice(-8) + '.asc', server.public_key); }
    });
    q('dl-backup').addEventListener('click', guard(async function () {
      var k = await localKeyFor(server.fingerprint);
      if (!k) { throw new Error('No private key for the current key in this browser.'); }
      download('tormail-private-key-backup-' + server.fingerprint.slice(-8) + '.asc', k);
    }));

    q('f-revcert').addEventListener('submit', guard(async function (ev) {
      ev.preventDefault();
      var r = await M.makeRevocationCertificate(q('rev-reason').value, '');
      download('tormail-revocation-certificate-' + r.fingerprint.slice(-8) + '.asc', r.certificate);
      say('Revocation certificate downloaded. It has NOT been published. Keep it somewhere safe and separate from your key backup.');
    }));
    q('f-revoke').addEventListener('submit', guard(async function (ev) {
      ev.preventDefault();
      if (q('rev-confirm').value.trim() !== 'REVOKE') { throw new Error('Type REVOKE to confirm.'); }
      var r = await M.makeRevocationCertificate(q('rev-reason').value, '');
      await M.publishRevocation(r.certificate);
      download('tormail-revocation-certificate-' + r.fingerprint.slice(-8) + '.asc', r.certificate);
      q('rev-confirm').value = '';
      await refreshKeyInfo(); await refresh();
      say('Key revoked. Create a new key below to receive messages again. Your old key backup still opens your old mail.');
    }));
    q('f-revpublish').addEventListener('submit', guard(async function (ev) {
      ev.preventDefault();
      var file = q('rev-file').files[0];
      if (!file || file.size > 100000) { throw new Error('Choose a revocation certificate file (under 100 KB).'); }
      await M.publishRevocation((await file.text()).trim());
      q('rev-file').value = '';
      await refreshKeyInfo(); await refresh();
      say('Key revoked with your saved certificate. Create a new key to receive messages again.');
    }));

    q('f-import').addEventListener('submit', guard(async function () {
      var file = q('import-file').files[0];
      if (!file || file.size > 100000) { throw new Error('Choose a key backup file (under 100 KB).'); }
      var armored = (await file.text()).trim();
      if (!(await C.isPassphraseProtected(armored))) { throw new Error('That key is not passphrase-protected, so it was not imported.'); }
      await C.unlock([armored], q('import-pass').value);   // proves the passphrase opens it
      if (!(await M.addLocalKey(M.state.username, armored))) { throw new Error('This browser cannot store the key.'); }
      var fpr = await C.privateFingerprint(armored);
      q('import-pass').value = ''; q('import-file').value = '';
      await refresh();
      say(server && fpr === server.fingerprint ? 'Backup imported. It matches your current key.'
        : 'Backup imported, but it is NOT your account\'s current key. It can open old mail only.');
    }));

    q('f-sync-on').addEventListener('submit', guard(async function () {
      var k = await localKeyFor(server.fingerprint);
      if (!k) { throw new Error('This browser does not hold your current private key.'); }
      await M.putMyKey(server.public_key, server.fingerprint, k);
      q('sync-ack').checked = false;
      await refresh(); say('Encrypted backup stored on the server.');
    }));
    q('sync-off').addEventListener('click', guard(async function () { await M.deleteServerBackup(); await refresh(); say('Server backup removed.'); }));
    q('sync-restore').addEventListener('click', guard(async function () {
      var armored = await M.fetchServerBackup();
      if (!(await C.isPassphraseProtected(armored))) { throw new Error('The stored backup is not passphrase-protected and was ignored.'); }
      await M.addLocalKey(M.state.username, armored);
      await refresh(); say('Backup restored into this browser. Enter your passphrase to unlock it.');
    }));

    return refresh().then(function () { return { node: node, title: 'Encryption keys' }; });
  }

  // Auto-lock: an unlocked key left in a forgotten tab is a risk. After 15 idle minutes the key is dropped from memory
  // and the current view is rebuilt, so decrypted text disappears from the page too.
  var LOCK_AFTER_MS = 15 * 60 * 1000, lastActive = Date.now();
  ['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(function (n) {
    document.addEventListener(n, function () { lastActive = Date.now(); }, { passive: true, capture: true });
  });
  setInterval(function () {
    if (M.state.unlocked.length && Date.now() - lastActive > LOCK_AFTER_MS) {
      M.lock(); app.flash = { msg: 'Your key was locked after 15 minutes without activity.', err: false }; render();
    }
  }, 20000);

  setupTheme();
  setupShell();
  render();
})();
