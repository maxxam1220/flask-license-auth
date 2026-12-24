/* Server-issued durations are independent of the phone's time zone and clock. */
(() => {
  const secondsSince = start => Math.floor((performance.now() - start) / 1000);
  const clock = seconds => [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(part => String(part).padStart(2, '0')).join(':');
  const action = document.querySelector('[data-scale-action]');
  if (action) {
    const start = performance.now();
    const button = action.querySelector('button[type=submit]');
    const expired = action.querySelector('[data-scan-expired]');
    const timer = action.querySelector('[data-scale-timer]');
    const tick = () => {
      const elapsed = secondsSince(start);
      const valid = elapsed < Number(action.dataset.scanSeconds);
      const remaining = Number(action.dataset.remaining) - elapsed;
      expired.hidden = valid || remaining > 0;
      if (timer && remaining > 0) {
        timer.textContent = clock(remaining);
      } else {
        if (timer?.isConnected) {
          action.querySelector('[data-scale-ready]').hidden = true;
          action.querySelector('[data-rescan-after-charge]')?.remove();
          button.textContent = button.dataset.readyLabel;
        }
        button.hidden = !valid;
        button.disabled = !valid || action.dataset.submitting === 'true';
      }
      return valid && remaining <= 0;
    };
    action.addEventListener('submit', event => {
      if (!tick()) event.preventDefault();
    });
    tick();
    setInterval(tick, 1000);
    document.addEventListener('visibilitychange', tick);
    window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  }

  let board = document.querySelector('[data-scale-board]');
  if (!board) return;
  let filter = 'all';
  function applyFilter(panel) {
    for (const control of panel.querySelectorAll('[data-scale-filter]')) {
      control.setAttribute('aria-pressed', String(control.dataset.scaleFilter === filter));
    }
    let visible = 0;
    for (const card of panel.querySelectorAll('[data-scale-state]')) {
      card.hidden = filter !== 'all' && card.dataset.scaleState !== filter;
      if (!card.hidden) visible++;
    }
    panel.querySelector('[data-scale-empty]').hidden = visible > 0;
  }
  document.addEventListener('click', event => {
    const control = event.target.closest('[data-scale-filter]');
    if (!control || !board.contains(control)) return;
    // A pinned filter can be pressed halfway down a long list.
    const offset = board.getBoundingClientRect().top - control.parentElement.getBoundingClientRect().top;
    if (offset < 0) window.scrollBy(0, offset);
    filter = control.dataset.scaleFilter;
    applyFilter(board);
  });

  const editor = document.getElementById('scale-editor');
  if (editor) {
    const form = editor.querySelector('form');
    document.addEventListener('click', event => {
      const edit = event.target.closest('[data-edit-scale]');
      if (!edit) return;
      form.elements.scale_id.value = edit.dataset.editScale;
      form.elements.version.value = edit.dataset.version;
      form.elements.code.value = edit.dataset.code;
      form.elements.namedItem('name').value = edit.dataset.name;
      editor.showModal();
    });
    editor.querySelector('[data-scale-cancel]').addEventListener('click', () => editor.close());
    editor.addEventListener('close', () => form.reset());
  }

  const stale = document.querySelector('[data-scale-stale]');
  const refreshLink = document.querySelector('[data-scale-refresh]');
  let started = performance.now();
  let refreshing = false;
  const paused = () => document.hidden || document.querySelector('dialog[open], form[data-submitting="true"]');
  async function refresh() {
    if (refreshing || paused()) return;
    refreshing = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(board.dataset.url, {cache: 'no-store', signal: controller.signal});
      if (response.redirected || [401, 403].includes(response.status)) {
        board.hidden = true;
        location.reload();
        return;
      }
      if (!response.ok) throw Error('Status unavailable');
      const html = new DOMParser().parseFromString(await response.text(), 'text/html');
      const next = html.querySelector('[data-scale-board]');
      if (!next) throw Error('Missing status');
      if (next.dataset.viewer !== board.dataset.viewer) {
        board.hidden = true;
        location.reload();
        return;
      }
      // A scan or name change may have started while the refresh was in flight.
      if (paused()) return;
      const focused = document.activeElement;
      const editId = focused?.dataset.editScale;
      const filterFocused = focused?.hasAttribute('data-scale-filter');
      applyFilter(next);
      board.replaceWith(next);
      board = next;
      started = performance.now();
      stale.hidden = true;
      if (editId || filterFocused) {
        const edit = editId && board.querySelector(`[data-edit-scale="${editId}"]`);
        const target = edit && !edit.closest('[hidden]') ? edit : board.querySelector('[aria-pressed="true"]');
        target?.focus({preventScroll: true});
      }
    } catch {
      stale.hidden = false;
    } finally {
      clearTimeout(timeout);
      refreshing = false;
      refreshLink.removeAttribute('aria-busy');
    }
  }

  setInterval(() => {
    if (document.hidden) return;
    const elapsed = secondsSince(started);
    for (const timer of board.querySelectorAll('[data-scale-timer]')) {
      const remaining = Math.max(0, Number(timer.dataset.remaining) - elapsed);
      timer.textContent = clock(remaining);
      // Recheck with the server before showing the newly available scale.
      if (!remaining && stale.hidden) refresh();
    }
  }, 1000);
  setInterval(refresh, 30000);
  refreshLink.addEventListener('click', event => {
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    if (paused()) return;
    refreshLink.setAttribute('aria-busy', 'true');
    refresh();
  });
  document.addEventListener('visibilitychange', refresh);
  window.addEventListener('pageshow', event => { if (event.persisted) refresh(); });
})();
