/* Scan locally. Equipment labels go only to the site's authenticated scan endpoints. */
(() => {
  const t = source => window.PatrolI18n?.t(source) ?? source;
  const starts = document.querySelectorAll('[data-qr-start]');
  const dialog = document.querySelector('[data-qr-dialog]');
  if (!starts.length || !dialog) return;
  const pestOnly = document.body.getAttribute('data-pest-only') !== null;
  const pestPage = pestOnly || document.body.getAttribute('data-pest-page') !== null;
  const scalesPage = document.body.getAttribute('data-scales-only') !== null ||
    document.body.getAttribute('data-scales-page') !== null;
  const pestAccess = document.body.getAttribute('data-pest-access') !== null;
  const scalesAccess = document.body.getAttribute('data-scales-access') !== null;
  const sharedAccess = pestAccess && scalesAccess && !pestOnly && !scalesPage;

  const video = dialog.querySelector('[data-qr-video]');
  const status = dialog.querySelector('[data-qr-status-zh]') || dialog.querySelector('[data-qr-status]');
  const englishStatus = dialog.querySelector('[data-qr-status-en]');
  const retry = dialog.querySelector('[data-qr-retry]');
  const close = dialog.querySelector('[data-qr-close]');
  const draftActions = dialog.querySelector('[data-qr-draft-actions]');
  const keep = dialog.querySelector('[data-qr-keep]');
  const discard = dialog.querySelector('[data-qr-discard]');
  // Deferred scripts and embedded browsers do not always expose currentScript.
  // The template supplies the same-origin decoder path independently of it.
  let vendorURL = new URL('/static/vendor/jsqr-1.4.0.js', location.origin);
  try {
    const declared = new URL(dialog.getAttribute('data-qr-decoder') || vendorURL.href, location.origin);
    if (declared.origin === location.origin) vendorURL = declared;
  } catch { /* The bundled default remains usable if a path is malformed. */ }
  let opener;
  let pendingPath;
  let vendorLoad;
  let generation = 0;
  let dismissedGeneration;
  let stream;
  let timer;
  let cancelNative;
  let onTrackEnd;
  let fallbackOpen = false;
  let backdrop;
  let background = [];
  const isOpen = () => fallbackOpen || Boolean(dialog.open);

  function openDialog() {
    if (isOpen()) return;
    if (typeof dialog.showModal === 'function' && typeof dialog.close === 'function') {
      try { dialog.showModal(); return; } catch { /* Use the accessible fallback below. */ }
    }
    fallbackOpen = true;
    dialog.setAttribute('open', '');
    dialog.setAttribute('data-qr-fallback-open', 'true');
    dialog.setAttribute('aria-modal', 'true');
    backdrop = document.createElement('div');
    backdrop.className = 'scanner-fallback-backdrop';
    backdrop.setAttribute('aria-hidden', 'true');
    dialog.parentElement.insertBefore(backdrop, dialog);
    document.body.classList.add('scanner-fallback-open');
    // Match native modal isolation, including browsers without inert support.
    let branch = dialog;
    for (let parent = dialog.parentElement; parent && parent !== document.documentElement; parent = parent.parentElement) {
      for (const sibling of parent.children) {
        if (sibling === branch || sibling === backdrop || ['SCRIPT', 'STYLE', 'LINK'].includes(sibling.tagName)) continue;
        background.push({ element: sibling, ariaHidden: sibling.getAttribute('aria-hidden'), inert: sibling.inert });
        sibling.setAttribute('aria-hidden', 'true');
        if ('inert' in sibling) sibling.inert = true;
      }
      branch = parent;
    }
    close.focus({ preventScroll: true });
  }

  function closeFallback() {
    fallbackOpen = false;
    dialog.removeAttribute('open');
    dialog.removeAttribute('data-qr-fallback-open');
    dialog.removeAttribute('aria-modal');
    backdrop?.remove(); backdrop = null;
    document.body.classList.remove('scanner-fallback-open');
    for (const saved of background) {
      if (saved.ariaHidden === null) saved.element.removeAttribute('aria-hidden');
      else saved.element.setAttribute('aria-hidden', saved.ariaHidden);
      if ('inert' in saved.element) saved.element.inert = saved.inert;
    }
    background = [];
  }

  function fallbackKeys(event) {
    if (!fallbackOpen) return;
    if (event.key === 'Escape') { event.preventDefault(); dismiss(); return; }
    if (event.key !== 'Tab') return;
    const controls = Array.from(dialog.querySelectorAll('button, a[href], input, select, textarea, [tabindex]'))
      .filter(control => !control.disabled && control.tabIndex !== -1 && !control.closest('[hidden]'));
    const first = controls[0] || close, last = controls[controls.length - 1] || close;
    const outside = !dialog.contains(document.activeElement);
    if ((event.shiftKey && (document.activeElement === first || outside)) ||
        (!event.shiftKey && (document.activeElement === last || outside))) {
      event.preventDefault(); (event.shiftKey ? last : first).focus();
    }
  }

  function caption(selector, source) {
    const span = dialog.querySelector(selector);
    if (!span) return;
    span.setAttribute('data-i18n', source);
    span.textContent = t(source);
  }

  function confirmationPath(value, topEntry) {
    // Check the original text before URL resolution can normalize dot segments or escapes.
    if (typeof value !== 'string') return null;
    // A scale tag is an opaque label, never a navigation destination.
    if (topEntry && scalesAccess &&
        /^\/scales\/tag\/[a-zA-Z0-9_-]{32}$/.test(value)) return value;
    if (scalesPage) return null;
    const patrol = !pestOnly && /^(?:https?:\/\/[A-Za-z0-9.:\[\]-]+)?\/c\/[A-Za-z0-9_-]{1,100}$/.test(value);
    const pest = topEntry && pestAccess &&
      /^(?:https?:\/\/[A-Za-z0-9.:\[\]-]+)?\/pest\/check\/(box|lamp|bait)\/[A-Z0-9]{1,8}-\d{2}$/.test(value);
    if (!patrol && !pest) return null;
    try {
      const url = new URL(value, location.origin);
      return url.origin === location.origin ? url.pathname : null;
    } catch {
      return null;
    }
  }

  function loadJsQR() {
    if (typeof window.jsQR === 'function') return Promise.resolve(window.jsQR);
    if (!vendorLoad) {
      vendorLoad = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = vendorURL.href;
        script.onload = () => typeof window.jsQR === 'function' ? resolve(window.jsQR) : reject();
        script.onerror = () => reject();
        document.head.append(script);
      }).catch(() => {
        vendorLoad = null;
        throw new Error('decoder');
      });
    }
    return vendorLoad;
  }

  async function canvasReader() {
    return window.createQRFrameReader(video, await loadJsQR());
  }

  // A stalled native API must not pin a live preview indefinitely. Ignore its
  // late result and stop using the detector for the rest of this camera run.
  async function boundedNative(read) {
    let cancel;
    const deadline = new Promise((_, reject) => {
      cancel = () => reject(new Error('native QR unavailable'));
    });
    cancelNative = cancel;
    const timeout = setTimeout(cancel, 1200);
    try {
      return await Promise.race([read(), deadline]);
    } finally {
      clearTimeout(timeout);
      if (cancelNative === cancel) cancelNative = null;
    }
  }

  async function nativeDetector() {
    try {
      const detector = window.BarcodeDetector;
      if (detector && (await boundedNative(() => detector.getSupportedFormats())).includes('qr_code')) {
        return new detector({ formats: ['qr_code'] });
      }
    } catch { /* Some browsers expose the API without a working QR detector. */ }
    return null;
  }

  let currentMessage;
  function message(text, english) {
    currentMessage = { text, english };
    if (englishStatus && englishStatus.textContent !== english) englishStatus.textContent = english;
    if (englishStatus) englishStatus.hidden = ['id', 'vi'].includes(window.PatrolI18n?.getLocale());
    const translated = t(text);
    if (status.textContent !== translated) status.textContent = translated;
  }
  document.addEventListener('patrol:locale-changed', () => { if (currentMessage) message(currentMessage.text, currentMessage.english); });

  function edited(field, form) {
    // A waiting two-stage check-in carries the previous report in hidden inputs.
    if (form.id === 'handoff-recheck' && field.type === 'hidden' && !field.disabled) {
      return (field.name === 'note' && Boolean(field.value)) || (field.name === 'is_abnormal' && field.value === 'on');
    }
    if (!field.name || field.disabled || ['hidden', 'submit', 'button', 'reset', 'image'].includes(field.type)) return false;
    if (field.type === 'file') return field.files.length > 0;
    // Failed check-ins and issue actions can return populated fields as HTML defaults.
    if (field.name === 'note') return Boolean(field.value);
    if (field.name === 'is_abnormal') return field.checked;
    // A failed pest submission restores each selected answer as a checked HTML default.
    if (field.type === 'radio' && form.classList?.contains('pest-form')) return field.checked;
    if (field.type === 'checkbox' || field.type === 'radio') return field.checked !== field.defaultChecked;
    if (field.type === 'select-one') {
      const options = Array.from(field.options);
      const initial = options.filter(option => option.defaultSelected).pop() ||
        (field.size <= 1 ? options.find(option => !option.matches(':disabled')) : undefined);
      return options[field.selectedIndex] !== initial;
    }
    if (field.type === 'select-multiple') {
      return Array.from(field.options).some(option => option.selected !== option.defaultSelected);
    }
    return (field.tagName === 'INPUT' || field.tagName === 'TEXTAREA') && field.value !== field.defaultValue;
  }

  function hasDraft() {
    return Array.from(document.forms).some(form => form.method.toLowerCase() === 'post' &&
      Array.from(form.elements).some(field => edited(field, form)));
  }

  async function navigateToPoint(path, discardDraft = false) {
    const scale = path.startsWith('/scales/');
    if (scale || path.startsWith('/pest/')) {
      const form = document.querySelector(scale ? 'form[data-scales-scan]' : 'form[data-pest-scan]');
      const label = form?.elements.namedItem('label');
      try {
        if (!label || form.method.toLowerCase() !== 'post' ||
            form.action !== location.origin + (scale ? '/scales/scan' : '/pest/scan')) {
          throw new Error('scan form unavailable');
        }
        label.value = path;
        if (typeof form.requestSubmit === 'function') form.requestSubmit();
        else form.submit();
        if (discardDraft) window.PatrolOffline?.allowNavigation?.();
        dismiss();
      } catch {
        stopCamera();
        clearDestination();
        message(scale ? '請使用上方 SCAN 重新掃描磅秤。' : '請重新整理頁面，再用上方 SCAN 掃描病媒設備。', 'Refresh this page, then use SCAN to scan the equipment label.');
        close.focus();
      }
      return;
    }
    dismiss();
    // The offline helper may route to the generic shell; never follow another origin.
    const navigationGeneration = generation;
    const stillCurrent = () => generation === navigationGeneration && !isOpen() && !document.hidden;
    try {
      const route = window.PatrolOffline?.route;
      const destination = typeof route === 'function' ? await route(path) : path;
      if (!stillCurrent()) return;
      const url = new URL(destination || path, location.origin);
      if (url.origin !== location.origin) return;
      if (discardDraft) window.PatrolOffline?.allowNavigation?.();
      window.PatrolVoice?.armScan?.(url.pathname + url.search);
      location.assign(url.pathname + url.search + url.hash);
    } catch {
      // Normal confirmation remains available if the optional helper is unavailable.
      if (stillCurrent()) {
        if (discardDraft) window.PatrolOffline?.allowNavigation?.();
        window.PatrolVoice?.armScan?.(path);
        location.assign(path);
      }
    }
  }

  function clearDestination() {
    pendingPath = null;
    if (draftActions) draftActions.hidden = true;
  }

  function stopCamera() {
    ++generation;
    clearTimeout(timer);
    cancelNative?.();
    if (stream) {
      for (const track of stream.getTracks()) {
        track.removeEventListener('ended', onTrackEnd);
        track.stop();
      }
      stream = null;
    }
    video.pause();
    video.srcObject = null;
  }

  function dismiss() {
    stopCamera();
    clearDestination();
    if (isOpen()) {
      dismissedGeneration = generation;
      if (fallbackOpen) { closeFallback(); afterClose(); }
      else dialog.close();
    }
  }

  function active(run) {
    return run === generation && isOpen() && !document.hidden;
  }

  function failed(run, text, english) {
    if (!active(run)) return;
    stopCamera();
    message(text, english);
    retry.hidden = false;
  }

  async function begin() {
    stopCamera();
    clearDestination();
    const run = generation;
    const topEntry = ['header', 'desktop'].includes(opener?.getAttribute('data-qr-entry'));
    const shared = sharedAccess && topEntry;
    const equipmentPage = pestPage || scalesPage || shared;
    if (sharedAccess) {
      // The same dialog is also opened by the patrol-only dashboard and NEXT buttons.
      caption('#patrol-scanner-title [data-i18n]', shared ? '掃描現場標籤' : '掃描巡檢點');
      caption('#patrol-scanner-help [data-i18n]', shared ? '可掃描巡檢點、病媒設備或磅秤。' : '將鏡頭對準現場 QR Code。掃描成功後，請在確認頁核對點位並打卡。');
      caption('.scanner-fallback [data-i18n]', shared ? '手機內建相機只適用於巡檢點。設備請用上方 SCAN。' : '也可關閉此視窗，改用手機內建相機掃描標籤。');
    }
    openDialog();
    retry.hidden = true;
    if (document.querySelector('form[data-submitting="true"]')) {
      message('資料正在送出。請等候儲存完成後再掃描。', 'Saving. Please wait.');
      return;
    }
    if (!navigator.mediaDevices?.getUserMedia) {
      message(equipmentPage ? '此瀏覽器無法開啟相機。請改用支援相機的瀏覽器登入，再點選上方 SCAN。' : '此瀏覽器無法開啟相機。請用手機內建相機掃描巡檢點 QR Code。',
        equipmentPage ? 'Use a browser with camera access and tap SCAN.' : 'Use your phone’s Camera app to scan.');
      return;
    }
    message(equipmentPage ? '請允許此網站使用相機。' : '請允許使用相機，並將鏡頭對準巡檢點 QR Code。', 'Tap Allow to use the camera.');
    try {
      const acquired = await navigator.mediaDevices.getUserMedia({
        audio: false, video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }
      });
      if (!active(run)) {
        acquired.getTracks().forEach(track => track.stop());
        return;
      }
      stream = acquired;
      onTrackEnd = () => failed(run, '相機連線已中斷。請重新開啟相機。', 'Camera stopped. Tap Retry.');
      stream.getTracks().forEach(track => track.addEventListener('ended', onTrackEnd));
      video.srcObject = stream;
      await video.play();
      if (!active(run)) return;
    } catch (error) {
      const denied = error.name === 'NotAllowedError' || error.name === 'SecurityError';
      if (denied) {
        failed(run, equipmentPage ? '相機使用權限未開啟。請在瀏覽器設定中允許使用相機後重試。' : '相機使用權限未開啟。請在瀏覽器設定中允許使用相機後重試，或改用手機內建相機掃描。',
          'Allow camera access in your browser settings, then tap Retry.');
      } else {
        failed(run, '無法開啟相機。請確認裝置有相機，並關閉其他使用相機的程式後重試。',
          'Close other camera apps, then tap Retry.');
      }
      return;
    }

    let detector = await nativeDetector();
    if (!active(run)) return;
    let fallback;
    let backupRequested = false;
    let emptyFrames = 0;
    message(shared ? '請讓畫面中只出現一張 QR 標籤。' : scalesPage ? '請對準一張磅秤 QR 標籤，核對編號後再借用或歸還。' : pestPage ? '請對準病媒設備 QR Code，掃描後填寫檢查表。' : '請對準一張巡檢點 QR Code，掃到後會開啟打卡確認頁。', 'Point the camera at one QR code.');
    async function scan() {
      if (!active(run)) return;
      try {
        if (video.readyState >= 2 && video.videoWidth && video.videoHeight) {
          let values;
          if (detector) {
            try {
              const codes = await boundedNative(() => detector.detect(video));
              values = codes.map(code => code.format === 'qr_code' ? code.rawValue : null);
            } catch {
              detector = null;
            }
            if (!active(run)) return;
          }
          if (!detector) {
            fallback ||= await canvasReader();
            if (!active(run)) return;
            values = fallback();
          } else if (!values.length) {
            // Some cameras report QR support but keep returning []. Warm up
            // jsQR without blocking native reads, then sample one in three
            // misses. Never override a native multi-code or rejected result.
            if (!backupRequested && emptyFrames % 30 === 1) {
              backupRequested = true;
              canvasReader().then(reader => { fallback = reader; }, () => { backupRequested = false; });
            }
            if (fallback && emptyFrames % 3 === 2) {
              try { values = fallback(); }
              catch { fallback = null; backupRequested = false; } // Keep the working native detector.
            }
          }
          emptyFrames = values.length ? 0 : emptyFrames + 1;
          if (emptyFrames === 15) {
            message('請讓一張 QR 標籤完整入鏡，避開反光，稍微移動手機重新對焦。', 'Keep one whole QR code in view. Avoid glare and move the phone slightly to refocus.');
          }
          // Count labels before validation, even if the codes are identical
          // or only one belongs to this workspace.
          const path = values.length === 1 && confirmationPath(values[0], topEntry);
          if (path) {
            if (hasDraft()) {
              stopCamera();
              if (draftActions && keep && discard) {
                // Validation errors render the same check-in at its POST URL.
                const samePoint = location.pathname === path || location.pathname === path + '/confirm' ||
                  document.querySelector('[data-offline-checkin]')?.dataset.pointPath === path;
                discard.hidden = samePoint;
                draftActions.hidden = false;
                if (samePoint) {
                  message(path.startsWith('/pest/') ? '已開啟這份設備檢查表，請返回繼續填寫。' : '這是正在填寫的同一個點位，請返回表單繼續打卡。', 'This point is already open. Keep editing to finish your check-in.');
                } else {
                  pendingPath = path;
                  caption('[data-qr-discard] [data-i18n]', path.startsWith('/scales/') ? '放棄內容並前往磅秤借還' :
                    path.startsWith('/pest/') ? '放棄內容並前往病媒檢查表' : '放棄內容並前往巡檢點');
                  message(path.startsWith('/scales/') ? '已掃到磅秤。繼續會放棄尚未儲存的變更。' : path.startsWith('/pest/') ? '已掃到病媒設備。前往新設備會放棄目前尚未送出的內容。' : '已掃到巡檢點。目前頁面有尚未送出的內容，前往巡檢點會放棄這些內容。',
                    'Leave this page and discard your changes?');
                }
                keep.focus();
              } else {
                message('目前頁面有尚未送出的內容。請關閉掃描視窗，處理完畢後再掃描。',
                  'Close the scanner to finish your changes first.');
              }
              return;
            }
            await navigateToPoint(path);
            return;
          }
          if (values.length > 1) {
            message('畫面中有多張標籤，請靠近目標，一次只掃一張。', 'Scan one QR code at a time.');
          } else if (values.length) {
            const hint = shared ? '請掃描本站的巡檢點、病媒設備或磅秤標籤。' :
              sharedAccess ? '此處僅能掃描巡檢點。病媒設備與磅秤請用上方 SCAN。' :
              scalesPage ? '請掃描本站的磅秤 QR Code。' :
              pestOnly ? '請掃描本站的病媒設備 QR Code。' :
              '這張 QR Code 不是本站的巡檢點，請對準現場的巡檢點 QR Code。';
            message(hint, 'Wrong QR code. Scan a patrol point.');
          }
        }
      } catch {
        failed(run, equipmentPage ? '無法讀取相機畫面，請重新開啟相機。' : '無法讀取相機畫面。請重試，或用手機內建相機掃描巡檢點 QR Code。', 'Cannot read the camera. Tap Retry.');
        return;
      }
      if (active(run)) timer = setTimeout(scan, 200);
    }
    scan();
  }

  starts.forEach(button => {
    button.addEventListener('click', () => {
      if (isOpen()) return;
      opener = button;
      begin();
    });
    button.hidden = false;
    button.setAttribute('data-qr-ready', 'true');
  });
  retry.addEventListener('click', begin);
  close.addEventListener('click', dismiss);
  keep?.addEventListener('click', dismiss);
  discard?.addEventListener('click', async () => {
    if (!pendingPath || !isOpen() || document.hidden) return;
    const path = pendingPath;
    await navigateToPoint(path, true);
  });
  dialog.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
  function afterClose() {
    if (!isOpen()) {
      // Native dialog close is queued. An explicit dismiss already stopped this
      // scan; invalidating again can cancel its awaited offline destination.
      if (dismissedGeneration !== generation) stopCamera();
      clearDestination();
      if (!document.hidden) opener?.focus({ preventScroll: true });
    }
  }
  dialog.addEventListener('close', afterClose);
  document.addEventListener('keydown', fallbackKeys);
  document.addEventListener('focusin', event => {
    if (fallbackOpen && !dialog.contains(event.target)) close.focus({ preventScroll: true });
  });
  document.addEventListener('visibilitychange', () => { if (document.hidden) dismiss(); });
  window.addEventListener('pagehide', dismiss);
})();
