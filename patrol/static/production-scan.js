(() => {
  const dialog = document.getElementById('production-scanner');
  if (!dialog || typeof dialog.showModal !== 'function') return;

  const video = dialog.querySelector('video');
  const status = dialog.querySelector('[data-scan-status]');
  const scanPrompt = Array.from(status.childNodes);
  const retry = dialog.querySelector('[data-scan-retry]');
  const jobPrefix = dialog.dataset.job.split('QR_TOKEN')[0];
  let decoderPromise;
  let stream;
  let timer;
  let attempt = 0;

  function destination(raw) {
    if (typeof raw !== 'string') return null;
    // Compare the original QR text so URL normalization cannot turn an unrelated link into a match.
    const path = raw.startsWith(location.origin + '/') ? raw.slice(location.origin.length) : raw;
    if (path === dialog.dataset.entry) return path;
    if (path.startsWith(jobPrefix) && /^[A-Za-z0-9_-]{1,100}$/.test(path.slice(jobPrefix.length))) return path;
    return null;
  }

  function stopCamera() {
    attempt++;
    clearTimeout(timer);
    if (stream) {
      for (const track of stream.getTracks()) track.stop();
      stream = null;
    }
    video.pause();
    video.srcObject = null;
  }

  function dismiss() {
    stopCamera();
    if (dialog.open) dialog.close();
  }

  function loadDecoder() {
    if (typeof window.jsQR === 'function') return Promise.resolve(window.jsQR);
    if (!decoderPromise) {
      decoderPromise = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = dialog.dataset.decoder;
        script.onload = () => typeof window.jsQR === 'function' ? resolve(window.jsQR) : reject();
        script.onerror = reject;
        document.head.append(script);
      }).catch(() => {
        decoderPromise = null;
        throw new Error('decoder');
      });
    }
    return decoderPromise;
  }

  async function start() {
    stopCamera();
    const current = attempt;
    if (!dialog.open) dialog.showModal();
    retry.hidden = true;
    status.textContent = '請允許此網站使用相機。(Vui lòng cho phép trang web này sử dụng camera.)';

    function fail(message) {
      if (current !== attempt) return;
      stopCamera();
      status.textContent = message;
      retry.hidden = false;
    }
    if (!navigator.mediaDevices?.getUserMedia) {
      fail('此瀏覽器無法開啟相機。(Trình duyệt này không thể mở camera.)');
      return;
    }
    try {
      const acquired = await navigator.mediaDevices.getUserMedia({
        audio: false, video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 } }
      });
      if (current !== attempt) {
        acquired.getTracks().forEach(track => track.stop());
        return;
      }
      stream = acquired;
      for (const track of stream.getVideoTracks()) {
        track.addEventListener('ended', () => fail('相機已中斷，請重新開啟。(Camera đã ngắt kết nối. Vui lòng mở lại.)'), { once: true });
      }
      video.srcObject = acquired;
      await video.play();
    } catch (error) {
      const denied = error.name === 'NotAllowedError' || error.name === 'SecurityError';
      fail(denied
        ? '相機權限未開啟。請在瀏覽器設定中允許使用相機。(Chưa cấp quyền sử dụng camera. Vui lòng cho phép sử dụng camera trong phần cài đặt trình duyệt.)'
        : '無法開啟相機，請確認鏡頭可供使用。(Không thể mở camera. Vui lòng kiểm tra xem camera có sẵn sàng để sử dụng không.)');
      return;
    }
    if (current !== attempt) return;

    try {
      const decode = await loadDecoder();
      if (current !== attempt) return;
      const canvas = document.createElement('canvas');
      const context = canvas.getContext('2d', { willReadFrequently: true });
      if (!context) throw new Error('canvas');
      status.replaceChildren(...scanPrompt);
      function read() {
        if (current !== attempt) return;
        try {
          if (video.readyState >= 2 && video.videoWidth && video.videoHeight) {
            const scale = Math.min(1, 960 / Math.max(video.videoWidth, video.videoHeight));
            const width = Math.max(1, Math.round(video.videoWidth * scale));
            const height = Math.max(1, Math.round(video.videoHeight * scale));
            if (canvas.width !== width) canvas.width = width;
            if (canvas.height !== height) canvas.height = height;
            context.drawImage(video, 0, 0, width, height);
            const result = decode(context.getImageData(0, 0, width, height).data, width, height);
            if (result) {
              const path = destination(result.data);
              if (path) {
                dismiss();
                if (draftForms.size && !window.confirm('畫面有尚未送出的內容。要離開並開啟掃描結果嗎？(Bạn còn dữ liệu chưa gửi. Bạn có muốn rời trang này để mở kết quả quét không?)')) return;
                location.assign(path);
                return;
              }
              status.textContent = '請掃描本站的製造報工 QR Code。(Vui lòng quét mã QR báo công sản xuất của trang web này.)';
            }
          }
          timer = setTimeout(read, 160);
        } catch {
          fail('無法讀取相機畫面，請重新開啟。(Không thể đọc hình ảnh từ camera. Vui lòng mở lại camera.)');
        }
      }
      read();
    } catch {
      fail('無法載入 QR Code 辨識功能，請重試。(Không thể tải chức năng nhận diện mã QR. Vui lòng thử lại.)');
    }
  }

  const draftForms = new Set();
  document.addEventListener('input', event => {
    if (event.target.form?.method === 'post') draftForms.add(event.target.form);
  });
  for (const button of document.querySelectorAll('[data-production-scan]')) {
    button.hidden = false;
    button.addEventListener('click', start);
  }
  retry.addEventListener('click', start);
  dialog.querySelector('[data-scan-close]').addEventListener('click', dismiss);
  dialog.addEventListener('cancel', dismiss);
  dialog.addEventListener('close', () => { if (!dialog.open) stopCamera(); });
  document.addEventListener('visibilitychange', () => { if (document.hidden) dismiss(); });
  window.addEventListener('pagehide', dismiss);
})();
