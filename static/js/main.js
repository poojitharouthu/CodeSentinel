(function () {
  // ----- upload dropzone -----
  const dz = document.getElementById('dropzone');
  const input = document.getElementById('project');

  function showName() {
    const label = document.getElementById('file-name');
    if (label) {
      label.textContent = input.files[0] ? input.files[0].name : 'Drop a .py or .zip here, or click to browse';
    }
  }

  if (dz && input) {
    dz.addEventListener('click', () => input.click());
    ['dragenter', 'dragover'].forEach(e => dz.addEventListener(e, ev => { ev.preventDefault(); dz.classList.add('drag'); }));
    ['dragleave', 'drop'].forEach(e => dz.addEventListener(e, ev => { ev.preventDefault(); dz.classList.remove('drag'); }));
    dz.addEventListener('drop', ev => {
      if (ev.dataTransfer.files.length) { input.files = ev.dataTransfer.files; showName(); }
    });
    input.addEventListener('change', showName);
  }

  // ----- scan button spinner -----
  const form = document.getElementById('scan-form');
  if (form) {
    form.addEventListener('submit', () => {
      const b = document.getElementById('scan-btn');
      b.disabled = true;
      b.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Scanning...';
    });
  }

  // ----- count-up animation for numbers -----
  document.querySelectorAll('[data-count]').forEach(el => {
    const target = parseInt(el.dataset.count, 10);
    if (isNaN(target) || target === 0) return;
    const duration = 700;
    const start = performance.now();
    el.textContent = '0';
    function tick(now) {
      const p = Math.min((now - start) / duration, 1);
      el.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  });
})();