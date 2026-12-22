(function () {
  const COLORS = { CRITICAL: '#16161a', HIGH: '#ff5a1f', MEDIUM: '#ff9a76', LOW: '#ffcdb9', INFO: '#d9d9de' };
  const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

  // ----- semicircle gauge -----
  const gauge = document.getElementById('gaugeChart');
  if (gauge && window.Chart) {
    const values = JSON.parse(gauge.dataset.values);
    const total = values.reduce((a, b) => a + b, 0);
    new Chart(gauge, {
      type: 'doughnut',
      data: {
        labels: ORDER.map(s => s.charAt(0) + s.slice(1).toLowerCase()),
        datasets: [{
          data: total ? values : [1],
          backgroundColor: total ? ORDER.map(s => COLORS[s]) : ['#bfe8cc'],
          borderWidth: 0,
          borderRadius: total ? 6 : 0,
          spacing: total ? 2 : 0,
        }],
      },
      options: {
        rotation: -90,
        circumference: 180,
        cutout: '72%',
        responsive: true,
        maintainAspectRatio: true,
        aspectRatio: 2,
        plugins: { legend: { display: false }, tooltip: { enabled: total > 0 } },
      },
    });
  }

  // ----- finding overview tabs (All / Code / Secrets / Dependencies) -----
  const overview = document.getElementById('overview');
  if (overview) {
    const groups = JSON.parse(overview.dataset.groups);
    const tabs = overview.querySelectorAll('.seg');
    const blocks = overview.querySelectorAll('.sev-block');
    const empty = document.getElementById('sev-empty');

    function render(name) {
      const counts = groups[name] || {};
      let total = 0;
      blocks.forEach(b => {
        const n = counts[b.dataset.sev] || 0;
        total += n;
        b.style.flex = n + ' 1 0%';
        b.querySelector('.n').textContent = n;
        b.classList.toggle('is-empty', n === 0);
      });
      empty.classList.toggle('d-none', total !== 0);
    }

    tabs.forEach(tab => tab.addEventListener('click', () => {
      tabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      render(tab.dataset.group);
    }));
  }
})();