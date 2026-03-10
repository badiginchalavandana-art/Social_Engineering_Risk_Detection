/**
 * SERD v5 — charts.js
 * Live Chart.js charts: risk doughnut, attack bar, hourly line
 * Fetches from /analytics and updates every 5 seconds
 */

Chart.defaults.color        = '#5c6b8a';
Chart.defaults.font.family  = "'IBM Plex Mono', monospace";
Chart.defaults.font.size    = 10;

let chRisk, chAtk, chHour;

const PALETTE = {
  red:    '#ff4466', yellow: '#ffb830', green:  '#00d68f',
  cyan:   '#00f0c8', blue:   '#4d8aff', purple: '#c084fc',
  orange: '#ff7849',
};

/* ── Initialise empty charts on page load ─────────────── */
function initCharts() {
  // Risk Distribution — Doughnut
  chRisk = new Chart(document.getElementById('cRisk'), {
    type: 'doughnut',
    data: {
      labels:   ['High', 'Medium', 'Low'],
      datasets: [{
        data:            [0, 0, 0],
        backgroundColor: [`${PALETTE.red}38`, `${PALETTE.yellow}38`, `${PALETTE.green}38`],
        borderColor:     [PALETTE.red, PALETTE.yellow, PALETTE.green],
        borderWidth:     1.5,
        hoverOffset:     6,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: '62%',
      plugins: {
        legend: { position: 'right', labels: { color: '#5c6b8a', boxWidth: 9, padding: 10 } }
      }
    }
  });

  // Attack Types — Horizontal Bar
  chAtk = new Chart(document.getElementById('cAtk'), {
    type: 'bar',
    data: {
      labels:   [],
      datasets: [{
        data:            [],
        backgroundColor: [
          `${PALETTE.cyan}30`,`${PALETTE.blue}30`,`${PALETTE.red}30`,
          `${PALETTE.purple}30`,`${PALETTE.yellow}30`,`${PALETTE.orange}30`,`${PALETTE.green}30`,
        ],
        borderColor: [PALETTE.cyan, PALETTE.blue, PALETTE.red, PALETTE.purple, PALETTE.yellow, PALETTE.orange, PALETTE.green],
        borderWidth: 1.5, borderRadius: 4,
      }]
    },
    options: {
      indexAxis: 'y',
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: 'rgba(255,255,255,.03)' }, beginAtZero: true },
        y: { grid: { color: 'rgba(255,255,255,.03)' } },
      }
    }
  });

  // Hourly Volume — Area Line
  const hours = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, '0') + ':00');
  chHour = new Chart(document.getElementById('cHour'), {
    type: 'line',
    data: {
      labels:   hours,
      datasets: [{
        label:           'Threats',
        data:            new Array(24).fill(0),
        borderColor:     PALETTE.cyan,
        backgroundColor: 'rgba(0,240,200,.08)',
        borderWidth:     1.8,
        pointRadius:     2.5,
        pointBackgroundColor: PALETTE.cyan,
        fill:            true,
        tension:         0.4,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: {
          grid: { color: 'rgba(255,255,255,.03)' },
          ticks: { maxTicksLimit: 8, maxRotation: 0 },
        },
        y: { grid: { color: 'rgba(255,255,255,.03)' }, beginAtZero: true },
      }
    }
  });
}

/* ── Update charts from /analytics data ──────────────── */
function updateCharts(data) {
  // Risk doughnut
  if (chRisk) {
    const rc = data.risk_counts || {};
    chRisk.data.datasets[0].data = [rc.High || 0, rc.Medium || 0, rc.Low || 0];
    chRisk.update('none');
  }

  // Attack types bar
  if (chAtk) {
    const ac     = data.attack_counts || {};
    const sorted = Object.entries(ac).sort((a, b) => b[1] - a[1]);
    chAtk.data.labels                   = sorted.map(([k]) => k);
    chAtk.data.datasets[0].data         = sorted.map(([, v]) => v);
    chAtk.update('none');
  }

  // Hourly line
  if (chHour) {
    const hc = data.hourly || {};
    chHour.data.datasets[0].data = Array.from({ length: 24 }, (_, i) =>
      hc[String(i).padStart(2, '0')] || 0
    );
    chHour.update('none');
  }
}

// Boot
document.addEventListener('DOMContentLoaded', initCharts);
