/* ============================================
   ShadowHunter — Main JavaScript
   Sidebar toggle, chart init, and utilities
   ============================================ */

document.addEventListener('DOMContentLoaded', function () {
  initSidebar();
  initRiskChart();
  initSourceChart();
  initDomainValidation();
  initAutoAlertDismiss();
});

/* -------------------------------------------
   Sidebar Toggle (Mobile Responsive)
   ------------------------------------------- */
function initSidebar() {
  const sidebar = document.getElementById('sidebar');
  const sidebarToggle = document.getElementById('sidebarToggle');
  const sidebarClose = document.getElementById('sidebarClose');
  const sidebarOverlay = document.getElementById('sidebarOverlay');

  if (!sidebar) return; // Not on authenticated pages

  function openSidebar() {
    sidebar.classList.add('sidebar-open');
    if (sidebarOverlay) sidebarOverlay.classList.add('active');
    document.body.style.overflow = 'hidden';
  }

  function closeSidebar() {
    sidebar.classList.remove('sidebar-open');
    if (sidebarOverlay) sidebarOverlay.classList.remove('active');
    document.body.style.overflow = '';
  }

  if (sidebarToggle) {
    sidebarToggle.addEventListener('click', openSidebar);
  }

  if (sidebarClose) {
    sidebarClose.addEventListener('click', closeSidebar);
  }

  if (sidebarOverlay) {
    sidebarOverlay.addEventListener('click', closeSidebar);
  }

  // Close sidebar on escape key
  document.addEventListener('keydown', function(e) {
    if (e.key === 'Escape' && sidebar.classList.contains('sidebar-open')) {
      closeSidebar();
    }
  });

  // Close sidebar when window resizes above mobile breakpoint
  window.addEventListener('resize', function() {
    if (window.innerWidth >= 992) {
      closeSidebar();
    }
  });
}

/* -------------------------------------------
   Auto-dismiss Django message alerts after 5s
   ------------------------------------------- */
function initAutoAlertDismiss() {
  const alerts = document.querySelectorAll('.cyber-alert');
  alerts.forEach(function(alert) {
    setTimeout(function() {
      if (alert && alert.parentNode) {
        alert.style.transition = 'opacity 0.5s, transform 0.5s';
        alert.style.opacity = '0';
        alert.style.transform = 'translateY(-10px)';
        setTimeout(function() {
          if (alert.parentNode) alert.parentNode.removeChild(alert);
        }, 500);
      }
    }, 5000);
  });
}

/* -------------------------------------------
   Risk Distribution Doughnut Chart
   ------------------------------------------- */
function initRiskChart() {
  const canvas = document.getElementById('riskChart');
  if (!canvas) return;

  const low = parseInt(canvas.dataset.low) || 0;
  const medium = parseInt(canvas.dataset.medium) || 0;
  const high = parseInt(canvas.dataset.high) || 0;
  const critical = parseInt(canvas.dataset.critical) || 0;

  const ctx = canvas.getContext('2d');

  new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: ['Low', 'Medium', 'High', 'Critical'],
      datasets: [{
        data: [low, medium, high, critical],
        backgroundColor: [
          'rgba(16, 185, 129, 0.75)',
          'rgba(245, 158, 11, 0.75)',
          'rgba(249, 115, 22, 0.75)',
          'rgba(239, 68, 68, 0.75)'
        ],
        borderColor: [
          'rgba(16, 185, 129, 1)',
          'rgba(245, 158, 11, 1)',
          'rgba(249, 115, 22, 1)',
          'rgba(239, 68, 68, 1)'
        ],
        borderWidth: 1.5,
        hoverOffset: 4,
        spacing: 2
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '55%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: {
            color: '#9ca3b8',
            padding: 10,
            font: {
              family: "'Inter', sans-serif",
              size: 11,
              weight: '500'
            },
            usePointStyle: true,
            pointStyleWidth: 8,
            boxWidth: 7
          }
        },
        title: {
          display: false
        }
      }
    }
  });
}

/* -------------------------------------------
   Source Distribution Bar Chart
   ------------------------------------------- */
function initSourceChart() {
  const canvas = document.getElementById('sourceChart');
  if (!canvas) return;

  const wayback = parseInt(canvas.dataset.wayback) || 0;
  const javascript = parseInt(canvas.dataset.javascript) || 0;
  const ctLogs = parseInt(canvas.dataset.ctLogs) || 0;

  const ctx = canvas.getContext('2d');

  new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['Wayback', 'JavaScript', 'CT Logs'],
      datasets: [{
        label: 'Endpoints',
        data: [wayback, javascript, ctLogs],
        backgroundColor: [
          'rgba(99, 102, 241, 0.65)',
          'rgba(245, 158, 11, 0.65)',
          'rgba(16, 185, 129, 0.65)'
        ],
        borderColor: [
          'rgba(99, 102, 241, 1)',
          'rgba(245, 158, 11, 1)',
          'rgba(16, 185, 129, 1)'
        ],
        borderWidth: 1.5,
        borderRadius: 6,
        barPercentage: 0.5,
        categoryPercentage: 0.65
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: {
          beginAtZero: true,
          ticks: {
            color: '#5c6478',
            font: { family: "'Inter', sans-serif", size: 10 },
            stepSize: 1,
            padding: 4
          },
          grid: {
            color: 'rgba(99, 102, 241, 0.06)',
            drawBorder: false
          },
          border: { display: false }
        },
        x: {
          ticks: {
            color: '#9ca3b8',
            font: { family: "'Inter', sans-serif", size: 10 },
            padding: 4
          },
          grid: { display: false },
          border: { display: false }
        }
      },
      plugins: {
        legend: { display: false },
        title: { display: false }
      }
    }
  });
}

/* -------------------------------------------
   Target Input Validation (Domain / IP / Localhost)
   ------------------------------------------- */
function initDomainValidation() {
  const form = document.getElementById('scanForm');
  if (!form) return;

  const domainInput = form.querySelector('input[name="domain"]');
  if (!domainInput) return;

  form.addEventListener('submit', function (e) {
    const target = domainInput.value.trim();

    if (!isValidTarget(target)) {
      e.preventDefault();
      showValidationError(
        domainInput,
        'Please enter a valid target — domain (example.com), IP (192.168.1.1), or localhost, with optional port (:8080)'
      );
      return false;
    }

    clearValidationError(domainInput);
  });

  domainInput.addEventListener('input', function () {
    clearValidationError(domainInput);
  });
}

function isValidTarget(input) {
  if (!input || input.length === 0) return false;
  // Strip protocol prefix and trailing path
  input = input.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');

  // IPv4 address with optional port: 192.168.1.1 or 192.168.1.1:8080
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$/;
  if (ipv4Regex.test(input)) {
    // Validate each octet is 0-255
    const host = input.split(':')[0];
    const octets = host.split('.');
    return octets.every(function (o) { return parseInt(o, 10) >= 0 && parseInt(o, 10) <= 255; });
  }

  // "localhost" with optional port: localhost or localhost:3000
  const localhostRegex = /^localhost(:\d{1,5})?$/i;
  if (localhostRegex.test(input)) return true;

  // Standard hostname / domain with optional port: example.com or sub.example.com:8443
  const domainRegex = /^(?!-)[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(:\d{1,5})?$/;
  return domainRegex.test(input);
}

function showValidationError(input, message) {
  clearValidationError(input);
  input.classList.add('is-invalid');
  const errorDiv = document.createElement('div');
  errorDiv.className = 'invalid-feedback';
  errorDiv.textContent = message;
  errorDiv.style.color = '#ef4444';
  errorDiv.style.display = 'block';
  input.parentNode.appendChild(errorDiv);
}

function clearValidationError(input) {
  input.classList.remove('is-invalid');
  const existing = input.parentNode.querySelector('.invalid-feedback');
  if (existing) existing.remove();
}
