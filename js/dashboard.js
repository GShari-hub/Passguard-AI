import { analyzePassword } from './analyzer.js';
import { describeEntropy } from './entropy.js';
import { generatePassword } from './generator.js';

const $ = selector => document.querySelector(selector);
const passwordInput = $('#password-input');
const strengthColors = { green: '#39ff14', blue: '#8cff9a', amber: '#ffca72', red: '#ff7285' };
const dnaItems = [
  ['Uppercase', 'uppercase', '#a5ff69'],
  ['Lowercase', 'lowercase', '#39ff14'],
  ['Numbers', 'numbers', '#72f78c'],
  ['Symbols', 'symbols', '#25c96d']
];

let strengthChart;
let dnaChart;

function initializeCharts() {
  if (!window.Chart) {
    $('#strength-chart').setAttribute('aria-label', 'Charts are unavailable. The score and character counts remain available below.');
    $('#dna-chart').setAttribute('aria-label', 'Chart library unavailable. Character composition is listed below.');
    return;
  }
  Chart.defaults.color = '#9bb09b';
  Chart.defaults.font.family = 'Manrope, system-ui, sans-serif';
  strengthChart = new Chart($('#strength-chart'), {
    type: 'doughnut',
    data: { datasets: [{ data: [0, 100], backgroundColor: [strengthColors.green, '#1b2a1d'], borderWidth: 0, circumference: 180, rotation: 270, cutout: '82%' }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { enabled: false } }, animation: { duration: 350 } }
  });
  dnaChart = new Chart($('#dna-chart'), {
    type: 'bar',
    data: {
      labels: dnaItems.map(([label]) => label),
      datasets: [{ data: [0, 0, 0, 0], backgroundColor: dnaItems.map(([, , color]) => color), borderRadius: 4, maxBarThickness: 26 }]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: {
        x: { grid: { display: false }, border: { display: false }, ticks: { color: '#9bb09b', font: { size: 9 } } },
        y: { beginAtZero: true, grid: { color: 'rgba(115,170,121,.1)' }, border: { display: false }, ticks: { precision: 0, color: '#718675', font: { size: 9 } } }
      },
      plugins: { legend: { display: false }, tooltip: { backgroundColor: '#102014', titleColor: '#e9f4e8', bodyColor: '#b7c8b6' } }
    }
  });
}

function updateDna(analysis) {
  const legend = $('#dna-legend');
  legend.replaceChildren();
  dnaItems.forEach(([label, key, color]) => {
    const item = document.createElement('li');
    const marker = document.createElement('span');
    marker.className = 'legend-dot';
    marker.style.backgroundColor = color;
    const text = document.createElement('span');
    text.textContent = `${label}: ${analysis ? analysis.counts[key] : 0}`;
    item.append(marker, text);
    legend.append(item);
  });
  if (dnaChart) {
    dnaChart.data.datasets[0].data = dnaItems.map(([, key]) => analysis ? analysis.counts[key] : 0);
    dnaChart.update();
  }
}

function buildSignals(analysis) {
  const signals = [
    { bad: analysis.commonPassword, text: analysis.commonPassword ? 'Matches a short offline list of commonly used passwords.' : 'No exact match found in the built-in common-password list.' },
    { bad: analysis.dictionaryWord, text: analysis.dictionaryWord ? 'Contains a familiar word or phrase from a small offline word list.' : 'No familiar word detected by the limited offline word check.' },
    { bad: analysis.repeatedPattern || analysis.repeats >= Math.max(2, Math.floor(analysis.length / 3)), text: analysis.repeatedPattern ? 'Contains a repeated character sequence.' : analysis.repeats ? `${analysis.repeats} character${analysis.repeats === 1 ? '' : 's'} repeat; repetition can reduce variety.` : 'No repeated characters detected.' },
    { bad: analysis.sequential, text: analysis.sequential ? 'Contains a short ascending or descending letter/number sequence.' : 'No short letter or number sequence detected.' },
    { bad: analysis.keyboard, text: analysis.keyboard ? 'Contains a recognizable keyboard run.' : 'No known keyboard run detected.' },
    { bad: analysis.substitution, text: analysis.substitution ? 'A familiar word may be disguised with common character substitutions.' : 'No familiar-word substitution pattern detected.' }
  ];
  const list = $('#vulnerability-list');
  list.replaceChildren();
  signals.forEach(signal => {
    const item = document.createElement('li');
    item.className = signal.bad ? 'signal-bad' : 'signal-good';
    const icon = document.createElement('span');
    icon.className = 'signal-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = signal.bad ? '!' : '✓';
    item.append(icon, document.createTextNode(signal.text));
    list.append(item);
  });
  const risks = signals.filter(signal => signal.bad).length;
  $('#risk-count').textContent = risks ? `${risks} SIGNAL${risks === 1 ? '' : 'S'}` : 'NO MATCHES';
}

function buildRecommendations(analysis) {
  const recommendations = [];
  if (analysis.length < 14) recommendations.push('Use a longer password or passphrase; aim for at least 14 characters.');
  if (analysis.commonPassword || analysis.dictionaryWord || analysis.substitution) recommendations.push('Avoid familiar words, common passwords, and predictable character substitutions.');
  if (analysis.repeatedPattern || analysis.repeats) recommendations.push('Replace repeated characters or chunks with a more varied random sequence.');
  if (analysis.sequential || analysis.keyboard) recommendations.push('Avoid keyboard walks and consecutive letters or numbers.');
  if (Object.values(analysis.counts).filter(count => count > 0).length < 3) recommendations.push('Consider adding character variety, or use a longer randomly generated passphrase.');
  if (analysis.score < 60) recommendations.push('Generate a unique password below, and store it in a reputable password manager.');
  if (recommendations.length === 0) recommendations.push('Keep it unique to this account and store it in a reputable password manager.');
  recommendations.push('Turn on multi-factor authentication where available.');
  const list = $('#recommendation-list');
  list.replaceChildren();
  recommendations.forEach(recommendation => {
    const item = document.createElement('li');
    item.textContent = recommendation;
    list.append(item);
  });
}

function updateCrackEstimate(analysis) {
  const seconds = Math.pow(2, Math.min(analysis.entropy, 1024)) / 1e10;
  const hasPredictablePattern = analysis.commonPassword || analysis.dictionaryWord
    || analysis.repeatedPattern || analysis.sequential || analysis.keyboard || analysis.substitution
    || analysis.repeats >= Math.max(2, Math.floor(analysis.length / 3));
  let estimate;
  if (seconds < 1) estimate = 'less than a second';
  else if (seconds < 60) estimate = 'under a minute';
  else if (seconds < 3600) estimate = `${Math.round(seconds / 60)} minutes`;
  else if (seconds < 86400) estimate = `${Math.round(seconds / 3600)} hours`;
  else if (seconds < 31557600) estimate = `${Math.round(seconds / 86400)} days`;
  else if (seconds < 31557600 * 1000) estimate = `${Math.round(seconds / 31557600)} years`;
  else estimate = 'far beyond practical timescales';
  const caveat = hasPredictablePattern
    ? ' Detected patterns can make real guessing much faster.'
    : ' Human choices can make real guessing much faster.';
  $('#crack-estimate').textContent = `Illustrative raw search-space estimate only: ${estimate} at 10 billion guesses/second, assuming random selection and exhaustive search.${caveat} Not a guarantee.`;
}

function updateDashboard() {
  const password = passwordInput.value;
  if (!password) {
    $('#strength-label').textContent = 'Waiting for input';
    $('#score-value').textContent = '—';
    $('#gauge-score').textContent = '—';
    $('#score-summary').textContent = 'Enter a password to see a private, on-device assessment.';
    $('#score-progress').setAttribute('aria-valuenow', '0');
    $('#score-fill').style.width = '0%';
    $('#entropy-value').textContent = '—';
    $('#entropy-meter').setAttribute('aria-valuenow', '0');
    $('#entropy-fill').style.width = '0%';
    $('#entropy-explanation').textContent = 'Type a password to estimate the theoretical search space from its character set.';
    $('#crack-estimate').textContent = 'Illustrative crack-time estimate: unavailable until a password is entered.';
    $('#risk-count').textContent = 'AWAITING INPUT';
    $('#vulnerability-list').innerHTML = '<li class="empty-state">Enter a password to check for common weaknesses.</li>';
    $('#report-heading').textContent = 'Ready when you are';
    $('#report-detail').textContent = 'Your private security summary will appear here.';
    $('#recommendation-list').innerHTML = '<li>Use a unique password for every account.</li><li>Consider a reputable password manager and multi-factor authentication.</li>';
    if (strengthChart) {
      strengthChart.data.datasets[0].data = [0, 100];
      strengthChart.update();
    }
    updateDna(null);
    return;
  }

  const analysis = analyzePassword(password);
  const scoreColor = analysis.score >= 60 ? strengthColors.green : analysis.score >= 40 ? strengthColors.amber : strengthColors.red;
  $('#strength-label').textContent = analysis.strength;
  $('#strength-label').style.color = scoreColor;
  $('#score-value').textContent = analysis.score;
  $('#gauge-score').textContent = analysis.score;
  $('#score-summary').textContent = `${analysis.length} characters · ${Object.values(analysis.counts).filter(count => count > 0).length} character types · ${analysis.repeats} repeated characters`;
  $('#strength-chart').setAttribute('aria-label', `Strength score ${analysis.score} out of 100; ${analysis.strength}`);
  $('#score-progress').setAttribute('aria-valuenow', String(analysis.score));
  $('#score-fill').style.width = `${analysis.score}%`;
  $('#entropy-value').textContent = analysis.entropy.toFixed(1);
  $('#entropy-meter').setAttribute('aria-valuenow', String(Math.min(128, Math.round(analysis.entropy))));
  $('#entropy-fill').style.width = `${Math.min(100, analysis.entropy / 128 * 100)}%`;
  $('#entropy-explanation').textContent = describeEntropy(analysis.entropy);
  $('#report-heading').textContent = `${analysis.strength} password`;
  $('#report-detail').textContent = `Score ${analysis.score}/100 from an on-device estimate. This score cannot guarantee account security.`;
  if (strengthChart) {
    strengthChart.data.datasets[0].data = [analysis.score, 100 - analysis.score];
    strengthChart.data.datasets[0].backgroundColor = [scoreColor, '#1b2a1d'];
    strengthChart.update();
  }
  updateDna(analysis);
  buildSignals(analysis);
  buildRecommendations(analysis);
  updateCrackEstimate(analysis);
}

function showGeneratorError(message) {
  const error = $('#generator-error');
  error.textContent = message;
  error.hidden = false;
}

initializeCharts();
updateDna(null);
passwordInput.addEventListener('input', updateDashboard);
$('#toggle-visibility').addEventListener('click', event => {
  const button = event.currentTarget;
  const show = passwordInput.type === 'password';
  passwordInput.type = show ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(show));
  button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
});
$('#length-range').addEventListener('input', event => { $('#length-value').textContent = event.currentTarget.value; });
$('#generate-button').addEventListener('click', () => {
  $('#generator-error').hidden = true;
  $('#copy-status').textContent = '';
  const options = {
    uppercase: $('#include-upper').checked,
    lowercase: $('#include-lower').checked,
    numbers: $('#include-numbers').checked,
    symbols: $('#include-symbols').checked
  };
  try {
    const generated = generatePassword(Number($('#length-range').value), options);
    $('#generated-password').value = generated;
    $('#copy-button').disabled = false;
    $('#copy-status').textContent = 'Generated locally. It is not saved or sent.';
  } catch (error) {
    showGeneratorError(error.message);
    $('#generated-password').value = '';
    $('#copy-button').disabled = true;
  }
});
$('#copy-button').addEventListener('click', async () => {
  const generated = $('#generated-password').value;
  if (!generated) return;
  try {
    await navigator.clipboard.writeText(generated);
    $('#copy-status').textContent = 'Copied to clipboard. Clear it when you are done.';
  } catch {
    $('#copy-status').textContent = 'Clipboard access is unavailable. Select and copy the generated password manually.';
    $('#generated-password').focus();
    $('#generated-password').select();
  }
});
