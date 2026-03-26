// ============================================================
// OSINT Hub - Main Application JavaScript
// Based on APIs from github.com/cipher387/API-s-for-OSINT
// ============================================================

// --- Navigation ---
const navItems = document.querySelectorAll('.nav-item');
const pages = document.querySelectorAll('.page');
const pageTitle = document.getElementById('pageTitle');
const menuToggle = document.getElementById('menuToggle');
const sidebar = document.getElementById('sidebar');

let overlay = document.createElement('div');
overlay.className = 'sidebar-overlay';
document.body.appendChild(overlay);

menuToggle.addEventListener('click', () => {
  sidebar.classList.toggle('open');
  overlay.classList.toggle('active');
});

overlay.addEventListener('click', () => {
  sidebar.classList.remove('open');
  overlay.classList.remove('active');
});

function navigateTo(pageId) {
  pages.forEach(p => p.classList.remove('active'));
  navItems.forEach(n => n.classList.remove('active'));
  const target = document.getElementById('page-' + pageId);
  if (target) target.classList.add('active');
  const navEl = document.querySelector(`.nav-item[data-page="${pageId}"]`);
  if (navEl) {
    navEl.classList.add('active');
    pageTitle.textContent = navEl.textContent.trim();
  }
  sidebar.classList.remove('open');
  overlay.classList.remove('active');
  window.scrollTo(0, 0);
}

navItems.forEach(item => {
  item.addEventListener('click', (e) => {
    e.preventDefault();
    navigateTo(item.dataset.page);
  });
});

document.querySelectorAll('.tool-card[data-target]').forEach(card => {
  card.addEventListener('click', () => navigateTo(card.dataset.target));
});

// --- Utilities ---
function setResult(id, html) {
  const el = document.getElementById(id);
  if (el) el.innerHTML = html;
}

function loadingResult(id) {
  setResult(id, `<span class="spinner"></span><span class="loading-text">Fetching data...</span>`);
}

function errorResult(id, msg) {
  setResult(id, `<span style="color:var(--red)"><i class="fas fa-exclamation-triangle"></i> ${msg}</span>`);
}

function row(key, val, cls = '') {
  return `<div class="result-row"><span class="result-key">${key}</span><span class="result-val ${cls}">${val}</span></div>`;
}

function section(title, content) {
  return `<div class="result-section"><div class="result-section-title">${title}</div>${content}</div>`;
}

function getKey(name) {
  return localStorage.getItem('osint_key_' + name) || '';
}

// --- API Key Manager ---
function saveKey(name) {
  const val = document.getElementById('key-' + name).value.trim();
  if (val) {
    localStorage.setItem('osint_key_' + name, val);
    setResult('key-status', `<span style="color:var(--green)"><i class="fas fa-check"></i> Key for <strong>${name}</strong> saved locally.</span>`);
  } else {
    localStorage.removeItem('osint_key_' + name);
    setResult('key-status', `<span style="color:var(--yellow)"><i class="fas fa-trash"></i> Key for <strong>${name}</strong> removed.</span>`);
  }
}

// Load saved keys on page load
window.addEventListener('load', () => {
  ['virustotal', 'numverify', 'hibp', 'abuseipdb', 'aviationstack', 'urlscan', 'etherscan', 'shodan'].forEach(k => {
    const saved = getKey(k);
    const el = document.getElementById('key-' + k);
    if (el && saved) el.value = saved;
  });
});

// ============================================================
// IP / DOMAIN LOOKUP
// ============================================================
let currentIPTab = 'ipquery';

function setIPTab(btn, api) {
  document.querySelectorAll('#page-ip-lookup .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentIPTab = api;
}

async function lookupIP() {
  const q = document.getElementById('ipInput').value.trim();
  if (!q) return;
  loadingResult('ip-result');

  try {
    if (currentIPTab === 'ipquery') {
      // IPQuery.io - FREE
      const r = await fetch(`https://api.ipquery.io/${encodeURIComponent(q)}`);
      const d = await r.json();
      let html = section('IPQuery.io', 
        row('IP', d.ip || q) +
        row('ISP', d.isp?.isp || d.isp?.org || 'N/A') +
        row('ASN', d.isp?.asn || 'N/A') +
        row('Country', (d.location?.country || 'N/A') + ' ' + (d.location?.country_code || '')) +
        row('City', d.location?.city || 'N/A') +
        row('State', d.location?.state || 'N/A') +
        row('ZIP', d.location?.zipcode || 'N/A') +
        row('Lat/Lon', `${d.location?.latitude || 'N/A'}, ${d.location?.longitude || 'N/A'}`) +
        row('Timezone', d.location?.timezone || 'N/A') +
        row('Is VPN', d.risk?.is_vpn ? '<span class="bad">Yes</span>' : '<span class="good">No</span>') +
        row('Is Proxy', d.risk?.is_proxy ? '<span class="bad">Yes</span>' : '<span class="good">No</span>') +
        row('Is Tor', d.risk?.is_tor ? '<span class="bad">Yes</span>' : '<span class="good">No</span>') +
        row('Risk Score', d.risk?.risk_score !== undefined ? d.risk.risk_score : 'N/A')
      );
      setResult('ip-result', html);

    } else if (currentIPTab === 'bgpview') {
      // BGPView - FREE
      const r = await fetch(`https://api.bgpview.io/ip/${encodeURIComponent(q)}`);
      const d = await r.json();
      const data = d.data || {};
      const rir = data.rir_allocation || {};
      const prefixes = data.prefixes || [];
      let html = section('BGPView', 
        row('IP', data.ip || q) +
        row('RIR', rir.rir_name || 'N/A') +
        row('Prefix', rir.prefix || 'N/A') +
        row('Country', rir.country_code || 'N/A') +
        row('Allocation', rir.date_allocated || 'N/A')
      );
      if (prefixes.length) {
        let phtml = '';
        prefixes.slice(0, 3).forEach(p => {
          phtml += row('Prefix', p.prefix || 'N/A') +
            row('AS Name', p.asn?.name || 'N/A') +
            row('ASN', p.asn?.asn || 'N/A') +
            row('Country', p.asn?.country_code || 'N/A') + '<hr style="border-color:var(--border);margin:6px 0">';
        });
        html += section(`BGP Prefixes (${prefixes.length} found)`, phtml);
      }
      setResult('ip-result', html);

    } else if (currentIPTab === 'domainsdb') {
      // DomainsDB - FREE
      const r = await fetch(`https://api.domainsdb.info/v1/domains/search?domain=${encodeURIComponent(q)}&limit=10`);
      const d = await r.json();
      if (!d.domains || d.domains.length === 0) {
        setResult('ip-result', row('Result', 'No domains found for this query', 'warn'));
        return;
      }
      let html = section(`DomainsDB — ${d.total || d.domains.length} domains found`, '');
      d.domains.slice(0, 10).forEach(dom => {
        html += row('Domain', dom.domain) +
          row('Created', dom.create_date || 'N/A') +
          row('Updated', dom.update_date || 'N/A') +
          '<hr style="border-color:var(--border);margin:6px 0">';
      });
      setResult('ip-result', html);
    }
  } catch (e) {
    errorResult('ip-result', 'Request failed: ' + e.message + '. This may be a CORS issue — try a backend proxy.');
  }
}

// ============================================================
// PHONE LOOKUP
// ============================================================
async function lookupPhone() {
  const q = document.getElementById('phoneInput').value.trim();
  if (!q) return;
  loadingResult('phone-result');

  try {
    // Veriphone - 1000 requests/month FREE
    const apiKey = document.getElementById('numverifyKey').value.trim() || getKey('numverify');
    // Try Veriphone first (free)
    const r = await fetch(`https://api.veriphone.io/v2/verify?phone=${encodeURIComponent(q)}&key=test`);
    const d = await r.json();
    let html = section('Veriphone', 
      row('Phone', d.phone || q) +
      row('Valid', d.phone_valid ? '<span class="good">Yes</span>' : '<span class="bad">No</span>') +
      row('Type', d.phone_type || 'N/A') +
      row('Country', d.country || 'N/A') +
      row('Country Code', d.country_code || 'N/A') +
      row('International', d.international_number || 'N/A') +
      row('Local', d.local_number || 'N/A') +
      row('E164', d.e164 || 'N/A') +
      row('Carrier', d.carrier || 'N/A')
    );
    if (apiKey) {
      html += `<div style="color:var(--text-muted);font-size:0.8rem;margin-top:10px">💡 Numverify key detected — for deeper lookup use <a href="https://numverify.com" target="_blank" style="color:var(--accent)">numverify.com API</a> directly.</div>`;
    }
    setResult('phone-result', html);
  } catch (e) {
    errorResult('phone-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// EMAIL LOOKUP
// ============================================================
let currentEmailTab = 'eva';

function setEmailTab(btn, api) {
  document.querySelectorAll('#page-email-lookup .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentEmailTab = api;
}

async function lookupEmail() {
  const q = document.getElementById('emailInput').value.trim();
  if (!q) return;
  loadingResult('email-result');

  try {
    if (currentEmailTab === 'eva') {
      // EVA - FREE
      const r = await fetch(`https://api.eva.pingutil.com/email?email=${encodeURIComponent(q)}`);
      const d = await r.json();
      const s = d.data || {};
      let html = section('EVA (pingutil)', 
        row('Email', s.email || q) +
        row('Deliverable', s.deliverable ? '<span class="good">Yes</span>' : '<span class="bad">No</span>') +
        row('Valid Syntax', s.valid_syntax ? '<span class="good">Yes</span>' : '<span class="bad">No</span>') +
        row('Disposable', s.disposable ? '<span class="bad">Yes (temp email)</span>' : '<span class="good">No</span>') +
        row('Webmail', s.webmail ? 'Yes' : 'No') +
        row('Spam', s.spam ? '<span class="bad">Yes</span>' : '<span class="good">No</span>') +
        row('Domain', s.domain || 'N/A') +
        row('MX Record', s.mx_record || 'N/A')
      );
      setResult('email-result', html);

    } else if (currentEmailTab === 'kickbox') {
      // Kickbox open endpoint - FREE
      const r = await fetch(`https://open.kickbox.com/v1/disposable/${encodeURIComponent(q.split('@')[1] || q)}`);
      const d = await r.json();
      let html = section('Kickbox (Disposable Check)',
        row('Domain', q.split('@')[1] || q) +
        row('Disposable', d.disposable ? '<span class="bad">Yes — This is a temporary/disposable email domain</span>' : '<span class="good">No — Not a disposable domain</span>')
      );
      setResult('email-result', html);

    } else if (currentEmailTab === 'facha') {
      // FachaAPI - FREE
      const domain = q.includes('@') ? q.split('@')[1] : q;
      const r = await fetch(`https://api.facha.dev/v1/tempmail/check?domain=${encodeURIComponent(domain)}`);
      const d = await r.json();
      let html = section('FachaAPI (Temp Mail Check)',
        row('Domain', domain) +
        row('Is Temp Email', d.isTempEmail ? '<span class="bad">Yes — Temporary/Disposable</span>' : '<span class="good">No — Legitimate domain</span>')
      );
      setResult('email-result', html);
    }
  } catch (e) {
    errorResult('email-result', 'Request failed: ' + e.message + '. Check CORS settings or use a proxy.');
  }
}

// ============================================================
// WHOIS
// ============================================================
async function lookupWhois() {
  const q = document.getElementById('whoisInput').value.trim();
  if (!q) return;
  loadingResult('whois-result');

  try {
    // IP2Whois - 500/month FREE
    const r = await fetch(`https://api.ip2whois.com/v2?key=free&domain=${encodeURIComponent(q)}`);
    const d = await r.json();
    let html = section('IP2Whois (Free tier)',
      row('Domain', d.domain || q) +
      row('Registrar', d.registrar?.name || 'N/A') +
      row('Registrar URL', d.registrar?.url || 'N/A') +
      row('IANA ID', d.registrar?.iana_id || 'N/A') +
      row('Created', d.create_date || 'N/A') +
      row('Updated', d.update_date || 'N/A') +
      row('Expires', d.expire_date || 'N/A') +
      row('Status', d.status || 'N/A') +
      row('Country', d.registrant?.country || d.admin?.country || 'N/A') +
      row('Org', d.registrant?.organization || d.admin?.organization || 'N/A') +
      row('DNSSEC', d.dnssec || 'N/A')
    );
    if (d.nameservers && d.nameservers.length) {
      html += section('Nameservers', d.nameservers.map(ns => row('NS', ns)).join(''));
    }
    setResult('whois-result', html);
  } catch (e) {
    errorResult('whois-result', 'Request failed: ' + e.message + '. Add your IP2Whois API key for better results.');
  }
}

// ============================================================
// GEO IP
// ============================================================
async function lookupGeoIP() {
  const q = document.getElementById('geoipInput').value.trim() || '';
  loadingResult('geoip-result');

  try {
    // ip-api.com FREE
    const url = q ? `http://ip-api.com/json/${encodeURIComponent(q)}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query,mobile,proxy,hosting` : `http://ip-api.com/json/?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query,mobile,proxy,hosting`;
    const r = await fetch(url);
    const d = await r.json();
    if (d.status === 'fail') {
      errorResult('geoip-result', 'Lookup failed: ' + d.message);
      return;
    }
    let html = section('ip-api.com (FREE)',
      row('IP', d.query || 'N/A') +
      row('Country', `${d.country || 'N/A'} (${d.countryCode || 'N/A'})`) +
      row('Region', d.regionName || 'N/A') +
      row('City', d.city || 'N/A') +
      row('ZIP', d.zip || 'N/A') +
      row('Coordinates', `${d.lat || 'N/A'}, ${d.lon || 'N/A'}`) +
      row('Timezone', d.timezone || 'N/A') +
      row('ISP', d.isp || 'N/A') +
      row('Org', d.org || 'N/A') +
      row('AS', d.as || 'N/A') +
      row('Mobile', d.mobile ? '<span class="warn">Yes</span>' : 'No') +
      row('Proxy', d.proxy ? '<span class="bad">Yes</span>' : '<span class="good">No</span>') +
      row('Hosting', d.hosting ? '<span class="warn">Yes (datacenter/VPS)</span>' : 'No')
    );
    if (d.lat && d.lon) {
      html += `<div style="margin-top:12px;"><a href="https://www.openstreetmap.org/?mlat=${d.lat}&mlon=${d.lon}&zoom=12" target="_blank" style="color:var(--accent);font-size:0.85rem;"><i class="fas fa-map"></i> View on OpenStreetMap (${d.lat}, ${d.lon})</a></div>`;
    }
    setResult('geoip-result', html);
  } catch (e) {
    errorResult('geoip-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// MALWARE CHECK
// ============================================================
let currentMalwareTab = 'urlscan';

function setMalwareTab(btn, api) {
  document.querySelectorAll('#page-malware .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentMalwareTab = api;
}

async function checkMalware() {
  const q = document.getElementById('malwareInput').value.trim();
  if (!q) return;
  loadingResult('malware-result');

  try {
    if (currentMalwareTab === 'urlscan') {
      const key = document.getElementById('urlscanKey').value.trim() || getKey('urlscan');
      // Search existing scans (no key needed)
      const r = await fetch(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(q)}&size=5`);
      const d = await r.json();
      if (!d.results || d.results.length === 0) {
        setResult('malware-result', row('Result', 'No previous scans found for this domain. Try submitting a new scan at urlscan.io', 'warn'));
        return;
      }
      let html = section(`URLScan.io — ${d.total} scans found`,
        row('Query', q) +
        row('Total Scans', d.total || 0)
      );
      d.results.slice(0, 3).forEach((s, i) => {
        const v = s.verdicts?.overall || {};
        html += section(`Scan #${i+1} — ${new Date(s.task?.time).toLocaleDateString()}`,
          row('URL', s.task?.url || 'N/A') +
          row('Country', s.page?.country || 'N/A') +
          row('IP', s.page?.ip || 'N/A') +
          row('Malicious', v.malicious ? '<span class="bad">Yes</span>' : '<span class="good">No</span>') +
          row('Score', v.score !== undefined ? v.score : 'N/A') +
          row('Tags', (v.tags || []).join(', ') || 'None') +
          row('Report', `<a href="${s.result}" target="_blank" style="color:var(--accent)">View full report</a>`)
        );
      });
      setResult('malware-result', html);

    } else if (currentMalwareTab === 'abuseipdb') {
      const key = document.getElementById('abuseipdbKey').value.trim() || getKey('abuseipdb');
      if (!key) {
        errorResult('malware-result', 'AbuseIPDB requires an API key. Get one free at abuseipdb.com and save it in API Keys.');
        return;
      }
      const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(q)}&maxAgeInDays=90`, {
        headers: { 'Key': key, 'Accept': 'application/json' }
      });
      const d = await r.json();
      const data = d.data || {};
      let html = section('AbuseIPDB',
        row('IP', data.ipAddress || q) +
        row('Abuse Score', data.abuseConfidenceScore + '%', data.abuseConfidenceScore > 50 ? 'bad' : data.abuseConfidenceScore > 20 ? 'warn' : 'good') +
        row('Total Reports', data.totalReports || 0) +
        row('Distinct Users', data.numDistinctUsers || 0) +
        row('Country', data.countryCode || 'N/A') +
        row('ISP', data.isp || 'N/A') +
        row('Domain', data.domain || 'N/A') +
        row('Usage Type', data.usageType || 'N/A') +
        row('Whitelisted', data.isWhitelisted ? '<span class="good">Yes</span>' : 'No') +
        row('Last Report', data.lastReportedAt || 'N/A')
      );
      setResult('malware-result', html);
    }
  } catch (e) {
    errorResult('malware-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// BREACH LOOKUP
// ============================================================
let currentBreachTab = 'breachdirectory';

function setBreachTab(btn, api) {
  document.querySelectorAll('#page-breach .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentBreachTab = api;
}

async function checkBreach() {
  const q = document.getElementById('breachInput').value.trim();
  if (!q) return;
  loadingResult('breach-result');

  try {
    if (currentBreachTab === 'breachdirectory') {
      const key = document.getElementById('breachdirKey').value.trim() || getKey('breachdirectory');
      if (!key) {
        setResult('breach-result',
          section('BreachDirectory.com (FREE)', 
            `<div style="color:var(--text-muted);font-size:0.88rem;line-height:1.6">`+
            `BreachDirectory API requires a free API key from RapidAPI.<br>`+
            `<a href="https://rapidapi.com/rohan-patra/api/breachdirectory" target="_blank" style="color:var(--accent)">Get Free Key on RapidAPI</a><br><br>`+
            `Once you have the key, save it in the <strong>API Keys</strong> section.<br><br>`+
            `Alternatively, try <a href="https://breachdirectory.com" target="_blank" style="color:var(--accent)">breachdirectory.com</a> directly.`+
            `</div>`)
        );
        return;
      }
      const r = await fetch(`https://breachdirectory.p.rapidapi.com/?func=auto&term=${encodeURIComponent(q)}`, {
        headers: {
          'x-rapidapi-host': 'breachdirectory.p.rapidapi.com',
          'x-rapidapi-key': key
        }
      });
      const d = await r.json();
      if (!d.found) {
        setResult('breach-result', row('Result', '✅ No breaches found for this query', 'good'));
        return;
      }
      let html = section(`BreachDirectory — ${d.result?.length || 0} results`,
        row('Query', q) + row('Breaches Found', d.result?.length || 0, 'bad')
      );
      (d.result || []).slice(0, 10).forEach(item => {
        html += row('Source', item.sources?.join(', ') || 'N/A') +
          row('Password (hash)', item.password || 'N/A') +
          '<hr style="border-color:var(--border);margin:4px 0">';
      });
      setResult('breach-result', html);

    } else if (currentBreachTab === 'hibp') {
      const key = document.getElementById('hibpKey').value.trim() || getKey('hibp');
      if (!key) {
        errorResult('breach-result', 'HaveIBeenPwned requires a paid API key ($3.50/month). Get one at haveibeenpwned.com/API/Key');
        return;
      }
      const r = await fetch(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(q)}`, {
        headers: { 'hibp-api-key': key, 'User-Agent': 'OSINT-Hub' }
      });
      if (r.status === 404) {
        setResult('breach-result', row('Result', '✅ No breaches found!', 'good'));
        return;
      }
      const d = await r.json();
      let html = section(`HaveIBeenPwned — ${d.length} breach(es)`,
        row('Email', q) + row('Breaches', d.length, 'bad')
      );
      d.forEach(b => {
        html += section(b.Name,
          row('Domain', b.Domain || 'N/A') +
          row('Date', b.BreachDate || 'N/A') +
          row('Accounts', b.PwnCount?.toLocaleString() || 'N/A') +
          row('Data classes', (b.DataClasses || []).join(', '))
        );
      });
      setResult('breach-result', html);
    }
  } catch (e) {
    errorResult('breach-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// CRYPTO LOOKUP
// ============================================================
async function lookupCrypto() {
  const q = document.getElementById('cryptoInput').value.trim();
  const type = document.getElementById('cryptoType').value;
  if (!q) return;
  loadingResult('crypto-result');

  try {
    if (type === 'btc') {
      // BTC.com - FREE
      const r = await fetch(`https://chain.api.btc.com/v3/address/${encodeURIComponent(q)}`);
      const d = await r.json();
      const data = d.data || {};
      let html = section('BTC.com',
        row('Address', data.address || q) +
        row('Balance', data.balance !== undefined ? (data.balance / 1e8).toFixed(8) + ' BTC' : 'N/A') +
        row('Total Received', data.received !== undefined ? (data.received / 1e8).toFixed(8) + ' BTC' : 'N/A') +
        row('Total Sent', data.sent !== undefined ? (data.sent / 1e8).toFixed(8) + ' BTC' : 'N/A') +
        row('TX Count', data.tx_count || 'N/A') +
        row('Unconfirmed TX', data.unconfirmed_tx_count || 0)
      );
      // Bitcoin Abuse check
      html += `<div style="margin-top:12px"><a href="https://www.bitcoinabuse.com/reports/${q}" target="_blank" style="color:var(--red);font-size:0.85rem;"><i class="fas fa-exclamation-triangle"></i> Check abuse reports on Bitcoinabuse.com</a></div>`;
      setResult('crypto-result', html);

    } else if (type === 'eth') {
      const key = getKey('etherscan') || 'YourApiKeyToken';
      // Etherscan - FREE
      const r = await fetch(`https://api.etherscan.io/api?module=account&action=balance&address=${encodeURIComponent(q)}&tag=latest&apikey=${key}`);
      const d = await r.json();
      const balanceEth = d.result ? (parseInt(d.result) / 1e18).toFixed(6) : 'N/A';

      const r2 = await fetch(`https://api.etherscan.io/api?module=account&action=txlist&address=${encodeURIComponent(q)}&startblock=0&endblock=99999999&page=1&offset=5&sort=desc&apikey=${key}`);
      const d2 = await r2.json();
      let html = section('Etherscan',
        row('Address', q) +
        row('Balance', balanceEth + ' ETH') +
        row('Transactions', d2.result?.length ? '5 latest loaded' : 'N/A')
      );
      if (d2.result && d2.result.length) {
        d2.result.slice(0, 5).forEach(tx => {
          html += section('TX: ' + tx.hash.substring(0, 18) + '...',
            row('From', tx.from) +
            row('To', tx.to) +
            row('Value', (parseInt(tx.value) / 1e18).toFixed(6) + ' ETH') +
            row('Date', new Date(tx.timeStamp * 1000).toLocaleString())
          );
        });
      }
      html += `<div style="margin-top:12px"><a href="https://etherscan.io/address/${q}" target="_blank" style="color:var(--accent);font-size:0.85rem;"><i class="fas fa-external-link-alt"></i> View on Etherscan</a></div>`;
      setResult('crypto-result', html);
    }
  } catch (e) {
    errorResult('crypto-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// FLIGHT TRACKING
// ============================================================
let currentFlightTab = 'opensky';

function setFlightTab(btn, api) {
  document.querySelectorAll('#page-flights .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentFlightTab = api;
}

async function trackFlight() {
  const q = document.getElementById('flightInput').value.trim();
  if (!q) return;
  loadingResult('flight-result');

  try {
    if (currentFlightTab === 'opensky') {
      // OpenSky Network - FREE
      const r = await fetch(`https://opensky-network.org/api/states/all?icao24=${encodeURIComponent(q.toLowerCase())}`);
      const d = await r.json();
      if (!d.states || d.states.length === 0) {
        setResult('flight-result', 
          row('Result', 'No active flight found for this ICAO24. Aircraft may be on ground or not currently tracked.', 'warn') +
          `<div style="margin-top:12px;color:var(--text-muted);font-size:0.84rem">💡 Try searching on <a href="https://opensky-network.org/aircraft-profile?icao24=${q}" target="_blank" style="color:var(--accent)">OpenSky Network</a></div>`
        );
        return;
      }
      const s = d.states[0];
      // [icao24, callsign, origin_country, time_position, last_contact, longitude, latitude, baro_altitude, on_ground, velocity, true_track, vertical_rate, sensors, geo_altitude, squawk, spi, position_source]
      let html = section('OpenSky Network (Live)',
        row('ICAO24', s[0] || 'N/A') +
        row('Callsign', (s[1] || 'N/A').trim()) +
        row('Country', s[2] || 'N/A') +
        row('Last Contact', s[4] ? new Date(s[4] * 1000).toLocaleString() : 'N/A') +
        row('Longitude', s[5] !== null ? s[5] : 'N/A') +
        row('Latitude', s[6] !== null ? s[6] : 'N/A') +
        row('Altitude (baro)', s[7] !== null ? s[7] + ' m' : 'N/A') +
        row('On Ground', s[8] ? '<span class="warn">Yes</span>' : '<span class="good">No (airborne)</span>') +
        row('Velocity', s[9] !== null ? s[9] + ' m/s' : 'N/A') +
        row('Heading', s[10] !== null ? s[10] + '°' : 'N/A') +
        row('Vertical Rate', s[11] !== null ? s[11] + ' m/s' : 'N/A') +
        row('Squawk', s[14] || 'N/A')
      );
      if (s[6] && s[5]) {
        html += `<div style="margin-top:12px"><a href="https://www.flightradar24.com/${s[6]},${s[5]}" target="_blank" style="color:var(--accent);font-size:0.85rem"><i class="fas fa-map"></i> View area on FlightRadar24</a></div>`;
      }
      setResult('flight-result', html);

    } else if (currentFlightTab === 'aviationstack') {
      const key = document.getElementById('aviationstackKey').value.trim() || getKey('aviationstack');
      if (!key) {
        errorResult('flight-result', 'AviationStack requires an API key. Get free tier at aviationstack.com');
        return;
      }
      const r = await fetch(`http://api.aviationstack.com/v1/flights?access_key=${key}&flight_icao=${encodeURIComponent(q)}`);
      const d = await r.json();
      if (!d.data || d.data.length === 0) {
        setResult('flight-result', row('Result', 'No flight data found', 'warn'));
        return;
      }
      const f = d.data[0];
      let html = section('AviationStack',
        row('Flight', f.flight?.iata || f.flight?.icao || 'N/A') +
        row('Airline', f.airline?.name || 'N/A') +
        row('Status', f.flight_status || 'N/A') +
        row('Departure', (f.departure?.airport || 'N/A') + ' (' + (f.departure?.iata || '') + ')') +
        row('Arrival', (f.arrival?.airport || 'N/A') + ' (' + (f.arrival?.iata || '') + ')') +
        row('Dep. Time', f.departure?.actual || f.departure?.scheduled || 'N/A') +
        row('Arr. Time', f.arrival?.estimated || f.arrival?.scheduled || 'N/A')
      );
      setResult('flight-result', html);
    }
  } catch (e) {
    errorResult('flight-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// NAMES ANALYSIS
// ============================================================
async function analyzeName() {
  const q = document.getElementById('nameInput').value.trim();
  if (!q) return;
  loadingResult('name-result');

  try {
    // All three APIs are FREE - 1000 req/day each
    const [genderRes, ageRes, nationRes] = await Promise.all([
      fetch(`https://api.genderize.io/?name=${encodeURIComponent(q)}`).then(r => r.json()),
      fetch(`https://api.agify.io/?name=${encodeURIComponent(q)}`).then(r => r.json()),
      fetch(`https://api.nationalize.io/?name=${encodeURIComponent(q)}`).then(r => r.json())
    ]);

    let html = section('Genderize.io',
      row('Name', genderRes.name || q) +
      row('Gender', genderRes.gender || 'N/A') +
      row('Probability', genderRes.probability ? (genderRes.probability * 100).toFixed(1) + '%' : 'N/A') +
      row('Sample Count', genderRes.count || 'N/A')
    );

    html += section('Agify.io',
      row('Name', ageRes.name || q) +
      row('Predicted Age', ageRes.age || 'N/A') +
      row('Sample Count', ageRes.count || 'N/A')
    );

    if (nationRes.country && nationRes.country.length > 0) {
      let nhtml = row('Name', q);
      nationRes.country.slice(0, 5).forEach(c => {
        nhtml += row(c.country_id, (c.probability * 100).toFixed(1) + '%');
      });
      html += section('Nationalize.io — Top nationalities', nhtml);
    }

    setResult('name-result', html);
  } catch (e) {
    errorResult('name-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// CVE LOOKUP
// ============================================================
async function lookupCVE() {
  const q = document.getElementById('cveInput').value.trim();
  if (!q) return;
  loadingResult('cve-result');

  try {
    // NVD API - FREE
    const r = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(q)}`);
    const d = await r.json();
    if (!d.vulnerabilities || d.vulnerabilities.length === 0) {
      errorResult('cve-result', 'CVE not found in NVD database.');
      return;
    }
    const vuln = d.vulnerabilities[0].cve;
    const metrics = vuln.metrics?.cvssMetricV31?.[0] || vuln.metrics?.cvssMetricV30?.[0] || vuln.metrics?.cvssMetricV2?.[0];
    const cvss = metrics?.cvssData;
    const desc = vuln.descriptions?.find(d => d.lang === 'en')?.value || 'N/A';
    const score = cvss?.baseScore;
    let scoreClass = score >= 9 ? 'bad' : score >= 7 ? 'bad' : score >= 4 ? 'warn' : 'good';

    let html = section('NVD (NIST) — ' + q,
      row('CVE ID', vuln.id || q) +
      row('Published', vuln.published?.split('T')[0] || 'N/A') +
      row('Modified', vuln.lastModified?.split('T')[0] || 'N/A') +
      row('CVSS Score', score ? `<span class="${scoreClass}">${score} (${cvss.baseSeverity || ''})</span>` : 'N/A') +
      row('Vector', cvss?.vectorString || 'N/A') +
      row('Attack Vector', cvss?.attackVector || 'N/A') +
      row('Complexity', cvss?.attackComplexity || 'N/A') +
      row('Privileges', cvss?.privilegesRequired || 'N/A') +
      row('User Interaction', cvss?.userInteraction || 'N/A') +
      row('Confidentiality', cvss?.confidentialityImpact || 'N/A') +
      row('Integrity', cvss?.integrityImpact || 'N/A') +
      row('Availability', cvss?.availabilityImpact || 'N/A')
    );
    html += section('Description', `<div style="color:var(--text);line-height:1.6;font-family:inherit;font-size:0.88rem;white-space:normal">${desc}</div>`);

    const refs = vuln.references || [];
    if (refs.length) {
      let rhtml = '';
      refs.slice(0, 5).forEach(ref => {
        rhtml += `<div style="margin-bottom:4px"><a href="${ref.url}" target="_blank" style="color:var(--accent);font-size:0.82rem;word-break:break-all">${ref.url}</a></div>`;
      });
      html += section('References', rhtml);
    }
    setResult('cve-result', html);
  } catch (e) {
    errorResult('cve-result', 'Request failed: ' + e.message);
  }
}

// ============================================================
// WEB ARCHIVE
// ============================================================
async function checkArchive() {
  const q = document.getElementById('archiveInput').value.trim();
  if (!q) return;
  loadingResult('archive-result');

  try {
    // Wayback Machine Availability API - FREE
    const r = await fetch(`https://archive.org/wayback/available?url=${encodeURIComponent(q)}`);
    const d = await r.json();
    const snap = d.archived_snapshots?.closest;

    let html = section('Wayback Machine (archive.org)',
      row('URL', q) +
      row('Available', snap?.available ? '<span class="good">Yes</span>' : '<span class="warn">Not found</span>') +
      row('Timestamp', snap?.timestamp ? snap.timestamp.replace(/(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/, '$1-$2-$3 $4:$5:$6') : 'N/A') +
      row('Status', snap?.status || 'N/A') +
      (snap?.url ? row('Snapshot URL', `<a href="${snap.url}" target="_blank" style="color:var(--accent)">${snap.url}</a>`) : '')
    );

    // CDX API for history count
    const r2 = await fetch(`https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(q)}&output=json&limit=1&fl=timestamp&matchType=exact`);
    const d2 = await r2.json();

    // Full count
    const r3 = await fetch(`https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(q)}&output=json&limit=1&showNumPages=true`);
    const numPages = await r3.text();
    html += section('CDX Archive Stats',
      row('Archived Pages', numPages.trim() || 'N/A') +
      row('Search CDX', `<a href="https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(q)}&output=json" target="_blank" style="color:var(--accent)">View CDX JSON</a>`) +
      row('Full History', `<a href="https://web.archive.org/web/*/${encodeURIComponent(q)}" target="_blank" style="color:var(--accent)">Browse all snapshots</a>`)
    );
    setResult('archive-result', html);
  } catch (e) {
    errorResult('archive-result', 'Request failed: ' + e.message);
  }
}
