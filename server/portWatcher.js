'use strict';

const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const db = require('./db');
const auth = require('./auth');
const wanMonitor = require('./wanMonitor');
const notificationHub = require('./notificationHub');

const WATCHED_PORTS = [
  { port: 21, name: 'FTP', risk: 'high', note: 'Unencrypted file transfer' },
  { port: 22, name: 'SSH', risk: 'medium', note: 'Remote shell (never expose to WAN)' },
  { port: 23, name: 'Telnet', risk: 'critical', note: 'Plaintext remote shell — disable immediately' },
  { port: 25, name: 'SMTP', risk: 'medium', note: 'Mail relay' },
  { port: 53, name: 'DNS', risk: 'medium', note: 'DNS (never expose to WAN / open resolver)' },
  { port: 80, name: 'HTTP', risk: 'low', note: 'Unencrypted Web UI' },
  { port: 139, name: 'NetBIOS', risk: 'high', note: 'Windows file sharing' },
  { port: 443, name: 'HTTPS', risk: 'low', note: 'Encrypted Web' },
  { port: 445, name: 'SMB', risk: 'high', note: 'File share (critical if exposed to WAN)' },
  { port: 1433, name: 'MSSQL', risk: 'high', note: 'Database port' },
  { port: 3306, name: 'MySQL', risk: 'high', note: 'Database port' },
  { port: 3389, name: 'RDP', risk: 'high', note: 'Remote Desktop (critical if exposed to WAN)' },
  { port: 5432, name: 'Postgres', risk: 'high', note: 'Database port' },
  { port: 5900, name: 'VNC', risk: 'critical', note: 'Screen sharing (often weak/no encryption)' },
  { port: 6379, name: 'Redis', risk: 'critical', note: 'In-memory DB (often unauthenticated)' },
  { port: 8080, name: 'HTTP-Alt', risk: 'low', note: 'Alt Web UI' },
  { port: 8085, name: 'GridHole', risk: 'low', note: 'GridHole Web UI' },
  { port: 9000, name: 'Portainer', risk: 'medium', note: 'Docker management UI (keep LAN/Tailscale only)' },
  { port: 27017, name: 'MongoDB', risk: 'critical', note: 'Database port' }
];

const PORT_META = new Map(WATCHED_PORTS.map((p) => [p.port, p]));

let watchTimer = null;
let lastWanScan = { publicIp: '', openPorts: [], checkedAt: null };

function detectDefaultGateway() {
  try {
    const lines = fs.readFileSync('/proc/net/route', 'utf8').trim().split('\n').slice(1);
    for (const line of lines) {
      const cols = line.trim().split(/\s+/);
      if (cols[1] === '00000000' && cols[2] && cols[2] !== '00000000') {
        const hex = cols[2];
        const b = [
          parseInt(hex.slice(6, 8), 16),
          parseInt(hex.slice(4, 6), 16),
          parseInt(hex.slice(2, 4), 16),
          parseInt(hex.slice(0, 2), 16)
        ];
        if (b.every((n) => Number.isFinite(n))) return b.join('.');
      }
    }
  } catch { /* ignore */ }
  return '';
}

function detectServerLanIp() {
  const bind = process.env.DNS_BIND;
  if (bind && bind !== '0.0.0.0' && net.isIP(bind)) return bind;
  const nets = os.networkInterfaces();
  for (const list of Object.values(nets)) {
    for (const addr of list || []) {
      if (addr.family === 'IPv4' && !addr.internal && !addr.address.startsWith('100.')) {
        return addr.address;
      }
    }
  }
  return '127.0.0.1';
}

function ensureDefaultWatchTargets() {
  const existing = db.listPortWatchTargets();
  if (existing.length > 0) return existing;
  const serverIp = detectServerLanIp();
  if (serverIp) {
    db.upsertPortWatchTarget({ name: `This Server (${os.hostname()})`, host: serverIp, kind: 'server' });
  }
  const gw = detectDefaultGateway();
  if (gw && gw !== serverIp) {
    db.upsertPortWatchTarget({ name: 'Router / Gateway', host: gw, kind: 'gateway' });
  }
  return db.listPortWatchTargets();
}

function probePort(host, port, timeoutMs = 450) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(open);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    sock.connect(port, host);
  });
}

async function scanHostPorts(host, timeoutMs = 450) {
  const results = await Promise.all(
    WATCHED_PORTS.map(async (entry) => ({
      port: entry.port,
      open: await probePort(host, entry.port, timeoutMs)
    }))
  );
  return results.filter((r) => r.open).map((r) => r.port);
}

async function runPortWatchScan({ includeWan = true } = {}) {
  const targets = ensureDefaultWatchTargets();
  const now = Date.now();

  for (const t of targets) {
    if (!t.enabled) continue;
    const openPorts = await scanHostPorts(t.host, 450);
    const hasBaseline = t.last_checked !== null;
    const baseline = hasBaseline ? t.baseline_ports : openPorts;
    const newPorts = hasBaseline ? openPorts.filter((p) => !baseline.includes(p)) : [];

    db.updatePortWatchScan(t.id, {
      baseline_ports: baseline,
      last_open_ports: openPorts,
      new_ports: newPorts,
      last_checked: now
    });

    if (newPorts.length > 0) {
      const label = newPorts.map((p) => `${p} (${PORT_META.get(p)?.name || 'TCP'})`).join(', ');
      notificationHub.emitNotification({
        event_type: 'security_alert',
        severity: 'warning',
        title: `New Open Port(s) on ${t.name}`,
        message: `${t.host} opened port(s): ${label}`,
        meta: { host: t.host, newPorts }
      });
      db.addDiagnostic('WARNING', 'PORT_WATCH', `New open port(s) on ${t.name} (${t.host}): ${label}`);
    }
  }

  if (includeWan) {
    const publicIp = await wanMonitor.fetchCurrentPublicIp();
    if (publicIp) {
      const wanPortsToCheck = [21, 22, 23, 53, 80, 443, 445, 3389, 5900, 8080, 8085, 9000];
      const wanOpen = [];
      for (const p of wanPortsToCheck) {
        if (await probePort(publicIp, p, 650)) wanOpen.push(p);
      }
      const prevOpen = lastWanScan.openPorts || [];
      const newlyExposed = wanOpen.filter((p) => !prevOpen.includes(p));
      if (newlyExposed.length > 0) {
        const label = newlyExposed.map((p) => `${p} (${PORT_META.get(p)?.name || 'TCP'})`).join(', ');
        notificationHub.emitNotification({
          event_type: 'security_alert',
          severity: 'error',
          title: 'Public WAN Port Exposure Detected!',
          message: `Your Public IP (${publicIp}) has open port(s): ${label}. Disable UPnP or remove router port forwards if unintended.`,
          meta: { publicIp, openPorts: wanOpen }
        });
        db.addDiagnostic('ERROR', 'WAN_EXPOSURE', `Public WAN IP ${publicIp} exposed port(s): ${label}`);
      }
      lastWanScan = { publicIp, openPorts: wanOpen, checkedAt: now };
    }
  }

  return getSecurityGuardOverview();
}

function trustTargetPorts(id) {
  const target = db.listPortWatchTargets().find((t) => t.id === Number(id));
  if (!target) return null;
  db.updatePortWatchScan(target.id, {
    baseline_ports: target.last_open_ports,
    new_ports: []
  });
  return db.listPortWatchTargets().find((t) => t.id === target.id);
}

function getHardeningPosture() {
  const settings = db.getSettings();
  const summary = db.getStatsSummary({ hours: 24 });
  const targets = db.listPortWatchTargets();
  const admins = (auth.listUsers ? auth.listUsers() : []).filter((u) => u.role === 'admin');
  const has2fa = admins.some((u) => u.totp_enabled);

  const criticalOpen = [];
  for (const t of targets) {
    for (const p of t.last_open_ports) {
      const meta = PORT_META.get(p);
      if (meta && meta.risk === 'critical') {
        criticalOpen.push(`${t.name}:${p} (${meta.name})`);
      }
    }
  }

  const checks = [
    {
      id: 'dns_blocking',
      label: 'DNS Ad & Malware Blocking Enabled',
      ok: Boolean(summary.blocking?.enabled),
      detail: summary.blocking?.enabled ? 'Active' : 'Paused — re-enable DNS blocking'
    },
    {
      id: 'blocklists',
      label: 'Threat & Ad Blocklists Active',
      ok: Number(summary.enabled_lists || 0) > 0,
      detail: `${summary.enabled_lists || 0} lists (${summary.domains_being_blocked || 0} domains)`
    },
    {
      id: 'doh_guard',
      label: 'DoH Bypass Guard Active',
      ok: Boolean(settings.dns?.blockDohBypass),
      detail: settings.dns?.blockDohBypass ? 'Blocking external DoH canary/bypass domains' : 'Disabled — enable in Unbound & Bypass Guard'
    },
    {
      id: 'rate_limit',
      label: 'DNS Query Rate Limiting',
      ok: Number(settings.dns?.rateLimit?.count || 0) > 0,
      detail: Number(settings.dns?.rateLimit?.count || 0) > 0 ? `${settings.dns.rateLimit.count} req / ${settings.dns.rateLimit.interval}s` : 'Disabled'
    },
    {
      id: 'admin_2fa',
      label: 'Admin Two-Factor Auth (2FA)',
      ok: has2fa,
      detail: has2fa ? 'TOTP 2FA enabled on admin account' : 'Not enabled — enable in Remote Access & Users'
    },
    {
      id: 'dga_track',
      label: 'DGA / Suspicious Domain Detection',
      ok: Boolean(settings.security?.trackNewDomains !== false),
      detail: settings.security?.trackNewDomains !== false ? 'Monitoring newly observed domains' : 'Disabled'
    },
    {
      id: 'wan_exposure',
      label: 'Zero Unintended Public WAN Ports',
      ok: (lastWanScan.openPorts || []).length === 0,
      detail: lastWanScan.checkedAt
        ? ((lastWanScan.openPorts || []).length === 0 ? `No high-risk ports open on ${lastWanScan.publicIp}` : `Exposed on ${lastWanScan.publicIp}: ${lastWanScan.openPorts.join(', ')}`)
        : 'Pending first WAN scan'
    },
    {
      id: 'critical_ports',
      label: 'No Critical Plaintext / Unauth DB Ports on LAN',
      ok: criticalOpen.length === 0,
      detail: criticalOpen.length === 0 ? 'None detected (Telnet, VNC, Redis, MongoDB)' : `Detected: ${criticalOpen.join(', ')}`
    }
  ];

  const passed = checks.filter((c) => c.ok).length;
  const score = Math.round((passed / checks.length) * 100);
  return { score, passed, total: checks.length, checks };
}

function getSecurityGuardOverview() {
  const targets = ensureDefaultWatchTargets().map((t) => ({
    ...t,
    open_details: t.last_open_ports.map((p) => ({
      port: p,
      name: PORT_META.get(p)?.name || 'TCP',
      risk: PORT_META.get(p)?.risk || 'low',
      note: PORT_META.get(p)?.note || '',
      isNew: t.new_ports.includes(p)
    }))
  }));
  return {
    targets,
    wan: {
      ...lastWanScan,
      open_details: (lastWanScan.openPorts || []).map((p) => ({
        port: p,
        name: PORT_META.get(p)?.name || 'TCP',
        risk: 'critical',
        note: 'Exposed directly on Public WAN IP'
      }))
    },
    posture: getHardeningPosture()
  };
}

function startPortWatcher() {
  stopPortWatcher();
  const boot = setTimeout(() => { runPortWatchScan({ includeWan: true }).catch(() => {}); }, 9000);
  if (boot.unref) boot.unref();
  watchTimer = setInterval(() => { runPortWatchScan({ includeWan: true }).catch(() => {}); }, 10 * 60 * 1000);
  if (watchTimer.unref) watchTimer.unref();
}

function stopPortWatcher() {
  if (watchTimer) {
    clearInterval(watchTimer);
    watchTimer = null;
  }
}

module.exports = {
  WATCHED_PORTS,
  runPortWatchScan,
  trustTargetPorts,
  getSecurityGuardOverview,
  startPortWatcher,
  stopPortWatcher
};
