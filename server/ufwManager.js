'use strict';

const fs = require('node:fs');
const net = require('node:net');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');
const notificationHub = require('./notificationHub');

const execFileAsync = promisify(execFile);

let pendingTestRollback = null;

function parseUfwNumberedRules(raw) {
  const rules = [];
  for (const line of String(raw || '').split('\n')) {
    const m = line.match(/^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW IN|DENY IN|REJECT IN|LIMIT IN|ALLOW OUT|DENY OUT|REJECT OUT|LIMIT OUT|ALLOW FWD|DENY FWD|ALLOW|DENY|REJECT|LIMIT)\s+(.+)$/i);
    if (!m) continue;
    let to = m[2].trim();
    const action = m[3].trim().toUpperCase();
    let from = m[4].trim();
    let comment = '';
    const cm = from.match(/\s+#\s*(.+)$/);
    if (cm) {
      comment = cm[1].trim();
      from = from.slice(0, cm.index).trim();
    }
    const v6 = /\(v6\)/i.test(to) || /\(v6\)/i.test(from);
    to = to.replace(/\(v6\)/gi, '').trim();
    from = from.replace(/\(v6\)/gi, '').trim();
    rules.push({ num: Number(m[1]), to, action, from, v6, comment });
  }
  return rules;
}

async function getUfwStatus() {
  try {
    const [{ stdout: verboseOut }, { stdout: numOut }] = await Promise.all([
      execFileAsync('ufw', ['status', 'verbose'], { timeout: 5000 }),
      execFileAsync('ufw', ['status', 'numbered'], { timeout: 5000 })
    ]);
    const active = /^Status:\s*active/im.test(verboseOut);
    const logMatch = verboseOut.match(/^Logging:\s*(.+)$/im);
    const defMatch = verboseOut.match(/^Default:\s*([^,\n]+),\s*([^,\n]+)(?:,\s*([^\n]+))?/im);
    const rules = parseUfwNumberedRules(numOut);

    return {
      available: true,
      active,
      logging: logMatch ? logMatch[1].trim() : 'unknown',
      defaults: {
        incoming: defMatch ? defMatch[1].replace(/\s*\(incoming\)/i, '').trim() : 'deny',
        outgoing: defMatch ? defMatch[2].replace(/\s*\(outgoing\)/i, '').trim() : 'allow',
        routed: defMatch && defMatch[3] ? defMatch[3].replace(/\s*\(routed\)/i, '').trim() : 'disabled'
      },
      rules,
      testMode: pendingTestRollback ? {
        active: true,
        expiresAt: pendingTestRollback.expiresAt,
        summary: pendingTestRollback.summary
      } : { active: false }
    };
  } catch (err) {
    return {
      available: false,
      active: false,
      reason: err.code === 'ENOENT' ? 'ufw binary not found in container' : (err.stderr || err.message || 'Unable to query UFW'),
      defaults: { incoming: 'deny', outgoing: 'allow', routed: 'disabled' },
      rules: [],
      testMode: { active: false }
    };
  }
}

function buildRuleArgs({ action = 'allow', direction = 'in', port = '', proto = 'any', from = 'any', comment = '' }) {
  const act = String(action || 'allow').toLowerCase();
  if (!['allow', 'deny', 'reject', 'limit'].includes(act)) {
    throw new Error('Invalid action (use allow, deny, reject, or limit)');
  }
  const dir = String(direction || 'in').toLowerCase();
  if (!['in', 'out'].includes(dir)) {
    throw new Error('Invalid direction');
  }
  const cleanPort = String(port || '').trim();
  if (cleanPort && !/^\d{1,5}(:\d{1,5})?$/.test(cleanPort)) {
    throw new Error('Invalid port or range (e.g. 22 or 8000:8100)');
  }
  const cleanProto = String(proto || 'any').toLowerCase();
  if (!['any', 'tcp', 'udp'].includes(cleanProto)) {
    throw new Error('Invalid protocol (use any, tcp, or udp)');
  }
  const cleanFrom = String(from || 'any').trim() || 'any';
  if (cleanFrom !== 'any') {
    const parts = cleanFrom.split('/');
    if (parts.length > 2 || !net.isIP(parts[0])) {
      throw new Error('Invalid source IP/CIDR (e.g. 192.168.68.0/22 or any)');
    }
    if (parts.length === 2) {
      if (!/^\d+$/.test(parts[1])) {
        throw new Error('Invalid CIDR prefix length');
      }
      const prefix = Number(parts[1]);
      const maxPrefix = net.isIPv6(parts[0]) ? 128 : 32;
      if (prefix < 0 || prefix > maxPrefix) {
        throw new Error(`CIDR prefix must be between 0 and ${maxPrefix}`);
      }
    }
  }
  if (!cleanPort && cleanFrom === 'any') {
    throw new Error('Specify a Port, a Source IP, or both');
  }

  const args = [act];
  if (dir === 'out') args.push('out');
  if (cleanFrom !== 'any') {
    args.push('from', cleanFrom);
  }
  if (cleanPort) {
    args.push('to', 'any', 'port', cleanPort);
    if (cleanProto !== 'any') args.push('proto', cleanProto);
  } else if (cleanProto !== 'any') {
    args.push('proto', cleanProto);
  }
  if (comment) {
    args.push('comment', String(comment).replace(/['"]/g, '').slice(0, 64));
  }
  return args;
}

function cancelPendingTestRollback() {
  if (pendingTestRollback?.timer) {
    clearTimeout(pendingTestRollback.timer);
  }
  pendingTestRollback = null;
}

async function addUfwRule(params = {}) {
  const args = buildRuleArgs(params);
  let preSnap = null;
  if (params.testMode) {
    preSnap = await captureSnapshotInternal(`Auto pre-test (${new Date().toLocaleTimeString()})`);
  }
  await execFileAsync('ufw', args, { timeout: 6000 });
  db.addDiagnostic('INFO', 'UFW', `Added rule: ufw ${args.join(' ')}`);

  if (params.testMode && preSnap) {
    cancelPendingTestRollback();
    const expiresAt = Date.now() + 60 * 1000;
    const summary = `ufw ${args.join(' ')}`;
    const timer = setTimeout(async () => {
      try {
        await restoreSnapshotInternal(preSnap.id);
        notificationHub.emitNotification({
          event_type: 'security_alert',
          severity: 'warning',
          title: 'UFW Test Rule Rolled Back',
          message: `60-second confirmation expired — rolled back "${summary}" automatically.`
        });
      } catch { /* ignore */ }
      pendingTestRollback = null;
    }, 60 * 1000);
    if (timer.unref) timer.unref();
    pendingTestRollback = { timer, expiresAt, summary, snapshotId: preSnap.id };
  }

  return getUfwStatus();
}

function confirmTestMode() {
  if (!pendingTestRollback) return { confirmed: false };
  cancelPendingTestRollback();
  return { confirmed: true };
}

async function rollbackTestModeNow() {
  if (!pendingTestRollback) return getUfwStatus();
  const snapId = pendingTestRollback.snapshotId;
  cancelPendingTestRollback();
  await restoreSnapshotInternal(snapId);
  return getUfwStatus();
}

async function deleteUfwRule(ruleNum) {
  const num = Number(ruleNum);
  if (!Number.isInteger(num) || num < 1) throw new Error('Invalid rule number');
  await execFileAsync('ufw', ['--force', 'delete', String(num)], { timeout: 6000 });
  db.addDiagnostic('INFO', 'UFW', `Deleted rule #${num}`);
  return getUfwStatus();
}

async function setUfwEnabled(enabled) {
  if (enabled) {
    await execFileAsync('ufw', ['--force', 'enable'], { timeout: 6000 });
  } else {
    await execFileAsync('ufw', ['disable'], { timeout: 6000 });
  }
  db.addDiagnostic('WARNING', 'UFW', `UFW firewall ${enabled ? 'enabled' : 'disabled'}`);
  return getUfwStatus();
}

async function setDefaultPolicy({ incoming, outgoing }) {
  if (incoming && ['allow', 'deny', 'reject'].includes(incoming)) {
    await execFileAsync('ufw', ['default', incoming, 'incoming'], { timeout: 5000 });
  }
  if (outgoing && ['allow', 'deny', 'reject'].includes(outgoing)) {
    await execFileAsync('ufw', ['default', outgoing, 'outgoing'], { timeout: 5000 });
  }
  return getUfwStatus();
}

function readTailLines(filePath, maxBytes = 256 * 1024) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const st = fs.statSync(filePath);
    const start = Math.max(0, st.size - maxBytes);
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.alloc(st.size - start);
      fs.readSync(fd, buf, 0, buf.length, start);
      return buf.toString('utf8').split('\n');
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return [];
  }
}

function getUfwLogs({ limit = 100 } = {}) {
  let lines = readTailLines('/var/log/ufw.log');
  if (lines.length === 0) {
    lines = readTailLines('/var/log/syslog').filter((l) => l.includes('[UFW '));
  }
  const events = [];
  const srcCounts = new Map();
  const portCounts = new Map();

  for (const line of lines) {
    const actMatch = line.match(/\[UFW\s+(BLOCK|ALLOW|AUDIT)\]/i);
    if (!actMatch) continue;
    const action = actMatch[1].toUpperCase();
    const src = (line.match(/\bSRC=([^\s]+)/) || [])[1] || '';
    const dst = (line.match(/\bDST=([^\s]+)/) || [])[1] || '';
    const proto = (line.match(/\bPROTO=([^\s]+)/) || [])[1] || '';
    const spt = (line.match(/\bSPT=(\d+)/) || [])[1] || '';
    const dpt = (line.match(/\bDPT=(\d+)/) || [])[1] || '';
    const iface = (line.match(/\bIN=([^\s]+)/) || [])[1] || '';
    const tsPart = line.slice(0, 15).trim();

    if (action === 'BLOCK' && src) {
      srcCounts.set(src, (srcCounts.get(src) || 0) + 1);
      if (dpt) {
        const pk = `${dpt}/${proto || 'TCP'}`;
        portCounts.set(pk, (portCounts.get(pk) || 0) + 1);
      }
    }
    events.push({ ts: tsPart, action, iface, src, dst, proto, spt, dpt });
  }

  const topAttackers = [...srcCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, count]) => ({ ip, count }));

  const topPorts = [...portCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([port, count]) => ({ port, count }));

  return {
    totalEvents: events.length,
    totalBlocks: events.filter((e) => e.action === 'BLOCK').length,
    topAttackers,
    topPorts,
    recentEvents: events.slice(-Math.min(200, Math.max(20, Number(limit) || 100))).reverse()
  };
}

async function captureSnapshotInternal(name) {
  const status = await getUfwStatus();
  const v4 = fs.existsSync('/etc/ufw/user.rules') ? fs.readFileSync('/etc/ufw/user.rules', 'utf8') : '';
  const v6 = fs.existsSync('/etc/ufw/user6.rules') ? fs.readFileSync('/etc/ufw/user6.rules', 'utf8') : '';
  return db.createUfwSnapshot({
    name,
    rules_v4: v4,
    rules_v6: v6,
    summary: status.rules.map((r) => `${r.action} ${r.to} from ${r.from}`)
  });
}

async function restoreSnapshotInternal(id) {
  const snap = db.getUfwSnapshotById(id);
  if (!snap) throw new Error('Snapshot not found');
  if (snap.rules_v4) fs.writeFileSync('/etc/ufw/user.rules', snap.rules_v4, 'utf8');
  if (snap.rules_v6) fs.writeFileSync('/etc/ufw/user6.rules', snap.rules_v6, 'utf8');
  await execFileAsync('ufw', ['reload'], { timeout: 6000 });
  db.addDiagnostic('INFO', 'UFW', `Restored UFW snapshot "${snap.name}"`);
  return getUfwStatus();
}

async function getFail2BanStatus() {
  const sock = '/var/run/fail2ban/fail2ban.sock';
  if (!fs.existsSync(sock)) {
    return { available: false, reason: 'Fail2Ban is not running on this host (/var/run/fail2ban/fail2ban.sock not found)', jails: [] };
  }
  try {
    const { stdout } = await execFileAsync('fail2ban-client', ['status'], { timeout: 4000 });
    const jm = stdout.match(/Jail list:\s*(.+)/i);
    const jailNames = jm ? jm[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
    const jails = [];
    for (const j of jailNames) {
      try {
        const { stdout: jOut } = await execFileAsync('fail2ban-client', ['status', j], { timeout: 4000 });
        const curBanned = Number((jOut.match(/Currently banned:\s*(\d+)/i) || [])[1] || 0);
        const totalBanned = Number((jOut.match(/Total banned:\s*(\d+)/i) || [])[1] || 0);
        const ipsStr = (jOut.match(/Banned IP list:\s*(.+)/i) || [])[1] || '';
        const bannedIps = ipsStr.trim().split(/\s+/).filter(Boolean);
        jails.push({ name: j, currentlyBanned: curBanned, totalBanned, bannedIps });
      } catch { /* ignore */ }
    }
    return { available: true, jails };
  } catch (err) {
    return { available: false, reason: err.message || 'Unable to query Fail2Ban', jails: [] };
  }
}

async function unbanFail2BanIp(jail, ip) {
  const cleanJail = String(jail || '').trim();
  if (!cleanJail || !/^[A-Za-z0-9._-]+$/.test(cleanJail) || cleanJail.startsWith('-') || !net.isIP(String(ip || ''))) {
    throw new Error('Valid jail and IP are required');
  }
  await execFileAsync('fail2ban-client', ['set', cleanJail, 'unbanip', String(ip).trim()], { timeout: 4000 });
  return getFail2BanStatus();
}

module.exports = {
  getUfwStatus,
  addUfwRule,
  confirmTestMode,
  rollbackTestModeNow,
  deleteUfwRule,
  setUfwEnabled,
  setDefaultPolicy,
  getUfwLogs,
  captureSnapshotInternal,
  restoreSnapshotInternal,
  getFail2BanStatus,
  unbanFail2BanIp
};
