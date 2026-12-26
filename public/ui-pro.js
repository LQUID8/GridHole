'use strict';

(function (LQ) {
  const v = LQ.views;

  /* ==================== Network Diagnostics Toolkit ==================== */
  let tkTab = 'dig';
  v.toolkit = async function (el) {
    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Network Diagnostics Toolkit</h2>
          <div class="page-sub">Built-in Dig / DNS Lookup, Traceroute, Port Check, WHOIS / RDAP, and CIDR Subnet Calculator</div>
        </div>
      </div>

      <div class="filter-pills" style="margin-bottom:14px;">
        <button class="filter-pill ${tkTab === 'dig' ? 'active' : ''}" data-tk="dig">DNS Lookup (Dig)</button>
        <button class="filter-pill ${tkTab === 'trace' ? 'active' : ''}" data-tk="trace">Traceroute</button>
        <button class="filter-pill ${tkTab === 'ports' ? 'active' : ''}" data-tk="ports">Port Scanner</button>
        <button class="filter-pill ${tkTab === 'whois' ? 'active' : ''}" data-tk="whois">WHOIS / RDAP</button>
        <button class="filter-pill ${tkTab === 'cidr' ? 'active' : ''}" data-tk="cidr">CIDR Subnet Calc</button>
      </div>

      <div class="card stack-md" id="tk-body"></div>`;

    el.querySelectorAll('[data-tk]').forEach((b) => {
      b.onclick = () => { tkTab = b.dataset.tk; v.toolkit(el); };
    });

    const body = document.getElementById('tk-body');
    if (tkTab === 'dig') {
      body.innerHTML = `
        <form id="tk-dig-form" class="form-grid">
          <label class="field">Domain<input type="text" id="tk-dig-dom" required placeholder="example.com"></label>
          <label class="field">Record Type
            <select id="tk-dig-type">
              ${['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'PTR', 'SOA', 'SRV', 'HTTPS', 'DNSKEY'].map((t) => `<option value="${t}">${t}</option>`).join('')}
            </select>
          </label>
          <label class="field">DNS Server<input type="text" id="tk-dig-srv" value="127.0.0.1" placeholder="127.0.0.1 or 1.1.1.1"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Run Dig</button></div>
        </form>
        <pre class="terminal-log" id="tk-out">Ready.</pre>`;
      document.getElementById('tk-dig-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-out');
        out.textContent = 'Running dig...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/dig', {
            domain: document.getElementById('tk-dig-dom').value.trim(),
            type: document.getElementById('tk-dig-type').value,
            server: document.getElementById('tk-dig-srv').value.trim()
          });
          out.textContent = `$ ${res.command}\n\n${res.output}`;
        } catch (err) { out.textContent = `Error: ${err.message}`; }
      };
    } else if (tkTab === 'trace') {
      body.innerHTML = `
        <form id="tk-tr-form" class="row-gap">
          <input type="text" id="tk-tr-host" required placeholder="1.1.1.1 or google.com" style="max-width:320px;">
          <button class="btn btn-primary btn-sm" type="submit">Run Traceroute</button>
        </form>
        <pre class="terminal-log" id="tk-out">Ready (up to 20 hops).</pre>`;
      document.getElementById('tk-tr-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-out');
        out.textContent = 'Tracing route...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/traceroute', { host: document.getElementById('tk-tr-host').value.trim() });
          out.textContent = `$ ${res.command}\n\n${res.output}`;
        } catch (err) { out.textContent = `Error: ${err.message}`; }
      };
    } else if (tkTab === 'ports') {
      body.innerHTML = `
        <form id="tk-pt-form" class="form-grid">
          <label class="field">Target Host / IP<input type="text" id="tk-pt-host" required placeholder="192.168.68.100"></label>
          <label class="field">Ports (comma-separated)<input type="text" id="tk-pt-ports" value="22,53,80,443,3389,8080,8085,9000,9443"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Check Ports</button></div>
        </form>
        <div id="tk-pt-out" class="muted small-text">Enter a host and ports to probe.</div>`;
      document.getElementById('tk-pt-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-pt-out');
        out.textContent = 'Probing ports...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/ports', {
            host: document.getElementById('tk-pt-host').value.trim(),
            ports: document.getElementById('tk-pt-ports').value.trim()
          });
          out.innerHTML = `<div class="row-gap">${res.results.map((r) => `
            <span class="pill ${r.open ? 'pill-green' : ''}">Port ${r.port}: ${r.open ? `OPEN (${r.rtt_ms}ms)` : 'Closed'}</span>
          `).join('')}</div>`;
        } catch (err) { out.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`; }
      };
    } else if (tkTab === 'whois') {
      body.innerHTML = `
        <form id="tk-wh-form" class="row-gap">
          <input type="text" id="tk-wh-q" required placeholder="1.1.1.1 or example.com" style="max-width:320px;">
          <button class="btn btn-primary btn-sm" type="submit">Lookup WHOIS / RDAP</button>
        </form>
        <pre class="terminal-log" id="tk-out">Ready.</pre>`;
      document.getElementById('tk-wh-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-out');
        out.textContent = 'Looking up...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/whois', { query: document.getElementById('tk-wh-q').value.trim() });
          out.textContent = `[${res.source.toUpperCase()}] ${res.query}\n\n${res.output}`;
        } catch (err) { out.textContent = `Error: ${err.message}`; }
      };
    } else if (tkTab === 'cidr') {
      body.innerHTML = `
        <form id="tk-ci-form" class="row-gap">
          <input type="text" id="tk-ci-in" required value="192.168.68.0/22" placeholder="192.168.68.0/22" style="max-width:260px;">
          <button class="btn btn-primary btn-sm" type="submit">Calculate Subnet</button>
        </form>
        <div id="tk-ci-out"></div>`;
      const runCalc = async () => {
        const out = document.getElementById('tk-ci-out');
        try {
          const r = await LQ.api('POST', '/api/toolkit/subnet', { cidr: document.getElementById('tk-ci-in').value.trim() });
          out.innerHTML = `
            <div class="table-wrap">
              <table>
                <tbody>
                  <tr><td><strong>Network CIDR</strong></td><td class="mono">${LQ.esc(r.cidr)}</td><td><strong>Netmask</strong></td><td class="mono">${LQ.esc(r.netmask)}</td></tr>
                  <tr><td><strong>Network Address</strong></td><td class="mono">${LQ.esc(r.network)}</td><td><strong>Broadcast</strong></td><td class="mono">${LQ.esc(r.broadcast)}</td></tr>
                  <tr><td><strong>First Usable IP</strong></td><td class="mono">${LQ.esc(r.firstUsable)}</td><td><strong>Last Usable IP</strong></td><td class="mono">${LQ.esc(r.lastUsable)}</td></tr>
                  <tr><td><strong>Usable Hosts</strong></td><td class="mono">${LQ.fmtNum(r.usableHosts)}</td><td><strong>Wildcard Mask</strong></td><td class="mono">${LQ.esc(r.wildcard)}</td></tr>
                </tbody>
              </table>
            </div>`;
        } catch (err) { out.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`; }
      };
      document.getElementById('tk-ci-form').onsubmit = (e) => { e.preventDefault(); runCalc(); };
      runCalc();
    }
  };

  /* ==================== HTTP / SSL Certificate Monitor ==================== */
  v['ssl-monitor'] = async function (el) {
    const { monitors } = await LQ.api('GET', '/api/monitors/http');
    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>HTTP &amp; SSL Certificate Monitor</h2>
          <div class="page-sub">Track uptime, response time, and TLS certificate expiration for your homelab and web services</div>
        </div>
        <button class="btn btn-sm btn-primary" id="ssl-probe-all">Check All Now</button>
      </div>

      <div class="card">
        <form id="ssl-add-form" class="form-grid">
          <label class="field">Service Name<input type="text" id="ssl-name" required placeholder="Portainer HTTPS"></label>
          <label class="field">URL (http:// or https://)<input type="url" id="ssl-url" required placeholder="https://192.168.68.100:9443"></label>
          <label class="field">Expiry Alert (days)<input type="number" id="ssl-days" min="1" value="14"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add Monitor</button></div>
        </form>
      </div>

      <div class="table-wrap">
        <table>
          <thead><tr><th>Service</th><th>Status</th><th>Response</th><th>SSL Cert Expiry</th><th>Issuer</th><th>Checked</th><th></th></tr></thead>
          <tbody>
            ${monitors.length ? monitors.map((m) => {
              const stBadge = m.last_ok === null
                ? '<span class="pill">Pending</span>'
                : (m.last_ok ? `<span class="pill pill-green">UP (${m.last_status})</span>` : `<span class="pill pill-red">DOWN (${LQ.esc(m.last_error || m.last_status || 'Err')})</span>`);
              let sslBadge = '<span class="muted">N/A (HTTP)</span>';
              if (m.ssl_days_left !== null && m.ssl_days_left !== undefined) {
                const cls = m.ssl_days_left <= m.alert_days ? 'pill-red' : 'pill-green';
                sslBadge = `<span class="pill ${cls}">${m.ssl_days_left} days left</span>`;
              }
              return `
                <tr>
                  <td><strong>${LQ.esc(m.name)}</strong><div class="mono small-text muted">${LQ.esc(m.url)}</div></td>
                  <td>${stBadge}</td>
                  <td class="mono small-text">${m.last_rtt_ms !== null ? m.last_rtt_ms + ' ms' : '-'}</td>
                  <td>${sslBadge}</td>
                  <td class="small-text muted">${LQ.esc(m.ssl_issuer || '-')}</td>
                  <td class="small-text muted">${m.last_checked ? LQ.fmtRelTime(m.last_checked) : 'Never'}</td>
                  <td><button class="btn btn-xs btn-danger" data-del-ssl="${m.id}">Delete</button></td>
                </tr>`;
            }).join('') : '<tr><td colspan="7" class="muted">No HTTP/SSL monitors configured yet.</td></tr>'}
          </tbody>
        </table>
      </div>`;

    document.getElementById('ssl-probe-all').onclick = async () => {
      await LQ.api('POST', '/api/monitors/http/probe', {});
      LQ.toast('HTTP/SSL checks complete', 'success');
      v['ssl-monitor'](el);
    };
    document.getElementById('ssl-add-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/monitors/http', {
          name: document.getElementById('ssl-name').value.trim(),
          url: document.getElementById('ssl-url').value.trim(),
          alert_days: Number(document.getElementById('ssl-days').value) || 14
        });
        LQ.toast('Monitor added', 'success');
        v['ssl-monitor'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-ssl]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/monitors/http/${b.dataset.delSsl}`); v['ssl-monitor'](el); };
    });
  };

  /* ==================== SNMP Infrastructure & Dynamic DNS (DDNS) ==================== */
  v['snmp-ddns'] = async function (el) {
    const [{ targets: snmpTargets }, { configs: ddnsConfigs }] = await Promise.all([
      LQ.api('GET', '/api/snmp'),
      LQ.api('GET', '/api/ddns')
    ]);

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>SNMP Switch/NAS Poller &amp; Dynamic DNS (DDNS)</h2>
          <div class="page-sub">Monitor router/switch/NAS interface throughput via SNMP and auto-update DuckDNS / Cloudflare DDNS</div>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <h3 class="card-title">SNMP Infrastructure Targets (v1 / v2c)</h3>
          <button class="btn btn-xs btn-primary" id="snmp-poll-btn">Poll All SNMP Now</button>
        </div>
        <form id="snmp-add-form" class="form-grid">
          <label class="field">Name<input type="text" id="sn-name" required placeholder="Synology NAS / Core Switch"></label>
          <label class="field">Host / IP<input type="text" id="sn-host" required placeholder="192.168.68.20"></label>
          <label class="field">Community<input type="text" id="sn-comm" value="public"></label>
          <label class="field">Version<select id="sn-ver"><option value="2c">SNMP v2c</option><option value="1">SNMP v1</option></select></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add SNMP Target</button></div>
        </form>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Target</th><th>SysName</th><th>Throughput (Rx / Tx)</th><th>Interfaces</th><th>Status</th><th></th></tr></thead>
            <tbody>
              ${snmpTargets.length ? snmpTargets.map((t) => `
                <tr>
                  <td><strong>${LQ.esc(t.name)}</strong><div class="mono small-text muted">${LQ.esc(t.host)}:${t.port}</div></td>
                  <td class="small-text">${LQ.esc(t.sys_name || '-')}</td>
                  <td class="mono small-text"><span style="color:var(--primary);">${t.last_in_mbps || 0} Mbps &darr;</span> / <span style="color:var(--accent);">${t.last_out_mbps || 0} Mbps &uarr;</span></td>
                  <td class="small-text">${(t.interfaces || []).slice(0, 4).map((i) => `<code>${LQ.esc(i.name)}:${LQ.esc(i.status)}</code>`).join(' ') || '-'}</td>
                  <td>${t.last_error ? `<span class="pill pill-red" title="${LQ.esc(t.last_error)}">Error</span>` : (t.last_checked ? '<span class="pill pill-green">OK</span>' : '<span class="pill">Pending</span>')}</td>
                  <td><button class="btn btn-xs btn-danger" data-del-sn="${t.id}">Delete</button></td>
                </tr>`).join('') : '<tr><td colspan="6" class="muted">No SNMP targets configured.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <h3 class="card-title">Dynamic DNS (DDNS) Updaters</h3>
          <button class="btn btn-xs btn-primary" id="ddns-run-btn">Sync DDNS Now</button>
        </div>
        <form id="ddns-add-form" class="form-grid">
          <label class="field">Label<input type="text" id="dd-name" required placeholder="Home DuckDNS"></label>
          <label class="field">Provider
            <select id="dd-prov">
              <option value="duckdns">DuckDNS</option>
              <option value="cloudflare">Cloudflare API v4</option>
              <option value="custom">Custom HTTP GET ({{IP}})</option>
            </select>
          </label>
          <label class="field">Hostname<input type="text" id="dd-host" required placeholder="myhome.duckdns.org"></label>
          <label class="field">Token / API Key<input type="password" id="dd-tok" placeholder="Token"></label>
          <label class="field">Zone ID (Cloudflare)<input type="text" id="dd-zone" placeholder="Optional"></label>
          <label class="field">Record ID (Cloudflare)<input type="text" id="dd-rec" placeholder="Optional"></label>
          <label class="field">Custom URL (if Custom)<input type="url" id="dd-url" placeholder="https://example.com/update?ip={{IP}}"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add DDNS</button></div>
        </form>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Label</th><th>Provider</th><th>Hostname</th><th>Last Public IP</th><th>Status</th><th></th></tr></thead>
            <tbody>
              ${ddnsConfigs.length ? ddnsConfigs.map((c) => `
                <tr>
                  <td><strong>${LQ.esc(c.name)}</strong></td>
                  <td><span class="pill pill-blue">${LQ.esc(c.provider)}</span></td>
                  <td class="mono small-text">${LQ.esc(c.hostname)}</td>
                  <td class="mono small-text">${LQ.esc(c.last_ip || '-')}</td>
                  <td class="small-text">${LQ.esc(c.last_status || 'Pending')}</td>
                  <td><button class="btn btn-xs btn-danger" data-del-dd="${c.id}">Delete</button></td>
                </tr>`).join('') : '<tr><td colspan="6" class="muted">No DDNS updaters configured.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById('snmp-poll-btn').onclick = async () => {
      await LQ.api('POST', '/api/snmp/poll', {});
      LQ.toast('SNMP poll complete', 'success');
      v['snmp-ddns'](el);
    };
    document.getElementById('snmp-add-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/snmp', {
          name: document.getElementById('sn-name').value.trim(),
          host: document.getElementById('sn-host').value.trim(),
          community: document.getElementById('sn-comm').value.trim(),
          version: document.getElementById('sn-ver').value
        });
        LQ.toast('SNMP target added', 'success');
        v['snmp-ddns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-sn]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/snmp/${b.dataset.delSn}`); v['snmp-ddns'](el); };
    });

    document.getElementById('ddns-run-btn').onclick = async () => {
      try {
        const res = await LQ.api('POST', '/api/ddns/run', {});
        LQ.toast(`DDNS synced (Public IP: ${res.publicIp || 'N/A'})`, 'success');
        v['snmp-ddns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    document.getElementById('ddns-add-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/ddns', {
          name: document.getElementById('dd-name').value.trim(),
          provider: document.getElementById('dd-prov').value,
          hostname: document.getElementById('dd-host').value.trim(),
          token_or_key: document.getElementById('dd-tok').value,
          zone_id: document.getElementById('dd-zone').value.trim(),
          record_id: document.getElementById('dd-rec').value.trim(),
          custom_url: document.getElementById('dd-url').value.trim()
        });
        LQ.toast('DDNS config saved', 'success');
        v['snmp-ddns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-dd]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/ddns/${b.dataset.delDd}`); v['snmp-ddns'](el); };
    });
  };

  /* ==================== Newly Observed / Threat Domains & Audit Log ==================== */
  let nodSuspiciousOnly = false;
  let threatLiveTimer = null;
  v['threat-audit'] = async function (el) {
    if (threatLiveTimer) { clearInterval(threatLiveTimer); threatLiveTimer = null; }
    const [{ domains }, { events }] = await Promise.all([
      LQ.api('GET', `/api/security/observed?suspicious=${nodSuspiciousOnly}&limit=100`),
      LQ.api('GET', '/api/audit?limit=150')
    ]);

    el.innerHTML = `
      <div class="page-header">
        <div>
          <div class="row-gap">
            <h2>Threat Intelligence &amp; Admin Audit Log</h2>
            <span class="pill pill-green"><span class="dot dot-green"></span> Live (5s)</span>
          </div>
          <div class="page-sub">Newly observed &amp; high-entropy/DGA-like domains seen on your LAN plus full admin activity trail</div>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <h3 class="card-title">Newly Observed &amp; Suspicious Domains</h3>
          <div class="row-gap">
            <label class="inline-check small-text"><input type="checkbox" id="nod-susp" ${nodSuspiciousOnly ? 'checked' : ''}> Suspicious / High-Entropy Only</label>
            <button class="btn btn-xs btn-danger" id="nod-clr">Clear List</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Domain</th><th>First Queried By</th><th>Entropy</th><th>Flags / Reason</th><th>Hits</th><th>First Seen</th><th>Action</th></tr></thead>
            <tbody>
              ${domains.length ? domains.map((d) => `
                <tr>
                  <td class="mono small-text"><strong>${LQ.esc(d.domain)}</strong></td>
                  <td class="mono small-text">${LQ.esc(d.client_ip)}</td>
                  <td class="mono small-text">${d.entropy}</td>
                  <td>${d.suspicious ? `<span class="pill pill-red">${LQ.esc(d.reason)}</span>` : '<span class="pill">New</span>'}</td>
                  <td>${LQ.fmtNum(d.hits)}</td>
                  <td class="small-text muted">${LQ.fmtRelTime(d.first_seen)}</td>
                  <td>
                    <div class="row-gap">
                      <button class="btn btn-xs nod-vt" data-dom="${LQ.esc(d.domain)}" type="button">VT</button>
                      <button class="btn btn-xs btn-danger nod-blk" data-dom="${LQ.esc(d.domain)}" type="button">Block</button>
                    </div>
                  </td>
                </tr>`).join('') : '<tr><td colspan="7" class="muted">No newly observed domains matching this filter yet.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card stack-md">
        <h3 class="card-title" style="margin-bottom:0;">Administrator Audit Log</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th></tr></thead>
            <tbody>
              ${events.length ? events.map((ev) => `
                <tr>
                  <td class="small-text muted">${LQ.fmtTime(ev.timestamp)}</td>
                  <td><strong>${LQ.esc(ev.actor)}</strong></td>
                  <td><code>${LQ.esc(ev.action)}</code></td>
                  <td class="small-text mono">${LQ.esc(ev.target || ev.details || '-')}</td>
                  <td class="small-text mono muted">${LQ.esc(ev.ip || '-')}</td>
                </tr>`).join('') : '<tr><td colspan="5" class="muted">No audit events recorded yet.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById('nod-susp').onchange = (e) => { nodSuspiciousOnly = e.target.checked; v['threat-audit'](el); };
    document.getElementById('nod-clr').onclick = async () => { await LQ.api('DELETE', '/api/security/observed'); v['threat-audit'](el); };
    el.querySelectorAll('.nod-blk').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('POST', '/api/domains', { type: 1, domain: b.dataset.dom, comment: 'Blocked from Threat Monitor' });
        LQ.toast(`Blocked ${b.dataset.dom}`, 'success');
      };
    });
    el.querySelectorAll('.nod-vt').forEach((b) => {
      b.onclick = () => {
        LQ.state.vtPrefill = b.dataset.dom;
        LQ.navigate('virustotal');
      };
    });

    threatLiveTimer = setInterval(() => {
      if (LQ.state.route !== 'threat-audit' || !document.getElementById('nod-susp')) {
        clearInterval(threatLiveTimer);
        threatLiveTimer = null;
        return;
      }
      v['threat-audit'](el);
    }, 5000);
  };

  /* ==================== VirusTotal Scanner Integration ==================== */
  v.virustotal = async function (el) {
    const cfg = await LQ.api('GET', '/api/virustotal/status').catch(() => ({ configured: false, maskedKey: '' }));
    const prefill = LQ.state.vtPrefill || '';
    LQ.state.vtPrefill = null;

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>VirusTotal Scanner</h2>
          <div class="page-sub">Scan files (up to 650 MB), URLs, domains, IPs, and file hashes directly inside GridHole via VirusTotal API v3</div>
        </div>
        <div class="row-gap">
          <span class="pill ${cfg.configured ? 'pill-green' : 'pill-amber'}" id="vt-cfg-pill">
            ${cfg.configured ? `API Key Active (${LQ.esc(cfg.maskedKey)})` : 'API Key Required'}
          </span>
          <a class="btn btn-sm" href="https://www.virustotal.com/gui/home/upload" target="_blank" rel="noopener noreferrer">Open VirusTotal Web &#8599;</a>
        </div>
      </div>

      ${LQ.isAdmin() ? `
        <div class="card">
          <form id="vt-key-form" class="row-gap" style="align-items:flex-end;flex-wrap:wrap;">
            <label class="field" style="flex:1;min-width:260px;">
              VirusTotal API v3 Key (<a href="https://www.virustotal.com/gui/my-apikey" target="_blank" rel="noopener noreferrer">Get free key &#8599;</a>)
              <input type="password" id="vt-api-key" placeholder="${cfg.configured ? 'Configured (' + LQ.esc(cfg.maskedKey) + ') — paste new key to replace' : 'Paste your 64-character VirusTotal API key'}">
            </label>
            <button class="btn btn-primary btn-sm" type="submit">Save API Key</button>
          </form>
        </div>
      ` : ''}

      <div class="grid-2">
        <div class="card stack-md">
          <div>
            <h3 class="card-title" style="margin-bottom:2px;">Scan URL, Domain, IP, or Hash</h3>
            <div class="small-text muted">Auto-detects URLs, domains, IPv4/IPv6, MD5, SHA-1, and SHA-256</div>
          </div>
          <form id="vt-lookup-form" class="stack-sm">
            <label class="field">Indicator
              <input type="text" id="vt-query" value="${LQ.esc(prefill)}" required placeholder="e.g. suspicious-domain.com, https://..., 1.2.3.4, or SHA-256">
            </label>
            <div class="row-gap">
              <button class="btn btn-primary btn-sm" id="vt-lookup-btn" type="submit">Analyze Indicator</button>
            </div>
          </form>
        </div>

        <div class="card stack-md">
          <div>
            <h3 class="card-title" style="margin-bottom:2px;">Upload &amp; Scan File</h3>
            <div class="small-text muted">Checks SHA-256 first, or uploads files (up to 650 MB via VirusTotal API)</div>
          </div>
          <form id="vt-upload-form" class="stack-sm">
            <div id="vt-dropzone" style="border:2px dashed var(--border);border-radius:12px;padding:18px 14px;text-align:center;cursor:pointer;background:var(--surface-2);transition:border-color 0.15s,background 0.15s;">
              <div id="vt-drop-label" style="font-weight:600;">Drop a file here to scan, or click to choose</div>
              <div class="small-text muted" id="vt-drop-sub">Max 650 MB &bull; SHA-256 checked locally before upload</div>
              <input type="file" id="vt-file-input" style="display:none;">
            </div>
            <div class="row-gap" style="justify-content:space-between;align-items:center;">
              <label class="inline-check small-text">
                <input type="checkbox" id="vt-force-upload"> Force fresh upload (skip hash cache)
              </label>
              <button class="btn btn-primary btn-sm" id="vt-upload-btn" type="submit">Scan File</button>
            </div>
          </form>
        </div>
      </div>

      <div id="vt-result-root"></div>`;

    const resultRoot = document.getElementById('vt-result-root');

    function renderResult(r) {
      if (!r) return;
      const st = r.stats || {};
      const total = (st.malicious || 0) + (st.suspicious || 0) + (st.harmless || 0) + (st.undetected || 0);
      const verdictPill = st.malicious > 0
        ? `<span class="pill pill-red">${st.malicious} Malicious</span>`
        : (st.suspicious > 0
          ? `<span class="pill pill-amber">${st.suspicious} Suspicious</span>`
          : (r.status === 'queued'
            ? '<span class="pill pill-blue">Scanning in progress...</span>'
            : `<span class="pill pill-green">Clean (${st.harmless || 0}/${total})</span>`));

      const cats = Object.values(r.categories || {});
      const metaBits = [
        r.type ? `Type: ${r.type.toUpperCase()}` : '',
        r.meaningful_name ? `Name: ${r.meaningful_name}` : '',
        r.as_owner ? `ASN: ${r.as_owner}` : '',
        r.country ? `Country: ${r.country}` : '',
        r.registrar ? `Registrar: ${r.registrar}` : '',
        cats.length ? `Categories: ${cats.slice(0, 4).join(', ')}` : ''
      ].filter(Boolean);

      const engines = Array.isArray(r.engines) ? r.engines : [];
      resultRoot.innerHTML = `
        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <div>
              <h3 class="card-title" style="margin-bottom:2px;">${LQ.esc(r.query || r.sha256 || 'Analysis Report')}</h3>
              <div class="small-text muted">${LQ.esc(metaBits.join(' • ') || 'VirusTotal v3 Report')}</div>
            </div>
            <div class="row-gap">
              ${verdictPill}
              ${r.guiUrl ? `<a class="btn btn-xs" href="${LQ.esc(r.guiUrl)}" target="_blank" rel="noopener noreferrer">Full VT Report &#8599;</a>` : ''}
            </div>
          </div>

          <div class="stats-grid" style="grid-template-columns:repeat(auto-fit,minmax(130px,1fr));">
            <div class="stat-card"><div class="stat-label">Malicious</div><div class="stat-value" style="color:${st.malicious > 0 ? 'var(--danger)' : 'var(--text)'};">${st.malicious || 0}</div></div>
            <div class="stat-card"><div class="stat-label">Suspicious</div><div class="stat-value" style="color:${st.suspicious > 0 ? 'var(--warning)' : 'var(--text)'};">${st.suspicious || 0}</div></div>
            <div class="stat-card"><div class="stat-label">Harmless</div><div class="stat-value" style="color:var(--accent);">${st.harmless || 0}</div></div>
            <div class="stat-card"><div class="stat-label">Undetected</div><div class="stat-value">${st.undetected || 0}</div></div>
          </div>

          ${engines.length ? `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Security Vendor</th><th>Category</th><th>Detection</th></tr></thead>
                <tbody>
                  ${engines.map((e) => {
                    const cls = e.category === 'malicious' ? 'pill-red' : (e.category === 'suspicious' ? 'pill-amber' : (e.category === 'harmless' ? 'pill-green' : ''));
                    return `
                      <tr>
                        <td><strong>${LQ.esc(e.engine)}</strong></td>
                        <td><span class="pill ${cls}">${LQ.esc(e.category)}</span></td>
                        <td class="mono small-text">${LQ.esc(e.result || '-')}</td>
                      </tr>`;
                  }).join('')}
                </tbody>
              </table>
            </div>
          ` : ''}
        </div>`;
    }

    async function pollAnalysisIfQueued(initial) {
      renderResult(initial);
      if (initial.status !== 'queued' || !initial.analysisId) return;
      for (let i = 0; i < 12; i++) {
        await new Promise((r) => setTimeout(r, 3000));
        if (LQ.state.route !== 'virustotal') return;
        const next = await LQ.api('GET', `/api/virustotal/analyses/${encodeURIComponent(initial.analysisId)}`).catch(() => null);
        if (!next) break;
        renderResult(next);
        if (next.status === 'completed') break;
      }
    }

    const keyForm = document.getElementById('vt-key-form');
    if (keyForm) {
      keyForm.onsubmit = async (e) => {
        e.preventDefault();
        try {
          const apiKey = document.getElementById('vt-api-key').value.trim();
          const saved = await LQ.api('PUT', '/api/virustotal/config', { apiKey });
          const pill = document.getElementById('vt-cfg-pill');
          if (pill) {
            pill.className = `pill ${saved.configured ? 'pill-green' : 'pill-amber'}`;
            pill.textContent = saved.configured ? `API Key Active (${saved.maskedKey})` : 'API Key Required';
          }
          document.getElementById('vt-api-key').value = '';
          LQ.toast(saved.configured ? 'VirusTotal API key saved' : 'VirusTotal API key cleared', 'success');
        } catch (err) {
          LQ.toast(err.message || 'Failed to save API key', 'error');
        }
      };
    }

    const runLookup = async (query) => {
      const btn = document.getElementById('vt-lookup-btn');
      btn.disabled = true;
      btn.textContent = 'Analyzing...';
      try {
        const res = await LQ.api('POST', '/api/virustotal/lookup', { query });
        await pollAnalysisIfQueued(res);
      } catch (err) {
        resultRoot.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Analyze Indicator';
      }
    };

    document.getElementById('vt-lookup-form').onsubmit = async (e) => {
      e.preventDefault();
      await runLookup(document.getElementById('vt-query').value.trim());
    };

    let selectedFile = null;
    const dropzone = document.getElementById('vt-dropzone');
    const fileInput = document.getElementById('vt-file-input');
    const dropLabel = document.getElementById('vt-drop-label');
    const dropSub = document.getElementById('vt-drop-sub');

    const scanFile = async (file) => {
      if (!file) {
        LQ.toast('Select or drop a file first', 'error');
        return;
      }
      if (file.size > 650 * 1024 * 1024) {
        resultRoot.innerHTML = '<div class="form-error">File exceeds VirusTotal\'s 650 MB maximum upload limit.</div>';
        return;
      }
      const btn = document.getElementById('vt-upload-btn');
      btn.disabled = true;
      btn.textContent = 'Uploading...';
      try {
        const force = document.getElementById('vt-force-upload').checked;
        const resp = await fetch(`/api/virustotal/upload?force=${force}`, {
          method: 'POST',
          headers: { 'X-File-Name': file.name, 'Content-Type': 'application/octet-stream' },
          body: file
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
        await pollAnalysisIfQueued(data);
      } catch (err) {
        resultRoot.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Scan File';
      }
    };

    const setPickedFile = (file) => {
      selectedFile = file || null;
      if (selectedFile && dropLabel && dropSub) {
        const mb = (selectedFile.size / (1024 * 1024)).toFixed(2);
        dropLabel.textContent = selectedFile.name;
        dropSub.textContent = `${mb} MB • Ready`;
      }
    };

    if (dropzone && fileInput) {
      dropzone.onclick = () => fileInput.click();
      fileInput.onchange = () => setPickedFile(fileInput.files && fileInput.files[0]);
      dropzone.ondragover = (e) => {
        e.preventDefault();
        dropzone.style.borderColor = 'var(--primary)';
      };
      dropzone.ondragleave = () => {
        dropzone.style.borderColor = 'var(--border)';
      };
      dropzone.ondrop = async (e) => {
        e.preventDefault();
        dropzone.style.borderColor = 'var(--border)';
        const file = e.dataTransfer?.files?.[0];
        if (file) {
          setPickedFile(file);
          await scanFile(file);
        }
      };
    }

    document.getElementById('vt-upload-form').onsubmit = async (e) => {
      e.preventDefault();
      await scanFile(selectedFile || (fileInput.files && fileInput.files[0]));
    };

    if (prefill && cfg.configured) {
      await runLookup(prefill);
    }
  };

  /* ==================== Port & Exposure Guard (Home Security Hardening) ==================== */
  let guardLiveTimer = null;
  v['security-guard'] = async function (el) {
    if (guardLiveTimer) { clearInterval(guardLiveTimer); guardLiveTimer = null; }
    const data = await LQ.api('GET', '/api/security/guard');
    const posture = data.posture || { score: 0, passed: 0, total: 0, checks: [] };
    const wan = data.wan || { publicIp: '', openPorts: [], open_details: [], checkedAt: null };
    const targets = data.targets || [];
    const scoreCol = posture.score >= 85 ? 'var(--accent)' : (posture.score >= 60 ? 'var(--warning)' : 'var(--danger)');

    el.innerHTML = `
      <div class="page-header">
        <div>
          <div class="row-gap">
            <h2>Network Security &amp; Port Exposure Guard</h2>
            <span class="pill pill-green"><span class="dot dot-green"></span> Live (10s)</span>
          </div>
          <div class="page-sub">Detect newly opened LAN ports, accidental Public WAN port forwarding / UPnP leaks, and insecure services</div>
        </div>
        <div class="row-gap">
          ${LQ.isAdmin() ? '<button class="btn btn-primary btn-sm" id="guard-scan-btn" type="button">Scan LAN &amp; WAN Now</button>' : ''}
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <div>
              <h3 class="card-title" style="margin-bottom:2px;">Home Network Hardening Score</h3>
              <div class="small-text muted">${posture.passed} of ${posture.total} security controls active</div>
            </div>
            <div style="font-size:1.75rem;font-weight:800;color:${scoreCol};">${posture.score}%</div>
          </div>
          <div class="stack-sm">
            ${(posture.checks || []).map((c) => `
              <div class="row-gap" style="justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);">
                <div>
                  <div style="font-weight:600;font-size:0.9rem;">${LQ.esc(c.label)}</div>
                  <div class="small-text muted">${LQ.esc(c.detail)}</div>
                </div>
                <span class="pill ${c.ok ? 'pill-green' : 'pill-amber'}">${c.ok ? 'Pass' : 'Action'}</span>
              </div>`).join('')}
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <div>
              <h3 class="card-title" style="margin-bottom:2px;">Public WAN Port Exposure Check</h3>
              <div class="small-text muted">Public IP: <code>${LQ.esc(wan.publicIp || 'Detecting...')}</code> &bull; ${wan.checkedAt ? `Checked ${LQ.fmtRelTime(wan.checkedAt)}` : 'Not scanned yet'}</div>
            </div>
            <span class="pill ${(wan.open_details || []).length === 0 ? 'pill-green' : 'pill-red'}">
              ${(wan.open_details || []).length === 0 ? 'No WAN Ports Exposed' : `${wan.open_details.length} Port(s) Exposed!`}
            </span>
          </div>
          ${(wan.open_details || []).length > 0 ? `
            <div class="form-error">
              <strong>Warning:</strong> Your Public IP has open ports reachable from the internet! Disable UPnP on your router or remove unintended port forwarding rules.
            </div>
            <div class="row-gap" style="flex-wrap:wrap;">
              ${wan.open_details.map((p) => `<span class="pill pill-red">${p.port} (${LQ.esc(p.name)})</span>`).join('')}
            </div>
          ` : `
            <div class="info-banner">
              Checked common high-risk ports (FTP 21, SSH 22, Telnet 23, DNS 53, HTTP/S 80/443, SMB 445, RDP 3389, VNC 5900, 8080, 8085, 9000) against your Public WAN IP — none are exposed.
            </div>
          `}
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <div>
            <h3 class="card-title" style="margin-bottom:2px;">Watched LAN Hosts &amp; Open-Port Baseline</h3>
            <div class="small-text muted">Monitors your Router, Server, and critical LAN devices every 10 minutes for newly opened ports</div>
          </div>
        </div>
        ${LQ.isAdmin() ? `
          <form id="guard-add-form" class="form-grid">
            <label class="field">Device Name<input type="text" id="guard-name" required placeholder="e.g. NAS or Proxmox"></label>
            <label class="field">LAN IP Address<input type="text" id="guard-host" required placeholder="192.168.68.65"></label>
            <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Watch Host</button></div>
          </form>
        ` : ''}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Host</th><th>Open Ports</th><th>Changes</th><th>Last Checked</th><th>Action</th></tr></thead>
            <tbody>
              ${targets.length ? targets.map((t) => {
                const openHtml = (t.open_details || []).length
                  ? t.open_details.map((p) => {
                      const cls = p.isNew || p.risk === 'critical' ? 'pill-red' : (p.risk === 'high' ? 'pill-amber' : 'pill-blue');
                      return `<span class="pill ${cls}" title="${LQ.esc(p.note)}" style="margin:2px;">${p.port} ${LQ.esc(p.name)}${p.isNew ? ' (NEW)' : ''}</span>`;
                    }).join('')
                  : '<span class="small-text muted">No watched ports open</span>';
                const changePill = (t.new_ports || []).length > 0
                  ? `<span class="pill pill-red">${t.new_ports.length} New Port(s)</span>`
                  : '<span class="pill pill-green">Matches Baseline</span>';
                return `
                  <tr>
                    <td><strong>${LQ.esc(t.name)}</strong><div class="mono small-text muted">${LQ.esc(t.host)}</div></td>
                    <td>${openHtml}</td>
                    <td>${changePill}</td>
                    <td class="small-text muted">${t.last_checked ? LQ.fmtRelTime(t.last_checked) : 'Pending'}</td>
                    <td>
                      <div class="row-gap">
                        ${(t.new_ports || []).length > 0 && LQ.isAdmin() ? `<button class="btn btn-xs btn-success guard-trust" data-id="${t.id}" type="button">Trust Baseline</button>` : ''}
                        ${LQ.isAdmin() ? `<button class="btn btn-xs btn-danger guard-del" data-id="${t.id}" type="button">Remove</button>` : ''}
                      </div>
                    </td>
                  </tr>`;
              }).join('') : '<tr><td colspan="5" class="muted">No watched hosts yet.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    const scanBtn = document.getElementById('guard-scan-btn');
    if (scanBtn) {
      scanBtn.onclick = async () => {
        scanBtn.disabled = true;
        scanBtn.textContent = 'Scanning...';
        try {
          await LQ.api('POST', '/api/security/guard/scan', { includeWan: true });
          LQ.toast('LAN & WAN port security scan complete', 'success');
          await v['security-guard'](el);
        } catch (err) {
          LQ.toast(err.message, 'error');
        } finally {
          scanBtn.disabled = false;
          scanBtn.textContent = 'Scan LAN & WAN Now';
        }
      };
    }

    const addForm = document.getElementById('guard-add-form');
    if (addForm) {
      addForm.onsubmit = async (e) => {
        e.preventDefault();
        try {
          await LQ.api('POST', '/api/security/guard/targets', {
            name: document.getElementById('guard-name').value.trim(),
            host: document.getElementById('guard-host').value.trim()
          });
          await LQ.api('POST', '/api/security/guard/scan', { includeWan: false });
          LQ.toast('Host added & scanned', 'success');
          v['security-guard'](el);
        } catch (err) { LQ.toast(err.message, 'error'); }
      };
    }

    el.querySelectorAll('.guard-trust').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('POST', `/api/security/guard/targets/${b.dataset.id}/trust`, {});
        LQ.toast('Port baseline updated', 'success');
        v['security-guard'](el);
      };
    });
    el.querySelectorAll('.guard-del').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/security/guard/targets/${b.dataset.id}`);
        v['security-guard'](el);
      };
    });

    guardLiveTimer = setInterval(() => {
      if (LQ.state.route !== 'security-guard' || !document.getElementById('guard-scan-btn')) {
        clearInterval(guardLiveTimer);
        guardLiveTimer = null;
        return;
      }
      const activeEl = document.activeElement;
      if (activeEl && (activeEl.id === 'guard-name' || activeEl.id === 'guard-host')) return;
      v['security-guard'](el);
    }, 10000);
  };

  /* ==================== Firewall (UFW) & Fail2Ban Manager ==================== */
  let fwLiveTimer = null;
  v.firewall = async function (el) {
    if (fwLiveTimer) { clearInterval(fwLiveTimer); fwLiveTimer = null; }
    const data = await LQ.api('GET', '/api/firewall/overview');
    const ufw = data.ufw || { available: false, active: false, rules: [], defaults: {}, testMode: { active: false } };
    const logs = data.logs || { totalBlocks: 0, topAttackers: [], topPorts: [], recentEvents: [] };
    const fail2ban = data.fail2ban || { available: false, jails: [] };
    const snapshots = data.snapshots || [];

    const testSecLeft = ufw.testMode?.active ? Math.max(0, Math.ceil((ufw.testMode.expiresAt - Date.now()) / 1000)) : 0;

    el.innerHTML = `
      <div class="page-header">
        <div>
          <div class="row-gap">
            <h2>Firewall (UFW) &amp; Intrusion Guard</h2>
            <span class="pill ${ufw.active ? 'pill-green' : 'pill-red'}">${ufw.available ? (ufw.active ? 'UFW Active' : 'UFW Inactive') : 'UFW Unavailable'}</span>
            <span class="pill pill-green"><span class="dot dot-green"></span> Live (5s)</span>
          </div>
          <div class="page-sub">Manage UFW rules with 60s auto-rollback Test Mode, live blocked-packet analytics, Time Machine snapshots &amp; Fail2Ban</div>
        </div>
        <div class="row-gap">
          ${LQ.isAdmin() && ufw.available ? `
            <button class="btn btn-sm ${ufw.active ? 'btn-danger' : 'btn-primary'}" id="fw-toggle-btn" type="button">${ufw.active ? 'Disable UFW' : 'Enable UFW'}</button>
            <button class="btn btn-sm" id="fw-snap-btn" type="button">Save Snapshot</button>
          ` : ''}
        </div>
      </div>

      ${!ufw.available ? `<div class="form-error">${LQ.esc(ufw.reason || 'UFW is not reachable in this container.')}</div>` : ''}

      ${ufw.testMode?.active ? `
        <div class="card" style="border-color:var(--warning);background:rgba(245,158,11,0.12);">
          <div class="row-gap" style="justify-content:space-between;flex-wrap:wrap;">
            <div>
              <strong>Test Mode Active — Auto-Rollback in <span id="fw-test-sec">${testSecLeft}</span>s</strong>
              <div class="small-text muted">Rule applied: <code>${LQ.esc(ufw.testMode.summary || '')}</code></div>
            </div>
            <div class="row-gap">
              <button class="btn btn-sm btn-primary" id="fw-confirm-test" type="button">Confirm &amp; Keep Rule</button>
              <button class="btn btn-sm btn-danger" id="fw-rollback-test" type="button">Rollback Now</button>
            </div>
          </div>
        </div>
      ` : ''}

      <div class="stats-grid" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr));">
        <div class="stat-card">
          <div class="stat-label">Active Rules</div>
          <div class="stat-value">${ufw.rules?.length || 0}</div>
          <div class="stat-sub">Default In: <strong>${LQ.esc(ufw.defaults?.incoming || 'deny')}</strong> &bull; Out: <strong>${LQ.esc(ufw.defaults?.outgoing || 'allow')}</strong></div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Recent UFW Blocks</div>
          <div class="stat-value" style="color:${logs.totalBlocks > 0 ? 'var(--warning)' : 'var(--accent)'};">${LQ.fmtNum(logs.totalBlocks || 0)}</div>
          <div class="stat-sub">${LQ.esc(ufw.logging || 'logging')}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Top Blocked Source</div>
          <div class="stat-value mono" style="font-size:1.05rem;">${LQ.esc(logs.topAttackers?.[0]?.ip || 'None')}</div>
          <div class="stat-sub">${logs.topAttackers?.[0] ? `${logs.topAttackers[0].count} blocked hits` : 'Clean'}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Time Machine Snapshots</div>
          <div class="stat-value">${snapshots.length}</div>
          <div class="stat-sub">Saved UFW rule states</div>
        </div>
      </div>

      ${LQ.isAdmin() && ufw.available ? `
        <div class="card stack-md">
          <h3 class="card-title" style="margin-bottom:0;">Add Firewall Rule</h3>
          <form id="fw-add-form" class="form-grid">
            <label class="field">Action
              <select id="fw-act">
                <option value="allow">ALLOW</option>
                <option value="deny">DENY</option>
                <option value="limit">LIMIT (Rate-limit brute force)</option>
                <option value="reject">REJECT</option>
              </select>
            </label>
            <label class="field">Direction
              <select id="fw-dir">
                <option value="in">Inbound (IN)</option>
                <option value="out">Outbound (OUT)</option>
              </select>
            </label>
            <label class="field">Port / Range (optional)<input type="text" id="fw-port" placeholder="e.g. 22, 8085, or 8000:8100"></label>
            <label class="field">Protocol
              <select id="fw-proto">
                <option value="any">TCP &amp; UDP</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
            <label class="field">Source IP / CIDR<input type="text" id="fw-from" value="any" placeholder="any or 192.168.68.0/24"></label>
            <label class="field">Comment<input type="text" id="fw-comment" placeholder="e.g. Allow LAN SSH"></label>
            <div class="row-gap" style="align-items:flex-end;grid-column:1 / -1;justify-content:space-between;">
              <label class="inline-check small-text">
                <input type="checkbox" id="fw-test-mode" checked> 60s Safe Test Mode (auto-rolls back if not confirmed)
              </label>
              <button class="btn btn-primary btn-sm" type="submit">Apply Firewall Rule</button>
            </div>
          </form>
        </div>
      ` : ''}

      <div class="card stack-md">
        <h3 class="card-title" style="margin-bottom:0;">Active UFW Rules (${ufw.rules?.length || 0})</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>#</th><th>To / Port</th><th>Action</th><th>From</th><th>Comment</th><th></th></tr></thead>
            <tbody>
              ${(ufw.rules || []).length ? ufw.rules.map((r) => {
                const pillCls = r.action.startsWith('ALLOW') ? 'pill-green' : (r.action.startsWith('LIMIT') ? 'pill-amber' : 'pill-red');
                return `
                  <tr>
                    <td class="mono muted">${r.num}</td>
                    <td class="mono"><strong>${LQ.esc(r.to)}</strong>${r.v6 ? ' <span class="pill">IPv6</span>' : ''}</td>
                    <td><span class="pill ${pillCls}">${LQ.esc(r.action)}</span></td>
                    <td class="mono small-text">${LQ.esc(r.from)}</td>
                    <td class="small-text muted">${LQ.esc(r.comment || '-')}</td>
                    <td>${LQ.isAdmin() ? `<button class="btn btn-xs btn-danger fw-del" data-num="${r.num}" type="button">Delete</button>` : ''}</td>
                  </tr>`;
              }).join('') : '<tr><td colspan="6" class="muted">No UFW rules configured.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <h3 class="card-title" style="margin-bottom:0;">Top Blocked Attackers &amp; Ports</h3>
          <div class="grid-2" style="gap:10px;">
            <div>
              <div class="small-text muted" style="font-weight:700;margin-bottom:6px;">Top Source IPs</div>
              ${(logs.topAttackers || []).length ? logs.topAttackers.map((a) => `
                <div class="row-gap" style="justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border);">
                  <span class="mono small-text">${LQ.esc(a.ip)}</span>
                  <div class="row-gap">
                    <span class="pill pill-red">${a.count}</span>
                    ${LQ.isAdmin() ? `<button class="btn btn-xs btn-danger fw-ban-ip" data-ip="${LQ.esc(a.ip)}" type="button">Deny</button>` : ''}
                  </div>
                </div>`).join('') : '<div class="small-text muted">No blocked IPs in log</div>'}
            </div>
            <div>
              <div class="small-text muted" style="font-weight:700;margin-bottom:6px;">Top Targeted Ports</div>
              ${(logs.topPorts || []).length ? logs.topPorts.map((p) => `
                <div class="row-gap" style="justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border);">
                  <span class="mono small-text">${LQ.esc(p.port)}</span>
                  <span class="pill pill-amber">${p.count}</span>
                </div>`).join('') : '<div class="small-text muted">No blocked ports in log</div>'}
            </div>
          </div>
        </div>

        <div class="card stack-md">
          <h3 class="card-title" style="margin-bottom:0;">Time Machine Snapshots &amp; Fail2Ban</h3>
          <div class="table-wrap" style="max-height:220px;">
            <table>
              <thead><tr><th>Snapshot</th><th>Created</th><th>Action</th></tr></thead>
              <tbody>
                ${snapshots.length ? snapshots.map((s) => `
                  <tr>
                    <td><strong>${LQ.esc(s.name)}</strong><div class="small-text muted">${(s.summary || []).length} rules</div></td>
                    <td class="small-text muted">${LQ.fmtRelTime(s.created_at)}</td>
                    <td>
                      <div class="row-gap">
                        ${LQ.isAdmin() ? `<button class="btn btn-xs btn-primary fw-snap-rest" data-id="${s.id}" type="button">Restore</button>` : ''}
                        ${LQ.isAdmin() ? `<button class="btn btn-xs btn-danger fw-snap-del" data-id="${s.id}" type="button">Del</button>` : ''}
                      </div>
                    </td>
                  </tr>`).join('') : '<tr><td colspan="3" class="muted">No UFW snapshots saved yet.</td></tr>'}
              </tbody>
            </table>
          </div>
          <div style="border-top:1px solid var(--border);padding-top:10px;">
            <div class="small-text" style="font-weight:700;margin-bottom:4px;">Fail2Ban Status</div>
            ${!fail2ban.available ? `<div class="small-text muted">${LQ.esc(fail2ban.reason || 'Not active on host')}</div>` : `
              ${(fail2ban.jails || []).map((j) => `
                <div class="row-gap" style="justify-content:space-between;padding:4px 0;">
                  <span><strong>${LQ.esc(j.name)}</strong> (${j.currentlyBanned} banned)</span>
                  <div class="row-gap">${j.bannedIps.map((ip) => `<button class="btn btn-xs fw-unban" data-jail="${LQ.esc(j.name)}" data-ip="${LQ.esc(ip)}" type="button">Unban ${LQ.esc(ip)}</button>`).join('')}</div>
                </div>`).join('') || '<div class="small-text muted">No active Fail2Ban jails</div>'}
            `}
          </div>
        </div>
      </div>

      <div class="card stack-md">
        <h3 class="card-title" style="margin-bottom:0;">Live UFW Blocked Packet Log</h3>
        <div class="table-wrap" style="max-height:320px;">
          <table>
            <thead><tr><th>Time</th><th>Action</th><th>Iface</th><th>Source IP</th><th>Destination</th><th>Port / Proto</th></tr></thead>
            <tbody>
              ${(logs.recentEvents || []).length ? logs.recentEvents.slice(0, 60).map((ev) => `
                <tr>
                  <td class="small-text muted mono">${LQ.esc(ev.ts)}</td>
                  <td><span class="pill ${ev.action === 'BLOCK' ? 'pill-red' : 'pill-blue'}">${LQ.esc(ev.action)}</span></td>
                  <td class="mono small-text">${LQ.esc(ev.iface || '-')}</td>
                  <td class="mono small-text">${LQ.esc(ev.src)}${ev.spt ? ':' + ev.spt : ''}</td>
                  <td class="mono small-text">${LQ.esc(ev.dst)}</td>
                  <td class="mono small-text">${LQ.esc(ev.dpt || '-')} / ${LQ.esc(ev.proto || '-')}</td>
                </tr>`).join('') : '<tr><td colspan="6" class="muted">No UFW log entries found in /var/log/ufw.log.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    const toggleBtn = document.getElementById('fw-toggle-btn');
    if (toggleBtn) {
      toggleBtn.onclick = async () => {
        await LQ.api('POST', '/api/firewall/toggle', { enabled: !ufw.active });
        LQ.toast(`UFW ${!ufw.active ? 'enabled' : 'disabled'}`, 'success');
        v.firewall(el);
      };
    }

    const snapBtn = document.getElementById('fw-snap-btn');
    if (snapBtn) {
      snapBtn.onclick = async () => {
        await LQ.api('POST', '/api/firewall/snapshots', {});
        LQ.toast('UFW snapshot saved', 'success');
        v.firewall(el);
      };
    }

    const confirmBtn = document.getElementById('fw-confirm-test');
    if (confirmBtn) {
      confirmBtn.onclick = async () => {
        await LQ.api('POST', '/api/firewall/test/confirm', {});
        LQ.toast('Firewall rule confirmed & kept', 'success');
        v.firewall(el);
      };
    }
    const rollbackBtn = document.getElementById('fw-rollback-test');
    if (rollbackBtn) {
      rollbackBtn.onclick = async () => {
        await LQ.api('POST', '/api/firewall/test/rollback', {});
        LQ.toast('Test rule rolled back', 'info');
        v.firewall(el);
      };
    }

    const addForm = document.getElementById('fw-add-form');
    if (addForm) {
      addForm.onsubmit = async (e) => {
        e.preventDefault();
        try {
          await LQ.api('POST', '/api/firewall/rules', {
            action: document.getElementById('fw-act').value,
            direction: document.getElementById('fw-dir').value,
            port: document.getElementById('fw-port').value.trim(),
            proto: document.getElementById('fw-proto').value,
            from: document.getElementById('fw-from').value.trim() || 'any',
            comment: document.getElementById('fw-comment').value.trim(),
            testMode: document.getElementById('fw-test-mode').checked
          });
          LQ.toast('Firewall rule applied', 'success');
          v.firewall(el);
        } catch (err) { LQ.toast(err.message, 'error'); }
      };
    }

    el.querySelectorAll('.fw-del').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/firewall/rules/${b.dataset.num}`);
        LQ.toast(`Rule #${b.dataset.num} deleted`, 'success');
        v.firewall(el);
      };
    });
    el.querySelectorAll('.fw-ban-ip').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('POST', '/api/firewall/rules', { action: 'deny', direction: 'in', from: b.dataset.ip, comment: 'Blocked from UFW log', testMode: false });
        LQ.toast(`Blocked ${b.dataset.ip} in UFW`, 'success');
        v.firewall(el);
      };
    });
    el.querySelectorAll('.fw-snap-rest').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('POST', `/api/firewall/snapshots/${b.dataset.id}/restore`, {});
        LQ.toast('UFW snapshot restored', 'success');
        v.firewall(el);
      };
    });
    el.querySelectorAll('.fw-snap-del').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/firewall/snapshots/${b.dataset.id}`);
        v.firewall(el);
      };
    });
    el.querySelectorAll('.fw-unban').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('POST', '/api/firewall/fail2ban/unban', { jail: b.dataset.jail, ip: b.dataset.ip });
        LQ.toast(`Unbanned ${b.dataset.ip}`, 'success');
        v.firewall(el);
      };
    });

    fwLiveTimer = setInterval(() => {
      if (LQ.state.route !== 'firewall' || !document.getElementById('fw-act')) {
        clearInterval(fwLiveTimer);
        fwLiveTimer = null;
        return;
      }
      const activeEl = document.activeElement;
      if (activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'SELECT')) return;
      v.firewall(el);
    }, 5000);
  };
})(window.LQ);
