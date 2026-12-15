'use strict';

const crypto = require('node:crypto');
const net = require('node:net');
const db = require('./db');

const VT_BASE = 'https://www.virustotal.com/api/v3';

function getApiKey() {
  const settings = db.getSettings();
  return String(settings.virustotal?.apiKey || process.env.VIRUSTOTAL_API_KEY || '').trim();
}

function getConfigStatus() {
  const key = getApiKey();
  return {
    configured: Boolean(key),
    maskedKey: key ? `${key.slice(0, 4)}...${key.slice(-4)}` : ''
  };
}

function setApiKey(apiKey) {
  const clean = String(apiKey || '').trim();
  db.patchSettings({ virustotal: { apiKey: clean } });
  return getConfigStatus();
}

async function vtFetch(path, options = {}) {
  const key = getApiKey();
  if (!key) {
    const err = new Error('VirusTotal API key is not configured');
    err.status = 400;
    throw err;
  }
  const headers = {
    'x-apikey': key,
    ...(options.headers || {})
  };
  const res = await fetch(`${VT_BASE}${path}`, {
    ...options,
    headers,
    signal: AbortSignal.timeout(options.timeoutMs || 20000)
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) {
    const msg = json?.error?.message || `VirusTotal HTTP ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return json;
}

function normalizeReport(type, query, json) {
  const data = json?.data || {};
  const attrs = data.attributes || {};
  const stats = attrs.last_analysis_stats || attrs.stats || {};
  const results = attrs.last_analysis_results || attrs.results || {};
  const engines = Object.entries(results)
    .map(([engine, r]) => ({
      engine,
      category: r?.category || 'undetected',
      result: r?.result || ''
    }))
    .sort((a, b) => {
      const rank = (c) => (c === 'malicious' ? 0 : c === 'suspicious' ? 1 : c === 'harmless' ? 2 : 3);
      return rank(a.category) - rank(b.category) || a.engine.localeCompare(b.engine);
    });

  let guiUrl = 'https://www.virustotal.com/gui/home/upload';
  if (type === 'domain') guiUrl = `https://www.virustotal.com/gui/domain/${encodeURIComponent(query)}`;
  else if (type === 'ip') guiUrl = `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(query)}`;
  else if (type === 'file') guiUrl = `https://www.virustotal.com/gui/file/${encodeURIComponent(data.id || query)}`;
  else if (type === 'url' && data.id) guiUrl = `https://www.virustotal.com/gui/url/${encodeURIComponent(data.id)}`;

  return {
    type,
    query,
    id: data.id || '',
    status: attrs.status || 'completed',
    reputation: Number(attrs.reputation ?? 0),
    stats: {
      malicious: Number(stats.malicious || 0),
      suspicious: Number(stats.suspicious || 0),
      harmless: Number(stats.harmless || 0),
      undetected: Number(stats.undetected || 0),
      timeout: Number(stats.timeout || 0)
    },
    categories: attrs.categories || {},
    registrar: attrs.registrar || '',
    country: attrs.country || '',
    as_owner: attrs.as_owner || '',
    meaningful_name: attrs.meaningful_name || '',
    sha256: attrs.sha256 || (type === 'file' ? (data.id || query) : ''),
    last_analysis_date: attrs.last_analysis_date ? Number(attrs.last_analysis_date) * 1000 : null,
    engines: engines.slice(0, 60),
    guiUrl
  };
}

function detectIndicatorType(raw) {
  const s = String(raw || '').trim();
  if (!s) return { type: 'unknown', value: '' };
  if (net.isIP(s)) return { type: 'ip', value: s };
  if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(s)) {
    return { type: 'file', value: s.toLowerCase() };
  }
  if (/^https?:\/\//i.test(s)) return { type: 'url', value: s };
  const cleanDomain = s.replace(/^\.+|\.+$/g, '').toLowerCase();
  return { type: 'domain', value: cleanDomain };
}

async function lookupIndicator(rawInput) {
  const { type, value } = detectIndicatorType(rawInput);
  if (!value || type === 'unknown') {
    const err = new Error('Enter a valid URL, domain, IP address, or file hash (MD5/SHA1/SHA256)');
    err.status = 400;
    throw err;
  }

  if (type === 'ip') {
    const json = await vtFetch(`/ip_addresses/${encodeURIComponent(value)}`);
    return normalizeReport('ip', value, json);
  }
  if (type === 'domain') {
    const json = await vtFetch(`/domains/${encodeURIComponent(value)}`);
    return normalizeReport('domain', value, json);
  }
  if (type === 'file') {
    const json = await vtFetch(`/files/${encodeURIComponent(value)}`);
    return normalizeReport('file', value, json);
  }

  // URL: try base64url ID lookup first, or submit to /urls
  const urlId = Buffer.from(value).toString('base64url');
  try {
    const json = await vtFetch(`/urls/${encodeURIComponent(urlId)}`);
    return normalizeReport('url', value, json);
  } catch (err) {
    if (err.status !== 404) throw err;
    const body = new URLSearchParams({ url: value });
    const submit = await vtFetch('/urls', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString()
    });
    const analysisId = submit?.data?.id || '';
    return {
      type: 'url',
      query: value,
      id: urlId,
      analysisId,
      status: 'queued',
      stats: { malicious: 0, suspicious: 0, harmless: 0, undetected: 0, timeout: 0 },
      engines: [],
      guiUrl: `https://www.virustotal.com/gui/url/${encodeURIComponent(urlId)}`
    };
  }
}

async function uploadFile(buffer, filename = 'upload.bin', forceUpload = false) {
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  if (!forceUpload) {
    try {
      const existing = await vtFetch(`/files/${sha256}`);
      return { ...normalizeReport('file', sha256, existing), cached: true };
    } catch (err) {
      if (err.status !== 404) throw err;
    }
  }

  const form = new FormData();
  form.append('file', new Blob([buffer]), filename);
  let submit;
  if (buffer.length > 32 * 1024 * 1024) {
    const urlRes = await vtFetch('/files/upload_url');
    const uploadUrl = urlRes?.data;
    if (!uploadUrl) throw new Error('Failed to get VirusTotal large-file upload URL');
    const res = await fetch(uploadUrl, {
      method: 'POST',
      headers: { 'x-apikey': getApiKey() },
      body: form,
      signal: AbortSignal.timeout(180000)
    });
    const txt = await res.text();
    submit = txt ? JSON.parse(txt) : null;
    if (!res.ok) throw new Error(submit?.error?.message || `VirusTotal upload HTTP ${res.status}`);
  } else {
    submit = await vtFetch('/files', {
      method: 'POST',
      body: form,
      timeoutMs: 60000
    });
  }
  const analysisId = submit?.data?.id || '';
  return {
    type: 'file',
    query: sha256,
    sha256,
    filename,
    analysisId,
    status: 'queued',
    cached: false,
    stats: { malicious: 0, suspicious: 0, harmless: 0, undetected: 0, timeout: 0 },
    engines: [],
    guiUrl: `https://www.virustotal.com/gui/file/${sha256}`
  };
}

async function getAnalysis(analysisId) {
  const json = await vtFetch(`/analyses/${encodeURIComponent(analysisId)}`);
  const report = normalizeReport('analysis', analysisId, json);
  const sha256 = json?.meta?.file_info?.sha256 || '';
  const url = json?.meta?.url_info?.url || '';
  if (sha256) {
    report.sha256 = sha256;
    report.guiUrl = `https://www.virustotal.com/gui/file/${sha256}`;
  } else if (url) {
    const urlId = json?.meta?.url_info?.id || '';
    report.query = url;
    if (urlId) report.guiUrl = `https://www.virustotal.com/gui/url/${encodeURIComponent(urlId)}`;
  }
  return report;
}

module.exports = {
  getConfigStatus,
  setApiKey,
  lookupIndicator,
  uploadFile,
  getAnalysis
};
