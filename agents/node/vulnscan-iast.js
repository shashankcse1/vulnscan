#!/usr/bin/env node
/**
 * VulnScan Node IAST agent (Wave 35).
 * Usage: NODE_OPTIONS='--require ./agents/node/vulnscan-iast.js' node app.js
 * Env: VULNSCAN_URL, VULNSCAN_API_KEY, VULNSCAN_IAST_AGENT_ID, VULNSCAN_IAST_APP, VULNSCAN_IAST_RASP_BLOCK
 */
'use strict';

const http = require('http');
const https = require('https');
const { URL } = require('url');

const cfg = {
  apiUrl: (process.env.VULNSCAN_URL || 'http://localhost:8080').replace(/\/$/, ''),
  apiKey: process.env.VULNSCAN_API_KEY || '',
  agentId: process.env.VULNSCAN_IAST_AGENT_ID || `node-${process.pid}`,
  appName: process.env.VULNSCAN_IAST_APP || process.env.npm_package_name || 'node-app',
  raspBlock: String(process.env.VULNSCAN_IAST_RASP_BLOCK || 'false').toLowerCase() === 'true',
  version: '0.1.0',
};

const queue = [];
let flushing = false;

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r');
}

function report(eventType, severity, title, location, evidence) {
  queue.push({
    agentId: cfg.agentId,
    appName: cfg.appName,
    language: 'node',
    agentVersion: cfg.version,
    eventType,
    severity,
    title,
    location,
    evidence: String(evidence || '').slice(0, 240),
  });
  if (queue.length >= 5) flush();
  if (cfg.raspBlock && (severity === 'CRITICAL' || severity === 'HIGH')) {
    throw new Error(`[vulnscan-iast] blocked ${eventType}: ${title}`);
  }
}

function flush() {
  if (flushing || queue.length === 0) return;
  flushing = true;
  const batch = queue.splice(0, 50);
  const body = JSON.stringify(batch);
  try {
    const u = new URL(cfg.apiUrl + '/api/v1/iast/events');
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          ...(cfg.apiKey ? { 'X-API-Key': cfg.apiKey } : {}),
        },
        timeout: 10000,
      },
      (res) => {
        res.resume();
        flushing = false;
        if (queue.length) flush();
      }
    );
    req.on('error', () => {
      flushing = false;
    });
    req.write(body);
    req.end();
  } catch (_) {
    flushing = false;
  }
}

function looksSqli(sql) {
  const s = String(sql).toLowerCase();
  return (
    s.includes("' or ") ||
    s.includes('" or ') ||
    s.includes(' union select') ||
    s.includes(' drop table') ||
    s.includes('--') ||
    s.includes(' or 1=1') ||
    s.includes("'='")
  );
}

function looksCmd(cmd) {
  return /[;`$|]|&&|\n|\r/.test(String(cmd));
}

function looksSsrf(url) {
  const u = String(url).toLowerCase();
  return (
    u.includes('169.254.169.254') ||
    u.includes('metadata.google') ||
    u.includes('metadata.azure.com') ||
    u.includes('fd00:ec2::254')
  );
}

// child_process
try {
  const cp = require('child_process');
  for (const name of ['exec', 'execSync', 'spawn', 'spawnSync']) {
    if (typeof cp[name] !== 'function') continue;
    const orig = cp[name];
    cp[name] = function patched(...args) {
      const cmd = typeof args[0] === 'string' ? args[0] : Array.isArray(args[0]) ? args[0].join(' ') : '';
      if (looksCmd(cmd)) {
        report('COMMAND_INJECTION', 'CRITICAL', 'Suspicious process command', `child_process.${name}`, cmd);
      }
      return orig.apply(this, args);
    };
  }
} catch (_) {}

// pg Client.query
try {
  const Module = require('module');
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    const exp = origLoad.apply(this, arguments);
    if (request === 'pg' || request === 'pg/lib/client') {
      try {
        const Client = exp.Client || (exp.prototype && exp) || null;
        const proto = Client && Client.prototype;
        if (proto && proto.query && !proto.__vulnscanPatched) {
          const orig = proto.query;
          proto.query = function (config, values, cb) {
            const text = typeof config === 'string' ? config : config && config.text;
            if (text && looksSqli(text)) {
              report('SQL_INJECTION', 'CRITICAL', 'Suspicious SQL observed at runtime', 'pg.Client.query', text);
            }
            return orig.apply(this, arguments);
          };
          proto.__vulnscanPatched = true;
        }
      } catch (_) {}
    }
    return exp;
  };
} catch (_) {}

// http(s).request — SSRF / cleartext
function wrapRequest(lib, name) {
  const orig = lib.request;
  lib.request = function (options, cb) {
    let url = '';
    if (typeof options === 'string') url = options;
    else if (options instanceof URL) url = options.toString();
    else if (options && typeof options === 'object') {
      const proto = options.protocol || (name === 'https' ? 'https:' : 'http:');
      url = proto + '//' + (options.hostname || options.host || '') + (options.path || '/');
    }
    if (looksSsrf(url)) {
      report('SSRF_METADATA', 'CRITICAL', 'Metadata endpoint access', url, 'Possible SSRF to cloud metadata');
    } else if (String(url).startsWith('http://') && !/localhost|127\.0\.0\.1/.test(url)) {
      report('CLEARTEXT_HTTP', 'HIGH', 'Cleartext HTTP egress', url, 'Outbound HTTP without TLS');
    }
    return orig.apply(this, arguments);
  };
}
try {
  wrapRequest(http, 'http');
  wrapRequest(https, 'https');
} catch (_) {}

process.on('beforeExit', () => flush());
setInterval(() => flush(), 5000).unref();

report('AGENT_START', 'INFO', 'Node IAST agent started', 'vulnscan-iast.js', `app=${cfg.appName}`);
flush();

module.exports = { report, flush, cfg };
