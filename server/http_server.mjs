// AegisFlow — Zero-Dependency Hardened HTTP + Live SSE Orchestration Server.
// Serves static war-room UI from public/, deterministic + BYOK mission APIs,
// real Server-Sent Events (/api/missions/stream), and Markdown audit exports.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { ARTIFACT_TYPES } from '../public/engine/analyzers.mjs';
import { MISSION_PRESETS } from '../public/engine/presets.mjs';
import {
  AGENT_DAG,
  buildAuditMarkdown,
  runAutonomousMission,
} from '../public/engine/orchestrator.mjs';
import {
  ALLOWED_PROVIDER_HOSTS,
  PROVIDER_CONFIG,
  getProviderStatus,
  resolveProviderKey,
  synthesizeExecutiveBrief,
} from './llm_providers.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const PUBLIC_DIR_REAL = fs.realpathSync(PUBLIC_DIR);

export const MAX_BODY_BYTES = 262_144; // 256 KiB hard cap
const MAX_ARTIFACT_CHARS = 65_536;

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.md': 'text/markdown; charset=utf-8',
});

const SECURITY_HEADERS = Object.freeze({
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'content-security-policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; '),
});

function writeJson(res, statusCode, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Safely read and validate a JSON plain-object request body.
 * Returns { ok: true, data } OR { ok: false } after flushing HTTP 400 or 413 cleanly.
 */
async function readJsonObjectBody(req, res) {
  return new Promise((resolve) => {
    const chunks = [];
    let totalBytes = 0;
    let finished = false;

    req.on('data', (chunk) => {
      if (finished) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        finished = true;
        // Flush clean HTTP 413 and drain incoming stream instead of destroying socket mid-flight.
        writeJson(
          res,
          413,
          { error: 'Request payload exceeds 256 KiB limit' },
          { connection: 'close' },
        );
        req.resume();
        resolve({ ok: false });
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (finished) return;
      finished = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({ ok: true, data: {} });
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        writeJson(res, 400, { error: 'Malformed JSON request body' });
        resolve({ ok: false });
        return;
      }
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        writeJson(res, 400, { error: 'Request body must be a JSON object' });
        resolve({ ok: false });
        return;
      }
      resolve({ ok: true, data: parsed });
    });

    req.on('error', () => {
      if (finished) return;
      finished = true;
      if (!res.headersSent) writeJson(res, 400, { error: 'Request stream interrupted' });
      resolve({ ok: false });
    });
  });
}

function validateMissionPayload(body) {
  const out = {};

  if (body.presetId !== undefined) {
    if (typeof body.presetId !== 'string' || body.presetId.length > 64) {
      return { error: 'presetId must be a string (<= 64 chars)' };
    }
    out.presetId = body.presetId;
  }

  if (body.artifactText !== undefined && body.artifactText !== null) {
    if (typeof body.artifactText !== 'string') {
      return { error: 'artifactText must be a string' };
    }
    if (body.artifactText.length > MAX_ARTIFACT_CHARS) {
      return { error: `artifactText exceeds ${MAX_ARTIFACT_CHARS} characters` };
    }
    out.artifactText = body.artifactText;
  }

  if (body.artifactType !== undefined) {
    if (typeof body.artifactType !== 'string' || (body.artifactType !== 'auto' && !ARTIFACT_TYPES.includes(body.artifactType))) {
      return { error: `artifactType must be "auto" or one of: ${ARTIFACT_TYPES.join(', ')}` };
    }
    out.artifactType = body.artifactType;
  }

  if (body.filename !== undefined && body.filename !== null) {
    if (typeof body.filename !== 'string' || body.filename.length > 120 || /[\0\r\n]/.test(body.filename)) {
      return { error: 'filename must be a clean string (<= 120 chars)' };
    }
    out.filename = body.filename.trim();
  }

  if (body.requireHitl !== undefined) {
    if (typeof body.requireHitl !== 'boolean') {
      return { error: 'requireHitl must be a boolean' };
    }
    out.requireHitl = body.requireHitl;
  }

  if (body.hitlDecision !== undefined && body.hitlDecision !== null) {
    if (body.hitlDecision !== 'approve' && body.hitlDecision !== 'reject') {
      return { error: 'hitlDecision must be null, "approve", or "reject"' };
    }
    out.hitlDecision = body.hitlDecision;
  } else {
    out.hitlDecision = null;
  }

  if (body.maxSteps !== undefined) {
    if (typeof body.maxSteps !== 'number' || !Number.isFinite(body.maxSteps) || body.maxSteps < 1 || body.maxSteps > 20) {
      return { error: 'maxSteps must be a finite number between 1 and 20' };
    }
    out.maxSteps = Math.floor(body.maxSteps);
  }

  if (body.budgetUsd !== undefined) {
    if (typeof body.budgetUsd !== 'number' || !Number.isFinite(body.budgetUsd) || body.budgetUsd < 0.0001 || body.budgetUsd > 2.0) {
      return { error: 'budgetUsd must be a finite number between 0.0001 and 2.0' };
    }
    out.budgetUsd = body.budgetUsd;
  }

  if (body.provider !== undefined && body.provider !== null) {
    if (typeof body.provider !== 'string' || (body.provider !== 'deterministic' && !PROVIDER_CONFIG[body.provider])) {
      return { error: 'provider must be "deterministic" or one of openai, gemini, openrouter, anthropic' };
    }
    out.provider = body.provider;
  } else {
    out.provider = 'deterministic';
  }

  if (body.model !== undefined && body.model !== null) {
    if (typeof body.model !== 'string' || body.model.length > 80) {
      return { error: 'model must be a string (<= 80 chars)' };
    }
    out.model = body.model.trim();
  }

  return { value: out };
}

/** Resolve a static file strictly inside PUBLIC_DIR with traversal & symlink containment. */
function resolveStaticFile(rawPathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return { status: 400 };
  }
  if (decoded.includes('\0') || decoded.includes('\\') || decoded.includes('..') || decoded.includes('//')) {
    return { status: 400 };
  }
  const relPath = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  const candidate = path.resolve(PUBLIC_DIR_REAL, relPath);
  if (candidate !== PUBLIC_DIR_REAL && !candidate.startsWith(PUBLIC_DIR_REAL + path.sep)) {
    return { status: 403 };
  }
  let realFile;
  try {
    realFile = fs.realpathSync(candidate);
  } catch {
    return { status: 404 };
  }
  if (!realFile.startsWith(PUBLIC_DIR_REAL + path.sep)) {
    return { status: 403 };
  }
  let stat;
  try {
    stat = fs.lstatSync(realFile);
  } catch {
    return { status: 404 };
  }
  if (!stat.isFile()) return { status: 404 };
  return { status: 200, filePath: realFile, size: stat.size };
}

async function attachOptionalByokBrief({ provider, model, headerKey, mission, env }) {
  if (!provider || provider === 'deterministic') return null;
  const apiKey = resolveProviderKey(provider, headerKey, env);
  if (!apiKey) {
    return {
      provider,
      status: 'skipped',
      note: `No session key or server ${PROVIDER_CONFIG[provider].envVar} configured; deterministic audit completed cleanly.`,
    };
  }
  try {
    const brief = await synthesizeExecutiveBrief({ provider, apiKey, model, mission });
    return { ...brief, status: 'live' };
  } catch (err) {
    return {
      provider,
      status: 'fallback',
      note: err instanceof Error ? err.message : 'Upstream LLM call unavailable',
    };
  }
}

function guardApiPost(req, res) {
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    writeJson(res, 415, { error: 'Content-Type must be application/json' });
    req.resume();
    return false;
  }
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let originHost = '';
    try {
      originHost = new URL(String(origin)).host.toLowerCase();
    } catch {
      writeJson(res, 403, { error: 'Malformed Origin header rejected' });
      req.resume();
      return false;
    }
    const reqHost = String(req.headers.host || '').toLowerCase();
    if (!reqHost || originHost !== reqHost) {
      writeJson(res, 403, { error: 'Cross-origin POST rejected' });
      req.resume();
      return false;
    }
  }
  return true;
}

export function createAppServer({ env = process.env } = {}) {
  return http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    const rawUrl = req.url || '/';
    if (rawUrl.startsWith('//') || rawUrl.includes('\0') || rawUrl.includes('\\')) {
      writeJson(res, 400, { error: 'Invalid request path' });
      return;
    }
    let urlObj;
    try {
      urlObj = new URL(rawUrl, 'http://127.0.0.1');
    } catch {
      writeJson(res, 400, { error: 'Malformed request URL' });
      return;
    }
    const pathname = urlObj.pathname;

    // === API ROUTES ===
    if (pathname === '/api/health' && method === 'GET') {
      writeJson(res, 200, {
        ok: true,
        service: 'aegisflow-agent-os',
        version: '1.0.0',
        mode: 'live-server',
        agents: AGENT_DAG.length,
        providers: getProviderStatus(env),
      });
      return;
    }

    if (pathname === '/api/presets' && method === 'GET') {
      writeJson(res, 200, {
        presets: MISSION_PRESETS,
        agents: AGENT_DAG,
      });
      return;
    }

    if (pathname === '/api/providers' && method === 'GET') {
      writeJson(res, 200, {
        providers: getProviderStatus(env),
        allowedHosts: ALLOWED_PROVIDER_HOSTS,
        defaults: Object.fromEntries(
          Object.entries(PROVIDER_CONFIG).map(([k, v]) => [k, { defaultModel: v.defaultModel, envVar: v.envVar }]),
        ),
      });
      return;
    }

    if (pathname === '/api/missions/run' && method === 'POST') {
      if (!guardApiPost(req, res)) return;
      const parsed = await readJsonObjectBody(req, res);
      if (!parsed.ok) return;
      const check = validateMissionPayload(parsed.data);
      if (check.error) {
        writeJson(res, 400, { error: check.error });
        return;
      }
      try {
        const mission = await runAutonomousMission(check.value);
        const headerKey = typeof req.headers['x-byok-key'] === 'string' ? req.headers['x-byok-key'] : null;
        const llmSummary = await attachOptionalByokBrief({
          provider: check.value.provider,
          model: check.value.model,
          headerKey,
          mission,
          env,
        });
        mission.llmSummary = llmSummary;
        writeJson(res, 200, mission);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Mission execution error';
        const isCircuitBreaker = /circuit breaker tripped/i.test(msg);
        writeJson(res, isCircuitBreaker ? 422 : 500, {
          error: msg,
          circuitBreaker: isCircuitBreaker,
        });
      }
      return;
    }

    if (pathname === '/api/missions/stream' && method === 'POST') {
      if (!guardApiPost(req, res)) return;
      const parsed = await readJsonObjectBody(req, res);
      if (!parsed.ok) return;
      const check = validateMissionPayload(parsed.data);
      if (check.error) {
        writeJson(res, 400, { error: check.error });
        return;
      }
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-store',
        connection: 'keep-alive',
      });
      const sendSse = (eventName, payload) => {
        if (!res.writableEnded) {
          res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
        }
      };
      try {
        const mission = await runAutonomousMission({
          ...check.value,
          onEvent: (ev) => sendSse(ev.type, ev),
        });
        const headerKey = typeof req.headers['x-byok-key'] === 'string' ? req.headers['x-byok-key'] : null;
        const llmSummary = await attachOptionalByokBrief({
          provider: check.value.provider,
          model: check.value.model,
          headerKey,
          mission,
          env,
        });
        mission.llmSummary = llmSummary;
        sendSse('result', mission);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Stream execution failed';
        sendSse('error', { error: msg, circuitBreaker: /circuit breaker tripped/i.test(msg) });
      } finally {
        if (!res.writableEnded) res.end();
      }
      return;
    }

    if (pathname === '/api/missions/export' && method === 'POST') {
      if (!guardApiPost(req, res)) return;
      const parsed = await readJsonObjectBody(req, res);
      if (!parsed.ok) return;
      const check = validateMissionPayload(parsed.data);
      if (check.error) {
        writeJson(res, 400, { error: check.error });
        return;
      }
      try {
        const mission = await runAutonomousMission(check.value);
        const md = Buffer.from(buildAuditMarkdown(mission), 'utf8');
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'content-type': 'text/markdown; charset=utf-8',
          'content-length': String(md.length),
          'content-disposition': `attachment; filename="aegisflow-${mission.missionId}.md"`,
          'cache-control': 'no-store',
        });
        res.end(md);
      } catch (err) {
        writeJson(res, 422, { error: err instanceof Error ? err.message : 'Export failed' });
      }
      return;
    }

    if (pathname.startsWith('/api/')) {
      writeJson(res, 404, { error: 'Unknown API endpoint' });
      return;
    }

    // === STATIC FILES ===
    if (method !== 'GET' && method !== 'HEAD') {
      writeJson(res, 405, { error: 'Method not allowed' });
      return;
    }

    const resolved = resolveStaticFile(pathname);
    if (resolved.status !== 200) {
      writeJson(res, resolved.status, { error: resolved.status === 404 ? 'Not found' : 'Forbidden path' });
      return;
    }

    const ext = path.extname(resolved.filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'content-type': contentType,
      'content-length': String(resolved.size),
      'cache-control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
    });
    if (method === 'HEAD') {
      res.end();
      return;
    }
    const stream = fs.createReadStream(resolved.filePath);
    stream.on('error', () => {
      if (!res.headersSent) writeJson(res, 500, { error: 'Failed to read static asset' });
      else res.destroy();
    });
    stream.pipe(res);
  });
}

export function resolveListenPort(rawPort = process.env.PORT) {
  if (rawPort === undefined || rawPort === null || String(rawPort).trim() === '') return 8060;
  const num = Number(rawPort);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new Error(`Invalid PORT "${rawPort}": must be an integer between 1 and 65535`);
  }
  return num;
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isEntrypoint) {
  const port = resolveListenPort(process.env.PORT);
  const host = process.env.HOST || '127.0.0.1';
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`AegisFlow Agent OS listening on http://${host}:${port}`);
  });
}
