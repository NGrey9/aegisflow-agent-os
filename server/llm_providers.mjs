// AegisFlow — Hardened Multi-Provider BYOK LLM Adapter (Zero Dependencies).
// Supports OpenAI, Gemini, OpenRouter, and Anthropic with strict outbound SSRF
// controls: HTTPS host allowlist, no embedded URL credentials, redirect: 'error'
// (prevents 302 redirect credential exfiltration), strict timeout, and zero key echo.

export const ALLOWED_PROVIDER_HOSTS = Object.freeze([
  'api.openai.com',
  'generativelanguage.googleapis.com',
  'openrouter.ai',
  'api.anthropic.com',
]);

const ALLOWED_HOST_SET = new Set(ALLOWED_PROVIDER_HOSTS);
const LOOPBACK_HOST_SET = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export const PROVIDER_CONFIG = Object.freeze({
  openai: {
    envVar: 'OPENAI_API_KEY',
    defaultModel: 'gpt-4o-mini',
    defaultBaseUrl: 'https://api.openai.com/v1/chat/completions',
  },
  gemini: {
    envVar: 'GEMINI_API_KEY',
    defaultModel: 'gemini-2.5-flash',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
  },
  openrouter: {
    envVar: 'OPENROUTER_API_KEY',
    defaultModel: 'openai/gpt-4o-mini',
    defaultBaseUrl: 'https://openrouter.ai/api/v1/chat/completions',
  },
  anthropic: {
    envVar: 'ANTHROPIC_API_KEY',
    defaultModel: 'claude-3-5-haiku-latest',
    defaultBaseUrl: 'https://api.anthropic.com/v1/messages',
  },
});

const MODEL_PATTERN = /^[A-Za-z0-9._:/-]{2,80}$/;

/** Return strictly boolean availability flags for configured server-side env keys (never values). */
export function getProviderStatus(env = process.env) {
  return {
    openai: Boolean(env?.OPENAI_API_KEY && String(env.OPENAI_API_KEY).trim().length > 0),
    gemini: Boolean(env?.GEMINI_API_KEY && String(env.GEMINI_API_KEY).trim().length > 0),
    openrouter: Boolean(env?.OPENROUTER_API_KEY && String(env.OPENROUTER_API_KEY).trim().length > 0),
    anthropic: Boolean(env?.ANTHROPIC_API_KEY && String(env.ANTHROPIC_API_KEY).trim().length > 0),
  };
}

/** Resolve API key from session header (priority) or server env without ever logging it. */
export function resolveProviderKey(provider, headerKey, env = process.env) {
  const cfg = PROVIDER_CONFIG[provider];
  if (!cfg) return null;
  if (typeof headerKey === 'string' && headerKey.trim().length > 0) {
    const cleaned = headerKey.trim();
    if (cleaned.length > 512 || /[\r\n]/.test(cleaned)) return null;
    return cleaned;
  }
  const fromEnv = env?.[cfg.envVar];
  if (typeof fromEnv === 'string' && fromEnv.trim().length > 0) {
    return fromEnv.trim();
  }
  return null;
}

/**
 * Validate outbound provider URL against strict SSRF & credential-leak rules.
 * - Rejects malformed URLs and URLs with username/password credentials.
 * - Enforces HTTPS + explicit allowlisted provider hostnames.
 * - Loopback (127.0.0.1 / localhost / [::1]) is allowed ONLY when allowLoopback: true (unit tests).
 */
export function validateProviderUrl(rawUrl, { allowLoopback = false } = {}) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new Error('Provider URL must be a non-empty string');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Provider URL is malformed');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Provider URL must not contain embedded credentials');
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = LOOPBACK_HOST_SET.has(host);

  if (allowLoopback && isLoopback) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Loopback provider URL must use HTTP or HTTPS');
    }
    return parsed.toString();
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Outbound provider URL must use HTTPS');
  }
  if (!ALLOWED_HOST_SET.has(host)) {
    throw new Error(`Outbound provider host "${host}" is not in the allowlist`);
  }
  return parsed.toString();
}

function buildExecutivePrompt(mission) {
  const findingList = (mission.findingsBefore ?? [])
    .slice(0, 8)
    .map((f) => `${f.ruleId} [${f.severity}] L${f.line}: ${f.title}`)
    .join('; ');
  return [
    'You are the AegisFlow Autonomous Security Architect.',
    'Write a concise 3-bullet executive incident brief (<= 90 words total) based ONLY on verified scanner telemetry.',
    `Artifact: ${mission.filename} (${mission.artifactType})`,
    `Status: ${mission.status} | Blast Radius: ${mission.blastRadius}/100`,
    `Findings Before: ${mission.findingsBefore?.length ?? 0} -> After: ${mission.findingsAfter?.length ?? 0}`,
    `Prompt Injections Blocked: ${mission.injections?.length ?? 0}`,
    `Verified Receipt SHA-256: ${mission.receipt?.digest?.slice(0, 16) ?? 'pending'}`,
    `Details: ${findingList || 'None'}`,
  ].join('\n');
}

/**
 * Call an allowlisted BYOK LLM provider to generate a concise executive remediation brief.
 * Uses `redirect: 'error'` so 302 redirects can NEVER forward API keys to an unintended host.
 * Never includes raw upstream bodies or keys in returned/thrown errors.
 */
export async function synthesizeExecutiveBrief({
  provider,
  apiKey,
  model,
  baseUrl = null,
  mission,
  allowLoopback = false,
  timeoutMs = 15000,
}) {
  const cfg = PROVIDER_CONFIG[provider];
  if (!cfg) {
    throw new Error('Unsupported LLM provider');
  }
  if (typeof apiKey !== 'string' || apiKey.trim().length < 6 || apiKey.length > 512 || /[\r\n]/.test(apiKey)) {
    throw new Error('Invalid or missing API key for selected provider');
  }
  const cleanKey = apiKey.trim();
  const chosenModel = typeof model === 'string' && model.trim().length > 0 ? model.trim() : cfg.defaultModel;
  if (!MODEL_PATTERN.test(chosenModel) || chosenModel.includes('..')) {
    throw new Error('Invalid model identifier');
  }

  const prompt = buildExecutivePrompt(mission);
  let targetUrl;
  let headers;
  let payload;

  if (provider === 'openai' || provider === 'openrouter') {
    targetUrl = validateProviderUrl(baseUrl || cfg.defaultBaseUrl, { allowLoopback });
    headers = {
      'content-type': 'application/json',
      authorization: `Bearer ${cleanKey}`,
    };
    if (provider === 'openrouter') {
      headers['x-title'] = 'AegisFlow Autonomous Agent OS';
    }
    payload = {
      model: chosenModel,
      temperature: 0.2,
      max_tokens: 220,
      messages: [
        { role: 'system', content: 'You are a concise, factual security incident architect.' },
        { role: 'user', content: prompt },
      ],
    };
  } else if (provider === 'gemini') {
    const root = (baseUrl || cfg.defaultBaseUrl).replace(/\/+$/, '');
    targetUrl = validateProviderUrl(
      `${root}/models/${encodeURIComponent(chosenModel)}:generateContent`,
      { allowLoopback },
    );
    // Pass API key strictly via header, never in the query string.
    headers = {
      'content-type': 'application/json',
      'x-goog-api-key': cleanKey,
    };
    payload = {
      contents: [{ role: 'user', parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.2, maxOutputTokens: 220 },
    };
  } else {
    targetUrl = validateProviderUrl(baseUrl || cfg.defaultBaseUrl, { allowLoopback });
    headers = {
      'content-type': 'application/json',
      'x-api-key': cleanKey,
      'anthropic-version': '2023-06-01',
    };
    payload = {
      model: chosenModel,
      max_tokens: 220,
      messages: [{ role: 'user', content: prompt }],
    };
  }

  let res;
  try {
    res = await fetch(targetUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new Error(`Provider ${provider} request blocked (redirect rejected, timeout, or network error)`);
  }

  if (!res.ok) {
    // Discard upstream error body without echoing it to prevent leaking sensitive tokens/PII.
    try { await res.arrayBuffer(); } catch { /* ignore */ }
    throw new Error(`Provider ${provider} returned HTTP ${res.status}`);
  }

  let data;
  try {
    data = await res.json();
  } catch {
    throw new Error(`Provider ${provider} returned non-JSON response`);
  }

  let text = '';
  if (provider === 'openai' || provider === 'openrouter') {
    text = String(data?.choices?.[0]?.message?.content ?? '').trim();
  } else if (provider === 'gemini') {
    text = String(data?.candidates?.[0]?.content?.parts?.map((p) => p?.text ?? '').join('') ?? '').trim();
  } else {
    text = String(data?.content?.map((c) => c?.text ?? '').join('') ?? '').trim();
  }

  if (!text) {
    throw new Error(`Provider ${provider} returned an empty synthesis`);
  }

  return {
    provider,
    model: chosenModel,
    text: text.slice(0, 1600),
    generatedAt: new Date().toISOString(),
  };
}
