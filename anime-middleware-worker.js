/**
 * Anime Middleware API - Single File Cloudflare Worker
 * A lightweight anime stream resolver and middleware service
 *
 * Version: 1.0.0
 *
 * Usage: Upload this single file to Cloudflare Workers dashboard
 * Go to: https://dash.cloudflare.com > Workers & Pages > Create > Upload
 *
 * API Endpoints:
 *   GET /                         - Health check
 *   GET /api/resolve?url=...      - Resolve stream qualities
 *   GET /api/source?url=...       - Get best quality source URL
 *   GET /api/stream?url=...       - Proxy streams with headers
 *   GET /api/download?url=...     - Get download URLs
 *   POST /api/download/batch      - Batch resolve URLs
 *   GET /api/token                - Generate/validate tokens
 *   GET /api/analytics            - Request analytics
 */

// ============================================================
// CONFIGURATION
// ============================================================

const CONFIG = {
  SERVICE_NAME: 'AnimeMiddleware',
  VERSION: '1.0.0',
  BRAND: 'AnimeStream API',
  USER_AGENT: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  RATE_LIMITS: { resolve: 60, stream: 40, download: 30, source: 70, token: 100, default: 60 },
  CACHE_TTL: { search: 300, info: 600, m3u8_master: 30, m3u8_variant: 5, default: 300 },
  TOKEN: { SECRET_ENV: 'ANIME_API_SECRET', DEFAULT_TTL: 3600, MAX_TTL: 86400 },
  SECURITY: { MAX_URL_LENGTH: 2048, MAX_RESPONSE_SIZE: 52428800, MAX_REDIRECTS: 5 },
};

const ALLOWED_DOMAINS = [
  'megaplay.buzz', 'vidwish.live', 'kwik.cx', 'vibeplayer.site',
  'takutakutaku.com', 'otakuhg.site', 'otakuvid.online', 'myvidplay.com',
  'anizen.me', 'anizen.tr', 'anikotoapi.site', 'graphql.anilist.co',
  'uwucdn.com', 'uwucdn.xyz', 'byteimg.com', 'ibyteimg.com',
  'cloudfront.net', 'akamaized.net', 'akamaihd.net',
  'watching.onl', 'amazonaws.com', 'cloudflare.com', 'jsdelivr.net',
  'imgur.com', 'cdn.myanimelist.net',
];

const BLOCKED_HOSTS = [
  'localhost', '127.0.0.1', '0.0.0.0', '::1',
  'metadata.google.internal', 'metadata.google', '169.254.169.254',
];

const DEFAULT_REFERERS = {
  'kwik.cx': 'https://kwik.cx/',
  'megaplay.buzz': 'https://megaplay.buzz/',
  'vidwish.live': 'https://vidwish.live/',
  'anizen.me': 'https://anizen.tr/',
  'default': 'https://anizen.tr/',
};

// ============================================================
// SECURITY UTILITIES
// ============================================================

function sanitizeUrlInput(value, maxLength = 2048) {
  if (typeof value !== 'string') return '';
  let sanitized = value.replace(/[\x00-\x1F\x7F]/g, '').trim();
  if (sanitized.length > maxLength || sanitized === '') return '';
  if (!sanitized.startsWith('http://') && !sanitized.startsWith('https://')) return '';
  return sanitized;
}

function isHostAllowed(host) {
  if (!host) return false;
  const lowerHost = host.toLowerCase();
  return ALLOWED_DOMAINS.some(allowed => {
    const lowerAllowed = allowed.toLowerCase();
    return lowerHost === lowerAllowed || lowerHost.endsWith('.' + lowerAllowed);
  });
}

function isHostBlocked(host) {
  if (!host) return true;
  const lowerHost = host.toLowerCase();
  if (BLOCKED_HOSTS.includes(lowerHost)) return true;
  if (BLOCKED_HOSTS.some(blocked => lowerHost === blocked || lowerHost.endsWith('.' + blocked))) return true;
  if (['.local', '.internal', '.intranet', '.corp', '.lan', '.home'].some(tld => lowerHost.endsWith(tld))) return true;
  return false;
}

function isPrivateIP(ip) {
  if (!ip) return false;
  const privatePatterns = [/^10\./, /^172\.(1[6-9]|2[0-9]|3[0-1])\./, /^192\.168\./, /^127\./, /^169\.254\./, /^0\.0\.0\.0/];
  for (const pattern of privatePatterns) {
    if (pattern.test(ip)) return true;
  }
  if (ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('fc00:') || ip.startsWith('fd00:')) return true;
  return false;
}

function validateUrlStrict(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') return false;
    if (!isHostAllowed(parsed.host)) return false;
    if (isHostBlocked(parsed.hostname)) return false;
    const ipv4Pattern = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    if (ipv4Pattern.test(parsed.hostname) && isPrivateIP(parsed.hostname)) return false;
    return true;
  } catch (e) { return false; }
}

function getClientIP(request) {
  return request.headers.get('CF-Connecting-IP') ||
    (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim() ||
    request.headers.get('X-Real-IP') || 'unknown';
}

function getCORSHeaders(request, env) {
  const origin = request.headers.get('Origin');
  const allowedOrigins = env?.CORS_ORIGINS?.split(',').map(o => o.trim()) || ['*'];
  let allowOrigin = '*';
  if (origin && !allowedOrigins.includes('*')) {
    try {
      const originHost = new URL(origin).host;
      const requestHost = new URL(request.url).host;
      if (originHost === requestHost || allowedOrigins.some(a => origin.includes(a))) {
        allowOrigin = origin;
      }
    } catch (e) {}
  }
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Range, Authorization',
    'X-Content-Type-Options': 'nosniff',
    'X-Powered-By': `${CONFIG.SERVICE_NAME}/${CONFIG.VERSION}`,
  };
}

// ============================================================
// HELPER UTILITIES
// ============================================================

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function errorResponse(error, message = '', status = 400) {
  const data = { error };
  if (message) data.message = message;
  return jsonResponse(data, status);
}

function getDefaultReferer(url) {
  try {
    const host = new URL(url).hostname;
    for (const [domain, referer] of Object.entries(DEFAULT_REFERERS)) {
      if (host === domain || host.endsWith('.' + domain)) return referer;
    }
  } catch (e) {}
  return DEFAULT_REFERERS.default;
}

function simpleHash(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) - hash) + str.charCodeAt(i);
    hash = hash & hash;
  }
  return Math.abs(hash).toString(36);
}

function cacheKey(prefix, ...args) {
  return `${prefix}:${args.map(a => String(a ?? '')).join('|')}`;
}

// ============================================================
// M3U8 PARSING & EXTRACTION
// ============================================================

function parseM3u8Content(content, baseUrl) {
  const lines = content.split('\n');
  const qualities = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.startsWith('#EXT-X-STREAM-INF')) {
      let label = 'Auto';
      let bandwidth = 0;
      const resMatch = line.match(/RESOLUTION=(\d+)x(\d+)/);
      if (resMatch) {
        const h = parseInt(resMatch[2]);
        label = h >= 1080 ? '1080p' : h >= 720 ? '720p' : h >= 480 ? '480p' : `${h}p`;
      }
      const bwMatch = line.match(/BANDWIDTH=(\d+)/);
      if (bwMatch) {
        bandwidth = parseInt(bwMatch[1]);
        if (!resMatch) {
          label = bandwidth > 5000000 ? '1080p' : bandwidth > 2500000 ? '720p' : bandwidth > 1000000 ? '480p' : '360p';
        }
      }
      for (let j = i + 1; j < lines.length; j++) {
        const nextLine = lines[j].trim();
        if (nextLine && !nextLine.startsWith('#')) {
          let variantUrl;
          if (nextLine.startsWith('http://') || nextLine.startsWith('https://')) {
            variantUrl = nextLine;
          } else if (nextLine.startsWith('//')) {
            variantUrl = 'https:' + nextLine;
          } else {
            variantUrl = baseUrl.substring(0, baseUrl.lastIndexOf('/') + 1) + nextLine;
          }
          qualities.push({ label, url: variantUrl, bandwidth });
          break;
        }
      }
    }
  }
  qualities.sort((a, b) => b.bandwidth - a.bandwidth);
  return qualities;
}

function extractM3u8Urls(html) {
  const urls = new Set();
  const directMatches = html.match(/https?:\/\/[^\s"'<>]+\.m3u8[^\s"'<>]*/g) || [];
  directMatches.forEach(u => urls.add(u));
  const quotedMatches = html.match(/"(https?:\/\/[^"]+\.m3u8[^"]*)"/g) || [];
  quotedMatches.forEach(m => urls.add(m.slice(1, -1)));
  return Array.from(urls);
}

function extractMp4Urls(html) {
  const urls = new Set();
  const matches = html.match(/https?:\/\/[^\s"'<>]+\.mp4[^\s"'<>]*/g) || [];
  matches.forEach(u => urls.add(u));
  return Array.from(urls);
}

function unpackDeanEdwards(packedCode) {
  const match = packedCode.match(/eval\(function\(p,a,c,k,e,d\)\{[\s\S]*?\}\('((?:[^'\\]|\\.)*)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'((?:[^'\\]|\\.)*)'\s*\)\)/);
  if (!match) return null;
  const p = match[1].replace(/\\'/g, "'");
  const a = parseInt(match[2]);
  const c = parseInt(match[3]);
  const k = match[4].split('|');
  const d = {};
  for (let i = 0; i < c; i++) {
    const key = i.toString(a);
    d[key] = k[i] && k[i] !== '' ? k[i] : key;
  }
  return p.replace(/\b(\w+)\b/g, m => d[m] !== undefined ? d[m] : m);
}

function extractKwikSource(html) {
  const scriptMatches = html.match(/<script[^>]*>([\s\S]*?)<\/script>/gi) || [];
  for (const script of scriptMatches) {
    const content = script.replace(/<\/?script[^>]*>/gi, '');
    if (content.includes('eval(function(p,a,c,k,e,d)')) {
      const unpacked = unpackDeanEdwards(content);
      if (unpacked) {
        const sourceMatch = unpacked.match(/const\s+source\s*=\s*['"]([^'"]+)['"]/);
        if (sourceMatch) return sourceMatch[1];
        const m3u8Match = unpacked.match(/https?:\/\/[^\s"'<>]+\.m3u8[^\s"'<>]*/);
        if (m3u8Match) return m3u8Match[0];
        const mp4Match = unpacked.match(/https?:\/\/[^\s"'<>]+\.mp4[^\s"'<>]*/);
        if (mp4Match) return mp4Match[0];
      }
    }
  }
  const m3u8Match = html.match(/https?:\/\/[^\s"'<>]+\.m3u8[^\s"'<>]*/);
  if (m3u8Match) return m3u8Match[0];
  const mp4Match = html.match(/https?:\/\/[^\s"'<>]+\.mp4[^\s"'<>]*/);
  if (mp4Match) return mp4Match[0];
  return null;
}

function rewriteM3u8(content, m3u8Url, proxyOrigin, referer) {
  const lines = content.split('\n');
  const m3u8Base = m3u8Url.substring(0, m3u8Url.lastIndexOf('/') + 1);
  const proxyPrefix = `${proxyOrigin}/api/stream?url=`;
  const refererParam = referer ? `&referer=${encodeURIComponent(referer)}` : '';
  return lines.map(line => {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) {
      if (trimmed.startsWith('#EXT-X-KEY') || trimmed.startsWith('#EXT-X-MAP')) {
        return trimmed.replace(/URI="([^"]+)"/g, (match, uri) => {
          let absoluteUrl = uri;
          if (!uri.startsWith('http://') && !uri.startsWith('https://')) {
            absoluteUrl = uri.startsWith('//') ? 'https:' + uri : m3u8Base + uri;
          }
          return `URI="${proxyPrefix}${encodeURIComponent(absoluteUrl)}${refererParam}"`;
        });
      }
      return line;
    }
    let absoluteUrl = trimmed;
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
      absoluteUrl = trimmed.startsWith('//') ? 'https:' + trimmed : m3u8Base + trimmed;
    }
    return `${proxyPrefix}${encodeURIComponent(absoluteUrl)}${refererParam}`;
  }).join('\n');
}

function isAdOnlyPlaylist(content) {
  const lines = content.split('\n').filter(l => l.trim() && !l.trim().startsWith('#'));
  if (lines.length === 0) return false;
  const adDomains = ['byteimg.com', 'ibyteimg.com'];
  return lines.every(line => adDomains.some(domain => line.includes(domain)));
}

// ============================================================
// RATE LIMITING
// ============================================================

const rateLimitStore = new Map();

async function checkRateLimit(request, endpoint, env) {
  const maxRequests = CONFIG.RATE_LIMITS[endpoint] || CONFIG.RATE_LIMITS.default;
  const windowSec = 60;
  const ip = getClientIP(request);
  const key = cacheKey('rl', endpoint, ip);
  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - (now % windowSec);

  if (env?.RATE_LIMIT_KV) {
    try {
      const data = await env.RATE_LIMIT_KV.get(key, { type: 'json' }) || { count: 0, window: windowStart };
      if (data.window !== windowStart) { data.count = 0; data.window = windowStart; }
      const count = data.count + 1;
      await env.RATE_LIMIT_KV.put(key, JSON.stringify({ count, window: windowStart }), { expirationTtl: windowSec + 10 });
      return { limited: count > maxRequests, count, remaining: Math.max(0, maxRequests - count), resetAfter: windowSec - (now - windowStart) };
    } catch (e) {}
  }

  const data = rateLimitStore.get(key) || { count: 0, window: windowStart };
  if (data.window !== windowStart) { data.count = 0; data.window = windowStart; }
  data.count++;
  rateLimitStore.set(key, data);
  if (rateLimitStore.size > 10000) {
    for (const [k, v] of rateLimitStore) { if (v.window < windowStart) rateLimitStore.delete(k); }
  }
  return { limited: data.count > maxRequests, count: data.count, remaining: Math.max(0, maxRequests - data.count), resetAfter: windowSec - (now - windowStart) };
}

// ============================================================
// HTTP FETCH
// ============================================================

async function httpGet(url, headers = {}, timeout = 15000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: { 'User-Agent': CONFIG.USER_AGENT, ...headers },
      signal: controller.signal,
    });
    clearTimeout(timeoutId);
    if (!response.ok) return null;
    return await response.text();
  } catch (e) {
    clearTimeout(timeoutId);
    return null;
  }
}

// ============================================================
// STREAM RESOLUTION
// ============================================================

async function resolveStreamUrl(embedUrl, env) {
  const embedHost = new URL(embedUrl).hostname;
  if (embedHost.includes('megaplay') || embedHost.includes('vidwish')) {
    return { error: 'Use iframe embed for megaplay/vidwish URLs', qualities: [], useIframe: true, success: false };
  }

  const referer = getDefaultReferer(embedUrl);
  const html = await httpGet(embedUrl, { 'Accept': 'text/html,application/xhtml+xml', 'Referer': referer });
  if (!html) return { error: 'Failed to fetch embed page', qualities: [], success: false };

  const qualities = [];
  const isKwik = embedHost.includes('kwik');

  if (isKwik) {
    const sourceUrl = extractKwikSource(html);
    if (sourceUrl) {
      const cdnHost = new URL(sourceUrl).hostname;
      const cdnReferer = cdnHost.includes('uwucdn') ? 'https://kwik.cx/' : `https://${cdnHost}/`;
      if (sourceUrl.includes('.m3u8')) {
        const m3u8Content = await httpGet(sourceUrl, { 'Accept': '*/*', 'Referer': cdnReferer });
        if (m3u8Content && m3u8Content.includes('#EXT-X-STREAM-INF')) {
          const parsed = parseM3u8Content(m3u8Content, sourceUrl);
          for (const variant of parsed) {
            qualities.push({ label: variant.label, url: variant.url, type: 'm3u8', bandwidth: variant.bandwidth, referer: cdnReferer });
          }
        } else {
          qualities.push({ label: 'HD', url: sourceUrl, type: 'm3u8', bandwidth: 5000000, referer: cdnReferer });
        }
      } else if (sourceUrl.includes('.mp4')) {
        qualities.push({ label: 'HD', url: sourceUrl, type: 'mp4', bandwidth: 5000000, referer: cdnReferer });
      }
    }
    if (qualities.length > 0) {
      qualities.sort((a, b) => b.bandwidth - a.bandwidth);
      return { success: true, qualities, total: qualities.length, embedUrl, source: 'kwik' };
    }
  }

  const m3u8Urls = extractM3u8Urls(html);
  const mp4Urls = extractMp4Urls(html);

  for (const mp4Url of mp4Urls) {
    const mp4Host = new URL(mp4Url).hostname;
    qualities.push({ label: 'HD', url: mp4Url, type: 'mp4', bandwidth: 5000000, referer: `https://${mp4Host}/` });
  }

  for (const m3u8Url of m3u8Urls.slice(0, 5)) {
    const m3u8Referer = getDefaultReferer(m3u8Url);
    const content = await httpGet(m3u8Url, { 'Accept': '*/*', 'Referer': m3u8Referer });
    if (!content || isAdOnlyPlaylist(content)) continue;
    if (content.includes('#EXT-X-STREAM-INF')) {
      const parsed = parseM3u8Content(content, m3u8Url);
      for (const variant of parsed) {
        qualities.push({ label: variant.label, url: variant.url, type: 'm3u8', bandwidth: variant.bandwidth, referer: m3u8Referer });
      }
    } else {
      qualities.push({ label: 'Default', url: m3u8Url, type: 'm3u8', bandwidth: 0, referer: m3u8Referer });
    }
  }

  if (qualities.length === 0) return { error: 'No stream URLs found', qualities: [], success: false };

  qualities.sort((a, b) => b.bandwidth - a.bandwidth);
  const seen = new Set();
  const uniqueQualities = qualities.filter(q => {
    if (seen.has(q.label)) return false;
    seen.add(q.label);
    return true;
  });

  return { success: true, qualities: uniqueQualities, total: uniqueQualities.length, embedUrl, source: isKwik ? 'kwik' : 'embed' };
}

// ============================================================
// TOKEN SYSTEM
// ============================================================

function generateToken(params, secret) {
  const { url, action = 'stream', ttl = CONFIG.TOKEN.DEFAULT_TTL } = params;
  const expires = Math.floor(Date.now() / 1000) + Math.min(ttl, CONFIG.TOKEN.MAX_TTL);
  const nonce = Math.random().toString(36).substring(2, 10);
  const data = [action, expires.toString(), nonce, url ? simpleHash(url) : ''].join(':');
  const signature = simpleHash(secret + ':' + data).substring(0, 16);
  const tokenData = { a: action, e: expires, n: nonce, s: signature };
  if (url) tokenData.u = simpleHash(url);
  return { token: btoa(JSON.stringify(tokenData)), expires: expires * 1000, action, ttl };
}

function validateToken(token, params, secret) {
  try {
    const decoded = JSON.parse(atob(token));
    if (!decoded.a || !decoded.e || !decoded.n || !decoded.s) return { valid: false, error: 'Invalid token format' };
    if (decoded.e < Math.floor(Date.now() / 1000)) return { valid: false, error: 'Token expired' };
    if (params.action && decoded.a !== params.action) return { valid: false, error: 'Token action mismatch' };
    const data = [decoded.a, decoded.e.toString(), decoded.n, decoded.u || ''].join(':');
    const expectedSig = simpleHash(secret + ':' + data).substring(0, 16);
    if (expectedSig !== decoded.s) return { valid: false, error: 'Invalid token signature' };
    return { valid: true, data: { action: decoded.a, expires: decoded.e * 1000, nonce: decoded.n } };
  } catch (e) { return { valid: false, error: 'Token decode error' }; }
}

// ============================================================
// ANALYTICS
// ============================================================

const analyticsData = { requests: new Map(), errors: new Map(), hourly: new Map() };

async function recordRequest(request, endpoint, status, duration, env) {
  const hour = new Date().toISOString().substring(0, 13);
  analyticsData.requests.set(endpoint, (analyticsData.requests.get(endpoint) || 0) + 1);
  analyticsData.hourly.set(hour, (analyticsData.hourly.get(hour) || 0) + 1);
  if (status >= 400) analyticsData.errors.set(endpoint, (analyticsData.errors.get(endpoint) || 0) + 1);
}

function getAnalyticsSummary() {
  let totalRequests = 0, totalErrors = 0;
  const endpoints = {};
  for (const [ep, count] of analyticsData.requests) {
    endpoints[ep] = { requests: count, errors: analyticsData.errors.get(ep) || 0 };
    totalRequests += count;
    totalErrors += analyticsData.errors.get(ep) || 0;
  }
  return { endpoints, totalRequests, totalErrors, hourly: Object.fromEntries(analyticsData.hourly) };
}

// ============================================================
// REQUEST HANDLERS
// ============================================================

async function handleHealth(request, env) {
  return jsonResponse({
    status: 'ok',
    service: CONFIG.SERVICE_NAME,
    version: CONFIG.VERSION,
    timestamp: new Date().toISOString(),
    endpoints: [
      { path: '/', method: 'GET', description: 'Health check' },
      { path: '/api/resolve', method: 'GET', description: 'Resolve stream qualities', params: ['url'] },
      { path: '/api/source', method: 'GET', description: 'Get best quality source', params: ['url'] },
      { path: '/api/stream', method: 'GET', description: 'Proxy stream', params: ['url', 'referer'] },
      { path: '/api/download', method: 'GET', description: 'Get download URLs', params: ['url', 'quality'] },
      { path: '/api/download/batch', method: 'POST', description: 'Batch resolve URLs' },
      { path: '/api/token', method: 'GET/POST', description: 'Generate/validate tokens' },
      { path: '/api/analytics', method: 'GET', description: 'Analytics summary' },
    ],
  }, 200, getCORSHeaders(request, env));
}

async function handleResolve(request, env, ctx) {
  const startTime = Date.now();
  const url = new URL(request.url);
  const embedUrl = sanitizeUrlInput(url.searchParams.get('url'));
  if (!embedUrl) return errorResponse('Missing url parameter');
  const rateResult = await checkRateLimit(request, 'resolve', env);
  if (rateResult.limited) return jsonResponse({ error: 'Rate limit exceeded', retryAfter: rateResult.resetAfter }, 429);
  if (!validateUrlStrict(embedUrl)) return errorResponse('URL not allowed', 'Target URL failed security validation', 403);
  try {
    const result = await resolveStreamUrl(embedUrl, env);
    // Return 200 even for useIframe case (it's not an error, just a hint)
    const status = result.success || result.useIframe ? 200 : 404;
    ctx?.waitUntil?.(recordRequest(request, 'resolve', status, Date.now() - startTime, env));
    return jsonResponse(result, status, getCORSHeaders(request, env));
  } catch (error) {
    ctx?.waitUntil?.(recordRequest(request, 'resolve', 500, Date.now() - startTime, env));
    return errorResponse('Resolve error', error.message, 500);
  }
}

async function handleSource(request, env, ctx) {
  const startTime = Date.now();
  const url = new URL(request.url);
  const embedUrl = sanitizeUrlInput(url.searchParams.get('url'));
  if (!embedUrl) return errorResponse('Missing url parameter');
  const rateResult = await checkRateLimit(request, 'source', env);
  if (rateResult.limited) return jsonResponse({ error: 'Rate limit exceeded' }, 429);
  if (!validateUrlStrict(embedUrl)) return errorResponse('URL not allowed', '', 403);
  try {
    const result = await resolveStreamUrl(embedUrl, env);
    // Return 200 even for useIframe case (it's not an error, just a hint)
    if (!result.success && !result.useIframe) return jsonResponse(result, 404, getCORSHeaders(request, env));
    if (result.useIframe) return jsonResponse(result, 200, getCORSHeaders(request, env));
    const best = result.qualities[0];
    ctx?.waitUntil?.(recordRequest(request, 'source', 200, Date.now() - startTime, env));
    return jsonResponse({ success: true, source: best.url, type: best.type, label: best.label, referer: best.referer }, 200, getCORSHeaders(request, env));
  } catch (error) {
    ctx?.waitUntil?.(recordRequest(request, 'source', 500, Date.now() - startTime, env));
    return errorResponse('Source error', error.message, 500);
  }
}

async function handleStream(request, env, ctx) {
  const startTime = Date.now();
  const url = new URL(request.url);
  const targetUrl = sanitizeUrlInput(url.searchParams.get('url'));
  const referer = sanitizeUrlInput(url.searchParams.get('referer'), 256);
  if (!targetUrl) return new Response('Missing url parameter', { status: 400 });
  if (targetUrl.length > 2048) return new Response('URL too long', { status: 414 });
  const rateResult = await checkRateLimit(request, 'stream', env);
  if (rateResult.limited) return new Response('Rate limit exceeded', { status: 429, headers: { 'Retry-After': String(rateResult.resetAfter) } });
  if (!validateUrlStrict(targetUrl)) return new Response('URL not allowed', { status: 403 });

  const requestHeaders = { 'User-Agent': CONFIG.USER_AGENT, 'Accept': '*/*' };
  if (referer) requestHeaders['Referer'] = referer;
  else requestHeaders['Referer'] = getDefaultReferer(targetUrl);
  const rangeHeader = request.headers.get('Range');
  if (rangeHeader) requestHeaders['Range'] = rangeHeader;

  try {
    const response = await fetch(targetUrl, { method: 'GET', headers: requestHeaders });
    if (!response.ok) return new Response('Failed to fetch target', { status: response.status });
    const contentType = response.headers.get('Content-Type') || '';
    const isM3u8 = targetUrl.includes('.m3u8') || contentType.includes('mpegurl');

    if (isM3u8) {
      const content = await response.text();
      if (isAdOnlyPlaylist(content)) return new Response('Ad-only playlist detected', { status: 502 });
      const proxyOrigin = new URL(request.url).origin;
      const rewritten = rewriteM3u8(content, targetUrl, proxyOrigin, referer);
      ctx?.waitUntil?.(recordRequest(request, 'stream', 200, Date.now() - startTime, env));
      return new Response(rewritten, { headers: { 'Content-Type': 'application/vnd.apple.mpegurl', 'Cache-Control': 'public, max-age=30', ...getCORSHeaders(request, env) } });
    }

    ctx?.waitUntil?.(recordRequest(request, 'stream', 200, Date.now() - startTime, env));
    const responseHeaders = { 'Content-Type': contentType, ...getCORSHeaders(request, env) };
    if (response.headers.get('Content-Range')) responseHeaders['Content-Range'] = response.headers.get('Content-Range');
    if (response.headers.get('Content-Length')) responseHeaders['Content-Length'] = response.headers.get('Content-Length');
    return new Response(response.body, { status: response.status, headers: responseHeaders });
  } catch (error) {
    ctx?.waitUntil?.(recordRequest(request, 'stream', 500, Date.now() - startTime, env));
    return new Response('Stream unavailable', { status: 502 });
  }
}

async function handleDownload(request, env, ctx) {
  const startTime = Date.now();
  const url = new URL(request.url);
  const embedUrl = sanitizeUrlInput(url.searchParams.get('url'));
  const quality = url.searchParams.get('quality') || 'best';
  if (!embedUrl) return errorResponse('Missing url parameter');
  const rateResult = await checkRateLimit(request, 'download', env);
  if (rateResult.limited) return jsonResponse({ error: 'Rate limit exceeded' }, 429);
  if (!validateUrlStrict(embedUrl)) return errorResponse('URL not allowed', '', 403);
  try {
    const result = await resolveStreamUrl(embedUrl, env);
    if (!result.success) return jsonResponse({ error: 'Could not resolve', message: result.error }, 404, getCORSHeaders(request, env));
    const mp4Qualities = result.qualities.filter(q => q.type === 'mp4');
    let selected = quality === 'best' ? mp4Qualities[0] || result.qualities[0] : mp4Qualities.find(q => q.label === quality) || result.qualities.find(q => q.label === quality) || mp4Qualities[0] || result.qualities[0];
    if (!selected) return jsonResponse({ error: 'No suitable quality found' }, 404, getCORSHeaders(request, env));
    ctx?.waitUntil?.(recordRequest(request, 'download', 200, Date.now() - startTime, env));
    return jsonResponse({
      success: true,
      download: { url: selected.url, type: selected.type, label: selected.label, referer: selected.referer },
      qualities: result.qualities.map(q => ({ label: q.label, type: q.type, bandwidth: q.bandwidth })),
    }, 200, getCORSHeaders(request, env));
  } catch (error) {
    ctx?.waitUntil?.(recordRequest(request, 'download', 500, Date.now() - startTime, env));
    return errorResponse('Download error', error.message, 500);
  }
}

async function handleBatchDownload(request, env, ctx) {
  const startTime = Date.now();
  if (request.method !== 'POST') return errorResponse('Use POST', '', 405);
  const rateResult = await checkRateLimit(request, 'download', env);
  if (rateResult.limited) return jsonResponse({ error: 'Rate limit exceeded' }, 429);
  try {
    const body = await request.json();
    const urls = body.urls || [];
    if (!Array.isArray(urls) || urls.length === 0) return errorResponse('Provide urls array');
    if (urls.length > 10) return errorResponse('Max 10 URLs per batch');
    const results = await Promise.all(urls.map(async (url, index) => {
      const sanitized = sanitizeUrlInput(url);
      if (!sanitized || !validateUrlStrict(sanitized)) return { index, url, error: 'Invalid URL', success: false };
      try {
        const result = await resolveStreamUrl(sanitized, env);
        if (!result.success) return { index, url, error: result.error, success: false };
        const best = result.qualities[0];
        return { index, url, success: true, download: { url: best.url, type: best.type, label: best.label }, qualities: result.qualities.length };
      } catch (e) { return { index, url, error: e.message, success: false }; }
    }));
    ctx?.waitUntil?.(recordRequest(request, 'batch_download', 200, Date.now() - startTime, env));
    return jsonResponse({ success: true, results, total: results.length, successful: results.filter(r => r.success).length }, 200, getCORSHeaders(request, env));
  } catch (error) {
    ctx?.waitUntil?.(recordRequest(request, 'batch_download', 500, Date.now() - startTime, env));
    return errorResponse('Batch error', error.message, 500);
  }
}

async function handleToken(request, env) {
  const secret = env?.[CONFIG.TOKEN.SECRET_ENV] || 'default-secret-key';
  const url = new URL(request.url);
  if (request.method === 'GET') {
    const action = url.searchParams.get('action') || 'stream';
    const targetUrl = url.searchParams.get('url') || '';
    const ttl = parseInt(url.searchParams.get('ttl') || '3600', 10);
    const rateResult = await checkRateLimit(request, 'token', env);
    if (rateResult.limited) return jsonResponse({ error: 'Rate limit exceeded' }, 429);
    const token = generateToken({ url: targetUrl, action, ttl }, secret);
    return jsonResponse({ success: true, ...token }, 200, getCORSHeaders(request, env));
  }
  if (request.method === 'POST') {
    try {
      const body = await request.json();
      const result = validateToken(body.token, { action: body.action, url: body.url }, secret);
      return jsonResponse({ success: result.valid, ...result }, result.valid ? 200 : 400, getCORSHeaders(request, env));
    } catch (e) { return errorResponse('Invalid request body'); }
  }
  return errorResponse('Use GET or POST', '', 405);
}

async function handleAnalytics(request, env) {
  const adminSecret = request.headers.get('X-Admin-Secret') || new URL(request.url).searchParams.get('secret');
  if (env?.ADMIN_SECRET && adminSecret !== env.ADMIN_SECRET) return errorResponse('Unauthorized', '', 401);
  return jsonResponse({ success: true, ...getAnalyticsSummary() }, 200, getCORSHeaders(request, env));
}

// ============================================================
// MAIN WORKER ENTRY POINT
// ============================================================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: getCORSHeaders(request, env) });
    }

    try {
      if (path === '/' || path === '/health') return handleHealth(request, env);
      if (path === '/api/resolve') return handleResolve(request, env, ctx);
      if (path === '/api/source') return handleSource(request, env, ctx);
      if (path === '/api/stream') return handleStream(request, env, ctx);
      if (path === '/api/download' && request.method !== 'POST') return handleDownload(request, env, ctx);
      if (path === '/api/download/batch') return handleBatchDownload(request, env, ctx);
      if (path === '/api/token') return handleToken(request, env);
      if (path === '/api/analytics') return handleAnalytics(request, env);
      return jsonResponse({ error: 'Not Found', endpoints: ['/api/resolve', '/api/source', '/api/stream', '/api/download', '/api/token'] }, 404, getCORSHeaders(request, env));
    } catch (error) {
      return errorResponse('Internal error', error.message, 500);
    }
  },
};
