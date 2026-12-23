// HTTP API client with automatic single-flight JWT refresh on 401 and AbortSignal support.

const TOKEN_KEY = 'aigw_token';
const REFRESH_KEY = 'aigw_refresh_token';

let accessToken = typeof localStorage !== 'undefined' ? localStorage.getItem(TOKEN_KEY) || '' : '';
let refreshPromise = null;
let onUnauthorizedCallback = null;

export function getToken() {
  return accessToken;
}

export function setTokens(access, refresh) {
  accessToken = access || '';
  if (typeof localStorage !== 'undefined') {
    if (accessToken) localStorage.setItem(TOKEN_KEY, accessToken);
    else localStorage.removeItem(TOKEN_KEY);
    if (refresh !== undefined) {
      if (refresh) localStorage.setItem(REFRESH_KEY, refresh);
      else localStorage.removeItem(REFRESH_KEY);
    }
  }
}

export function clearTokens() {
  setTokens('', '');
}

export function setOnUnauthorized(fn) {
  onUnauthorizedCallback = fn;
}

export function buildHeaders(extra = {}) {
  const h = Object.assign({ 'Content-Type': 'application/json' }, extra);
  if (accessToken) h.Authorization = 'Bearer ' + accessToken;
  return h;
}

async function tryRefreshToken(fetchImpl = fetch) {
  if (typeof localStorage === 'undefined') return false;
  const rt = localStorage.getItem(REFRESH_KEY);
  if (!rt) return false;

  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const res = await fetchImpl('/api/v1/auth/refresh', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ refresh_token: rt }),
        });
        if (!res.ok) return false;
        const data = await res.json();
        if (!data || !data.access_token) return false;
        setTokens(data.access_token, data.refresh_token || rt);
        return true;
      } catch {
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
}

async function parseErrorMessage(res) {
  const text = await res.text();
  let msg = text || 'HTTP ' + res.status;
  try {
    const j = JSON.parse(text);
    if (j && j.message) msg = j.message;
  } catch {
    // keep raw text
  }
  return msg;
}

export async function api(method, path, body, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const skipAuthRefresh = !!opts.skipAuthRefresh || path.startsWith('/api/v1/auth/');

  const exec = () =>
    fetchImpl(path, {
      method,
      headers: buildHeaders(),
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: opts.signal,
    });

  let res = await exec();

  if (res.status === 401 && !skipAuthRefresh) {
    const refreshed = await tryRefreshToken(fetchImpl);
    if (refreshed) {
      res = await exec();
    } else if (onUnauthorizedCallback) {
      onUnauthorizedCallback();
    }
  }

  if (!res.ok) {
    throw new Error(await parseErrorMessage(res));
  }

  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

export async function apiText(method, path, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const res = await fetchImpl(path, {
    method,
    headers: buildHeaders(),
    signal: opts.signal,
  });
  if (!res.ok) {
    throw new Error(await parseErrorMessage(res));
  }
  return res.text();
}
