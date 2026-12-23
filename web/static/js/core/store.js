// Lightweight reactive store with request deduplication, theme state, and per-tab cache invalidation.

import { computeRoleFlags } from './format.js';

const DP_BASE_KEY = 'aigw_dp_base';
const THEME_KEY = 'aigw_theme';

function defaultDPBase() {
  if (typeof window === 'undefined') return 'http://localhost:10080/v1';
  return `${window.location.protocol}//${window.location.hostname}:10080/v1`;
}

function initialTheme() {
  if (typeof localStorage !== 'undefined') {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  }
  return 'dark';
}

export const state = {
  me: null,
  providers: [],
  teams: [],
  clustersCount: 0,
  onlineNodesCount: 0,
  myVKs: [],
  revealedMyVKTokens: {},
  lastIssuedVK: { token: '', team: '', model: '' },
  dataPlaneBase:
    (typeof localStorage !== 'undefined' && localStorage.getItem(DP_BASE_KEY)) || defaultDPBase(),
  theme: initialTheme(),
  activeTab: 'overview',
  playgroundDraft: { vk: '', model: '' },
};

const listeners = new Set();
const inFlight = new Map();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify(topic = '*') {
  listeners.forEach((fn) => {
    try {
      fn(topic, state);
    } catch (err) {
      console.error('Store listener error:', err);
    }
  });
}

export function roleFlags() {
  return computeRoleFlags(state.me);
}

export function setDataPlaneBase(url) {
  const clean = String(url || '').trim().replace(/\/+$/, '');
  if (!clean) return false;
  state.dataPlaneBase = clean;
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem(DP_BASE_KEY, clean);
  }
  notify('dpBase');
  return true;
}

export function applyTheme(theme) {
  const next = theme === 'light' ? 'light' : 'dark';
  state.theme = next;
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-theme', next);
  }
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem(THEME_KEY, next);
  }
  notify('theme');
  return next;
}

export function toggleTheme() {
  return applyTheme(state.theme === 'dark' ? 'light' : 'dark');
}

export function resetSessionState() {
  state.me = null;
  state.providers = [];
  state.teams = [];
  state.clustersCount = 0;
  state.onlineNodesCount = 0;
  state.myVKs = [];
  Object.keys(state.revealedMyVKTokens).forEach((k) => delete state.revealedMyVKTokens[k]);
  state.lastIssuedVK = { token: '', team: '', model: '' };
  inFlight.clear();
  notify('session');
}

// Deduplicates concurrent calls with the same key.
export function dedupeRequest(key, fn) {
  if (inFlight.has(key)) return inFlight.get(key);
  const p = Promise.resolve()
    .then(fn)
    .finally(() => inFlight.delete(key));
  inFlight.set(key, p);
  return p;
}
