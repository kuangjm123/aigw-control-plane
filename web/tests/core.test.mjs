import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildClientSnippet,
  canAccessRoleGate,
  computeRoleFlags,
  esc,
  formatBudgetStatus,
  formatBudgetUSDInput,
  formatDuration,
  formatNumber,
  formatSpendMicros,
  fullDPBaseForPath,
  parseBudgetUSDToMicros,
  splitFirstKey,
  splitModelInput,
} from '../static/js/core/format.js';
import { getAccessibleTabs, resolveSafeTab } from '../static/js/core/router.js';
import {
  applyServerDataPlaneConfig,
  resolveServerDataPlaneBase,
  setDataPlaneBase,
  state,
} from '../static/js/core/store.js';
import { api, clearTokens, getToken, setTokens } from '../static/js/core/api.js';
import { renderModelBarChartSVG, renderTokenCompositionSVG } from '../static/js/ui/charts.js';
import { writeWebChatCredentials } from '../static/js/tabs/webchat.js';

test('esc escapes HTML special characters safely', () => {
  assert.equal(esc(`<script>"a"&'b'</script>`), '&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;');
  assert.equal(esc(null), '');
});

test('splitModelInput deduplicates and handles commas and newlines', () => {
  assert.deepEqual(splitModelInput('gpt-4o, deepseek-chat\ngpt-4o\r\n claude '), [
    'gpt-4o',
    'deepseek-chat',
    'claude',
  ]);
  assert.equal(splitFirstKey('  sk-1 , sk-2 '), 'sk-1');
  assert.equal(splitFirstKey('   '), '');
});

test('computeRoleFlags and RBAC tab access gates', () => {
  const adminFlags = computeRoleFlags({ is_platform_admin: true, team_roles: {} });
  assert.equal(adminFlags.isAdmin, true);
  assert.equal(adminFlags.canManageMembers, true);
  assert.equal(canAccessRoleGate('admin', adminFlags), true);
  assert.equal(getAccessibleTabs(adminFlags).length, 14);
  assert.equal(getAccessibleTabs(adminFlags).some((t) => t.id === 'routing'), true);

  const memberFlags = computeRoleFlags({ is_platform_admin: false, team_roles: { t1: 'ROLE_MEMBER' } });
  assert.equal(memberFlags.isAdmin, false);
  assert.equal(memberFlags.canManageMembers, false);
  assert.equal(memberFlags.canWriteVK, true);
  assert.equal(memberFlags.canReadAudit, false);
  assert.equal(resolveSafeTab('users', memberFlags), 'overview');
  assert.equal(resolveSafeTab('teams', memberFlags), 'teams');

  const viewerFlags = computeRoleFlags({ is_platform_admin: false, team_roles: { t1: 'ROLE_VIEWER' } });
  assert.equal(viewerFlags.canReadAudit, true);
  assert.equal(viewerFlags.canWriteVK, false);
  assert.equal(resolveSafeTab('usage', viewerFlags), 'usage');
});

test('number, spend, duration, and base URL formatters', () => {
  assert.equal(formatNumber(950), '950');
  assert.equal(formatNumber(12500), '12.5K');
  assert.equal(formatNumber(2_500_000), '2.5M');
  assert.equal(formatSpendMicros(2500), '$0.0025');
  assert.equal(formatSpendMicros(1_500_000), '$1.500');
  assert.equal(formatDuration(420), '420ms');
  assert.equal(formatDuration(1520), '1.52s');
  assert.equal(fullDPBaseForPath('http://localhost:10080/v1', '/teams/ai/v1'), 'http://localhost:10080/teams/ai/v1');
});

test('virtual key lifetime budget USD parsing and status helpers', () => {
  assert.deepEqual(parseBudgetUSDToMicros(''), { ok: true, micros: null });
  assert.deepEqual(parseBudgetUSDToMicros('', { allowZeroClear: true }), { ok: true, micros: 0 });
  assert.deepEqual(parseBudgetUSDToMicros('0', { allowZeroClear: true }), { ok: true, micros: 0 });
  assert.equal(parseBudgetUSDToMicros('0').ok, false);
  assert.equal(parseBudgetUSDToMicros('-5').ok, false);
  assert.deepEqual(parseBudgetUSDToMicros('12.5'), { ok: true, micros: 12_500_000 });
  assert.equal(formatBudgetUSDInput(12_500_000), '12.5');
  assert.equal(formatBudgetUSDInput(0), '');

  const unlimited = formatBudgetStatus(null, null);
  assert.equal(unlimited.hasLimit, false);
  assert.equal(unlimited.limitText, '不限');

  const active = formatBudgetStatus(3_500_000, 10_000_000);
  assert.equal(active.hasLimit, true);
  assert.equal(active.exhausted, false);
  assert.equal(active.nearLimit, false);
  assert.equal(active.pct, 35);
  assert.equal(active.remainingText, '$6.500');

  const exhausted = formatBudgetStatus(10_000_000, 10_000_000);
  assert.equal(exhausted.exhausted, true);
  assert.equal(exhausted.pct, 100);
});

test('buildClientSnippet generates curl, python, and node snippets', () => {
  const opts = { baseURL: 'https://gw.test/v1/', token: 'vk_123', model: 'deepseek-chat' };
  assert.match(buildClientSnippet('curl', opts), /https:\/\/gw\.test\/v1\/chat\/completions/);
  assert.match(buildClientSnippet('python', opts), /from openai import OpenAI/);
  assert.match(buildClientSnippet('node', opts), /import OpenAI from "openai"/);
});

test('SVG charts render valid markup without inline style attributes (strict CSP)', () => {
  const modelSVG = renderModelBarChartSVG([
    { model: 'deepseek-chat', requests: 12, errors: 0, total_tokens: 45000 },
    { model: 'gpt-4o', requests: 5, errors: 1, total_tokens: 18000 },
  ]);
  assert.match(modelSVG, /<svg /);
  assert.match(modelSVG, /deepseek-chat/);
  assert.equal(modelSVG.includes('style='), false);

  const compSVG = renderTokenCompositionSVG({
    prompt_tokens: 1000,
    completion_tokens: 500,
    cached_input_tokens: 300,
    reasoning_tokens: 200,
  });
  assert.match(compSVG, /<svg /);
  assert.equal(compSVG.includes('style='), false);
});

test('api automatically refreshes JWT access token on 401 and retries once', async () => {
  const storage = new Map();
  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };

  setTokens('expired-access', 'valid-refresh');
  let calls = 0;
  const mockFetch = async (url, init) => {
    calls++;
    if (url === '/api/v1/providers' && init.headers.Authorization === 'Bearer expired-access') {
      return new Response(JSON.stringify({ message: 'expired' }), { status: 401 });
    }
    if (url === '/api/v1/auth/refresh') {
      return new Response(JSON.stringify({ access_token: 'fresh-access', refresh_token: 'fresh-refresh' }), {
        status: 200,
      });
    }
    if (url === '/api/v1/providers' && init.headers.Authorization === 'Bearer fresh-access') {
      return new Response(JSON.stringify([{ id: 'deepseek' }]), { status: 200 });
    }
    return new Response('unexpected', { status: 500 });
  };

  const res = await api('GET', '/api/v1/providers', undefined, { fetchImpl: mockFetch });
  assert.deepEqual(res, [{ id: 'deepseek' }]);
  assert.equal(calls, 3);
  assert.equal(getToken(), 'fresh-access');
  clearTokens();
});

test('writeWebChatCredentials preserves /deepseek-chat/ localStorage and cookie contract', () => {
  const storage = new Map();
  const cookies = [];
  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };
  globalThis.document = {
    set cookie(v) {
      cookies.push(v);
    },
  };

  writeWebChatCredentials({ token: 'vk_abc', team: 'team_ai', model: 'deepseek-chat' });
  assert.equal(storage.get('aigw:chat-vk'), 'vk_abc');
  assert.equal(storage.get('chat-demo:api-key'), 'vk_abc');
  assert.equal(storage.get('aigw:chat-team'), 'team_ai');
  assert.ok(cookies.some((c) => c.startsWith('aigw_chat_team=team_ai')));
  assert.ok(cookies.some((c) => c.startsWith('aigw_chat_model=deepseek-chat')));
});

test('resolveServerDataPlaneBase and applyServerDataPlaneConfig honor server config without hardcoding 10080', () => {
  assert.equal(
    resolveServerDataPlaneBase({ public_data_plane_url: 'https://ai.example.com' }),
    'https://ai.example.com/v1',
  );
  assert.equal(
    resolveServerDataPlaneBase({ public_data_plane_url: 'https://ai.example.com/openai/v1/' }),
    'https://ai.example.com/openai/v1',
  );
  assert.equal(
    resolveServerDataPlaneBase({ data_plane_port: 8080 }, { protocol: 'http:', hostname: 'gw.internal' }),
    'http://gw.internal:8080/v1',
  );
  assert.equal(
    resolveServerDataPlaneBase({ data_plane_port: 443 }, { protocol: 'https:', hostname: 'ai.example.com' }),
    'https://ai.example.com/v1',
  );

  const storage = new Map();
  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };

  assert.equal(applyServerDataPlaneConfig({ public_data_plane_url: 'https://gateway.prod.io' }), true);
  assert.equal(state.dataPlaneBase, 'https://gateway.prod.io/v1');

  // User manual override in localStorage takes precedence over server default.
  setDataPlaneBase('http://127.0.0.1:19999/v1');
  assert.equal(applyServerDataPlaneConfig({ public_data_plane_url: 'https://other.prod.io' }), false);
  assert.equal(state.dataPlaneBase, 'http://127.0.0.1:19999/v1');
});
