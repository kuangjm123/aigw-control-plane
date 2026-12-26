// Application Entrypoint — Theme, Shell Navigation, Lazy Tab Orchestration & RBAC Routing.

import { api, clearTokens, getToken, setOnUnauthorized } from './core/api.js';
import { esc } from './core/format.js';
import { getAccessibleTabs, getTabMeta, parseHashTab, resolveSafeTab, syncHash } from './core/router.js';
import {
  applyServerDataPlaneConfig,
  applyTheme,
  notify,
  resetSessionState,
  roleFlags,
  state,
  subscribe,
  toggleTheme,
} from './core/store.js';
import { createAdvancedTab } from './tabs/advanced.js';
import { mountAuthView } from './tabs/auth.js';
import { createAuditTab } from './tabs/audit.js';
import { createGitOpsTab } from './tabs/gitops.js';
import { createMyKeysTab } from './tabs/mykeys.js';
import { createNodesTab } from './tabs/nodes.js';
import { createOverviewTab } from './tabs/overview.js';
import { createPlaygroundTab } from './tabs/playground.js';
import { createPricingTab } from './tabs/pricing.js';
import { createProvidersTab } from './tabs/providers.js';
import { createRoutingTab } from './tabs/routing.js';
import { createTeamsTab } from './tabs/teams.js';
import { createUsageTab } from './tabs/usage.js';
import { createUsersTab } from './tabs/users.js';
import { createWebChatTab } from './tabs/webchat.js';
import { initCommandPalette } from './ui/cmdk.js';
import { icon } from './ui/icons.js';
import { copyText, showToast } from './ui/toast.js';

// Apply saved theme before first paint
applyTheme(state.theme);

const authScreenEl = document.getElementById('authScreen');
const appShellEl = document.getElementById('appShell');
const sidebarEl = document.getElementById('sidebar');
const sidebarBackdropEl = document.getElementById('sidebarBackdrop');
const sideNavEl = document.getElementById('sideNav');
const tabViewportEl = document.getElementById('tabViewport');

const tabInstances = {};
const tabElements = {};

function closeMobileSidebar() {
  sidebarEl.classList.remove('open');
  sidebarBackdropEl.classList.remove('open');
}

function updateThemeButton() {
  const btn = document.getElementById('btnThemeToggle');
  if (!btn) return;
  const isDark = state.theme === 'dark';
  btn.innerHTML = icon(isDark ? 'sun' : 'moon');
  btn.setAttribute('aria-label', isDark ? '切换到浅色主题' : '切换到深色主题');
  btn.setAttribute('title', isDark ? '切换到浅色主题' : '切换到深色主题');
}

function renderSidebarNav() {
  const tabs = getAccessibleTabs();
  const grouped = new Map();
  tabs.forEach((t) => {
    if (!grouped.has(t.group)) grouped.set(t.group, []);
    grouped.get(t.group).push(t);
  });

  let html = '';
  for (const [group, items] of grouped.entries()) {
    html += `<div class="nav-group">${esc(group)}</div>`;
    html += items
      .map((t) => {
        const active = state.activeTab === t.id;
        return `<button type="button" class="nav-item ${active ? 'active' : ''}" data-nav-tab="${esc(t.id)}" ${active ? 'aria-current="page"' : ''}>
          ${icon(t.icon)}
          <span class="nav-label">${esc(t.label)}</span>
        </button>`;
      })
      .join('');
  }
  sideNavEl.innerHTML = html;
}

function renderUserProfile() {
  if (!state.me) return;
  const f = roleFlags();
  const name = state.me.username || state.me.user_id || 'User';
  document.getElementById('curUserAvatar').textContent = name.slice(0, 2).toUpperCase();
  document.getElementById('curUserName').textContent = name;

  const badge = document.getElementById('curRoleBadge');
  if (f.isAdmin) {
    badge.textContent = '平台超管';
    badge.className = 'badge err';
  } else if (f.hasAnyTeam) {
    badge.textContent = Object.values(state.me.team_roles)[0];
    badge.className = 'badge info';
  } else {
    badge.textContent = '未分配团队';
    badge.className = 'badge warn';
  }
  document.getElementById('curTeamSummary').textContent = f.hasAnyTeam
    ? Object.keys(state.me.team_roles).join(', ')
    : '未加入团队';
}

function createTabInstances() {
  const ctx = {
    onNavigate: navigateTo,
    onRefreshBootstrap: loadBootstrap,
    onRefreshMyKeys: () => tabInstances.mykeys.load(true),
  };
  Object.assign(tabInstances, {
    overview: createOverviewTab(ctx),
    mykeys: createMyKeysTab(ctx),
    webchat: createWebChatTab(ctx),
    playground: createPlaygroundTab(ctx),
    providers: createProvidersTab(ctx),
    routing: createRoutingTab(ctx),
    teams: createTeamsTab(ctx),
    usage: createUsageTab(ctx),
    audit: createAuditTab(ctx),
    pricing: createPricingTab(ctx),
    nodes: createNodesTab(ctx),
    users: createUsersTab(ctx),
    advanced: createAdvancedTab(ctx),
    gitops: createGitOpsTab(ctx),
  });

  // Mount tab sections once cleanly
  Object.entries(tabInstances).forEach(([id, inst]) => {
    const sec = document.createElement('section');
    sec.id = 'tab-' + id;
    sec.className = 'tab-section hidden';
    tabViewportEl.appendChild(sec);
    tabElements[id] = sec;
    inst.mount(sec);
  });
}

async function navigateTo(requestedId, { forceLoad = false } = {}) {
  if (!state.me) return;
  const safeId = resolveSafeTab(requestedId);
  syncHash(safeId);
  closeMobileSidebar();

  const meta = getTabMeta(safeId);
  document.getElementById('topbarTitle').textContent = meta.label;
  document.getElementById('topbarDesc').textContent = meta.desc;
  tabViewportEl.classList.toggle('wide-mode', !!meta.wide);

  Object.entries(tabElements).forEach(([id, sec]) => {
    sec.classList.toggle('hidden', id !== safeId);
  });

  renderSidebarNav();

  const inst = tabInstances[safeId];
  if (inst && typeof inst.load === 'function') {
    await inst.load(forceLoad);
  }
}

// Lightweight bootstrap: loads only core shared data (3–5 requests instead of 15!)
async function loadBootstrap() {
  if (!state.me) return;
  const f = roleFlags();
  const [sysCfg, providers, teams, myVKs, clusters, nodes] = await Promise.all([
    api('GET', '/api/v1/system/config').catch(() => null),
    api('GET', '/api/v1/providers').catch(() => []),
    api('GET', '/api/v1/teams').catch(() => []),
    api('GET', '/api/v1/me/virtual-keys').catch(() => []),
    f.isAdmin ? api('GET', '/api/v1/clusters').catch(() => []) : Promise.resolve([]),
    f.isAdmin ? api('GET', '/api/v1/nodes').catch(() => []) : Promise.resolve([]),
  ]);

  if (sysCfg) {
    applyServerDataPlaneConfig(sysCfg);
  }
  state.providers = providers || [];
  state.teams = teams || [];
  state.myVKs = myVKs || [];
  state.clustersCount = (clusters || []).length;
  state.onlineNodesCount = (nodes || []).filter((n) => n.connected).length;
  notify('bootstrap');

  // Re-render lightweight views that read shared state
  ['overview', 'mykeys', 'playground', 'providers', 'teams', 'advanced'].forEach((id) => {
    if (tabInstances[id] && typeof tabInstances[id].render === 'function') {
      tabInstances[id].render();
    }
  });
}

async function refreshActive() {
  const btn = document.getElementById('btnRefresh');
  const iconEl = btn && btn.querySelector('.icon');
  if (btn) btn.disabled = true;
  if (iconEl) iconEl.classList.add('spin');
  try {
    await loadBootstrap();
    const cur = tabInstances[state.activeTab];
    if (cur && typeof cur.load === 'function') {
      await cur.load(true);
    }
    showToast('数据已刷新');
  } finally {
    if (btn) btn.disabled = false;
    if (iconEl) iconEl.classList.remove('spin');
  }
}

function logout(errMsg = '') {
  clearTokens();
  resetSessionState();
  closeMobileSidebar();
  appShellEl.classList.add('hidden');
  authScreenEl.classList.remove('hidden');
  authView.syncTheme();
  if (errMsg) authView.showError(errMsg);
  else authView.clearError();
}

async function enterConsole() {
  try {
    state.me = await api('GET', '/api/v1/auth/me');
  } catch (err) {
    const hadToken = !!getToken();
    logout(hadToken ? '认证无效或已过期：' + err.message : '');
    return;
  }

  authScreenEl.classList.add('hidden');
  appShellEl.classList.remove('hidden');
  renderUserProfile();
  updateThemeButton();

  await loadBootstrap();
  await navigateTo(parseHashTab());
}

// Wire up Auth View & Tabs
const authView = mountAuthView(authScreenEl, { onAuthenticated: enterConsole });
createTabInstances();

setOnUnauthorized(() => {
  logout('会话已过期，请重新登录');
});

// Wire up static shell icons
document.getElementById('brandLogoIcon').innerHTML = icon('sparkles');
document.getElementById('mobileMenuIcon').innerHTML = icon('menu');
document.getElementById('cmdkSearchIcon').innerHTML = icon('search', 'icon-sm');
document.getElementById('refreshBtnIcon').innerHTML = icon('refresh', 'icon-sm');
document.getElementById('logoutBtnIcon').innerHTML = icon('logout', 'icon-sm');
updateThemeButton();

const cmdk = initCommandPalette({
  onNavigate: navigateTo,
  onToggleTheme: () => {
    toggleTheme();
    updateThemeButton();
  },
  onRefresh: refreshActive,
  onCopyBase: () => copyText(state.dataPlaneBase, 'API 地址'),
});

// Shell event bindings (no inline onclick anywhere)
sideNavEl.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-nav-tab]');
  if (btn) navigateTo(btn.dataset.navTab);
});

document.getElementById('btnMobileMenu').addEventListener('click', () => {
  sidebarEl.classList.toggle('open');
  sidebarBackdropEl.classList.toggle('open');
});

sidebarBackdropEl.addEventListener('click', closeMobileSidebar);

document.getElementById('btnCmdk').addEventListener('click', () => cmdk.open());

document.getElementById('btnThemeToggle').addEventListener('click', () => {
  toggleTheme();
  updateThemeButton();
});

document.getElementById('btnRefresh').addEventListener('click', refreshActive);
document.getElementById('btnLogout').addEventListener('click', () => logout());

window.addEventListener('hashchange', () => {
  if (state.me) {
    const target = parseHashTab();
    if (target !== state.activeTab) navigateTo(target);
  }
});

subscribe((topic) => {
  if (topic === 'dpBase' && tabInstances.playground) {
    tabInstances.playground.render();
  }
});

// Boot
enterConsole();
