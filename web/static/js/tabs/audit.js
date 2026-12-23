// Audit Logs Tab — searchable control-plane audit trail.

import { api } from '../core/api.js';
import { esc, formatTimestamp } from '../core/format.js';
import { roleFlags, state } from '../core/store.js';
import { icon } from '../ui/icons.js';

export function createAuditTab() {
  let rootEl = null;
  let items = [];
  let search = '';

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('shieldCheck')}<span>管理操作审计日志</span></h3>
            <p class="panel-subtitle">记录团队成员变更、提供方配置、密钥操作与版本回滚等全部控制面行为。</p>
          </div>
          <div class="row row-gap-sm">
            <div class="search-box">
              ${icon('search', 'icon-sm')}
              <label for="auditSearch" class="sr-only">搜索审计日志</label>
              <input id="auditSearch" type="search" placeholder="筛选操作者、动作或资源..." />
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-audit-action="refresh">
              ${icon('refresh', 'icon-sm')} 刷新
            </button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>时间</th>
                <th>操作者</th>
                <th>团队</th>
                <th>动作</th>
                <th>资源</th>
                <th>结果</th>
              </tr>
            </thead>
            <tbody id="tblAudit"></tbody>
          </table>
        </div>
      </div>
    `;

    el.addEventListener('click', (e) => {
      if (e.target.closest('[data-audit-action="refresh"]')) load();
    });
    el.querySelector('#auditSearch').addEventListener('input', (e) => {
      search = e.target.value.trim().toLowerCase();
      renderTable();
    });
  }

  function renderTable() {
    if (!rootEl) return;
    const list = items.filter((a) => {
      if (!search) return true;
      return (
        String(a.actor_user_id || '').toLowerCase().includes(search) ||
        String(a.team_id || '').toLowerCase().includes(search) ||
        String(a.action || '').toLowerCase().includes(search) ||
        String(a.resource_type || '').toLowerCase().includes(search) ||
        String(a.resource_id || '').toLowerCase().includes(search)
      );
    });
    rootEl.querySelector('#tblAudit').innerHTML =
      list
        .map((a) => {
          const isOk = !a.result || String(a.result).toUpperCase().includes('OK') || String(a.result).toUpperCase().includes('ALLOW') || String(a.result).toUpperCase().includes('SUCCESS');
          return `<tr>
            <td class="num">#${esc(a.audit_id)}</td>
            <td class="num">${esc(formatTimestamp(a.occurred_at))}</td>
            <td><code>${esc(a.actor_user_id)}</code></td>
            <td>${esc(a.team_id || '-')}</td>
            <td><strong>${esc(a.action)}</strong></td>
            <td><code>${esc(a.resource_type)}:${esc(a.resource_id)}</code></td>
            <td><span class="badge ${isOk ? 'ok' : 'warn'}">${esc(a.result)}</span></td>
          </tr>`;
        })
        .join('') ||
      '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">暂无审计日志</div></div></td></tr>';
  }

  async function load() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();
    if (!f.canReadAudit) return;
    const teamQuery = f.isAdmin ? '' : '?team_id=' + encodeURIComponent(Object.keys(state.me.team_roles || {})[0] || '');
    items = (await api('GET', '/api/v1/audit-logs' + teamQuery).catch(() => [])) || [];
    renderTable();
  }

  return { mount, render: () => {}, load };
}
