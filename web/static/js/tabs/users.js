// Platform Users & Permissions Management Tab (Admin).

import { api } from '../core/api.js';
import { esc } from '../core/format.js';
import { icon } from '../ui/icons.js';
import { showToast } from '../ui/toast.js';

export function createUsersTab() {
  let rootEl = null;
  let users = [];
  let search = '';

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('userCog')}<span>创建平台 / 团队用户</span></h3>
          </div>
        </div>
        <div class="row">
          <label for="newUserName" class="sr-only">用户名</label>
          <input id="newUserName" class="input-inline" type="text" placeholder="用户名" />
          <label for="newUserEmail" class="sr-only">邮箱</label>
          <input id="newUserEmail" class="input-inline" type="email" placeholder="邮箱" />
          <label for="newUserPass" class="sr-only">初始密码</label>
          <input id="newUserPass" class="input-inline" type="password" placeholder="初始密码 (至少8位)" />
          <label class="checkbox-label">
            <input type="checkbox" id="newUserAdmin" /> 平台超管
          </label>
          <button type="button" class="btn btn-primary" data-users-action="create">${icon('plus', 'icon-sm')} 创建用户</button>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('users')}<span>平台用户列表</span></h3>
          </div>
          <div class="search-box">
            ${icon('search', 'icon-sm')}
            <label for="userSearch" class="sr-only">搜索用户</label>
            <input id="userSearch" type="search" placeholder="筛选 User ID、用户名或邮箱..." />
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>User ID</th><th>用户名</th><th>邮箱</th><th>平台超管</th><th>状态</th></tr></thead>
            <tbody id="tblUsers"></tbody>
          </table>
        </div>
      </div>
    `;

    el.addEventListener('click', async (e) => {
      if (!e.target.closest('[data-users-action="create"]')) return;
      try {
        await api('POST', '/api/v1/users', {
          username: el.querySelector('#newUserName').value.trim(),
          email: el.querySelector('#newUserEmail').value.trim(),
          password: el.querySelector('#newUserPass').value,
          is_platform_admin: el.querySelector('#newUserAdmin').checked,
        });
        el.querySelector('#newUserName').value = '';
        el.querySelector('#newUserEmail').value = '';
        el.querySelector('#newUserPass').value = '';
        el.querySelector('#newUserAdmin').checked = false;
        showToast('用户创建成功');
        await load();
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    el.querySelector('#userSearch').addEventListener('input', (e) => {
      search = e.target.value.trim().toLowerCase();
      renderTable();
    });
  }

  function renderTable() {
    if (!rootEl) return;
    const list = users.filter((u) => {
      if (!search) return true;
      return (
        String(u.user_id || '').toLowerCase().includes(search) ||
        String(u.username || '').toLowerCase().includes(search) ||
        String(u.email || '').toLowerCase().includes(search)
      );
    });
    rootEl.querySelector('#tblUsers').innerHTML =
      list
        .map(
          (u) => `<tr>
            <td><code>${esc(u.user_id)}</code></td>
            <td><strong>${esc(u.username)}</strong></td>
            <td>${esc(u.email)}</td>
            <td>${u.is_platform_admin ? '<span class="badge err">平台超管</span>' : '<span class="badge neutral">普通用户</span>'}</td>
            <td><span class="badge ${u.status === 'ACTIVE' ? 'ok' : 'warn'}">${esc(u.status)}</span></td>
          </tr>`
        )
        .join('') || '<tr><td colspan="5"><div class="empty-state"><div class="empty-state-title">暂无用户</div></div></td></tr>';
  }

  async function load() {
    if (!rootEl) return;
    users = (await api('GET', '/api/v1/users').catch(() => [])) || [];
    renderTable();
  }

  return { mount, render: () => {}, load };
}
