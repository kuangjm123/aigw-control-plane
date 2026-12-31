// Teams, Members & Single VirtualKey Management Tab.

import { api } from '../core/api.js';
import { buildClientSnippet, esc, formatBudgetStatus, parseBudgetUSDToMicros } from '../core/format.js';
import { dedupeRequest, roleFlags, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal, promptBudgetModal } from '../ui/modal.js';
import { copyText, showToast } from '../ui/toast.js';
import { createBatchIssueController } from './teams-batch.js';
import { launchWebChatWithVK } from './webchat.js';

export function createTeamsTab({ onNavigate, onRefreshBootstrap, onRefreshMyKeys }) {
  let rootEl = null;
  let batchCtrl = null;
  let vkSearch = '';
  let cachedTeamVKs = [];

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div id="teamAdminBox" class="panel hidden">
        <div class="panel-head"><div class="panel-title-wrap"><h3 class="panel-title">${icon('users')}<span>团队与成员管理</span></h3></div></div>
        <div id="teamCreateRow" class="row mb-md hidden">
          <label for="newTeamID" class="sr-only">新团队 ID</label><input id="newTeamID" class="input-inline" type="text" placeholder="新团队 ID (如 team_ai)" />
          <label for="newTeamName" class="sr-only">显示名称</label><input id="newTeamName" class="input-inline" type="text" placeholder="显示名称 (如 AI 研发部)" />
          <button type="button" class="btn btn-secondary" data-team-action="createTeam">${icon('plus', 'icon-sm')} 新建团队</button>
        </div>
        <div class="row mb-md">
          <label for="selTeam" class="sr-only">选择团队</label><select id="selTeam" class="input-inline"></select>
          <label for="memID" class="sr-only">Member ID</label><input id="memID" class="input-inline" type="text" placeholder="member_id (如 alice)" />
          <label for="memUID" class="sr-only">User ID</label><input id="memUID" class="input-inline" type="text" placeholder="绑定 user_id (如 usr_alice)" />
          <label for="memRole" class="sr-only">角色</label>
          <select id="memRole" class="input-inline">
            <option value="ROLE_MEMBER">ROLE_MEMBER (普通成员)</option>
            <option value="ROLE_VIEWER">ROLE_VIEWER (只读)</option>
            <option value="ROLE_ADMIN">ROLE_ADMIN (团队管理员)</option>
            <option value="ROLE_OWNER">ROLE_OWNER (团队所有者)</option>
          </select>
          <button type="button" class="btn btn-primary" data-team-action="upsertMember">添加 / 更新成员</button>
        </div>
        <div class="table-wrap"><table><thead><tr><th>Member ID</th><th>绑定 User ID</th><th>角色</th><th>状态</th></tr></thead><tbody id="tblMembers"></tbody></table></div>
      </div>

      <div id="vkBatchPanel" class="panel panel-accent hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('zap')}<span>一键为所有团队成员下发个人专属 VirtualKey</span></h3>
            <p class="panel-subtitle">基于已托管真实上游密钥为团队每位启用成员独立签发 <code>vk_...</code>，成员可在「我的虚拟密钥」直接使用且永不接触上游真密钥。</p>
          </div>
        </div>
        <div class="form-grid">
          <div class="form-item"><label for="batchTeam">目标团队</label><select id="batchTeam"></select></div>
          <div class="form-item"><label>当前启用成员数</label><div class="callout info mb-sm"><strong id="batchActiveCount" class="num">0</strong><span>名成员将收到个人专属密钥</span></div></div>
          <div class="form-item"><label for="batchPrefix">密钥备注前缀（可选）</label><input id="batchPrefix" type="text" placeholder="默认使用所选提供方名称" /></div>
          <div class="form-item"><label for="batchModels">允许调用的模型（自动同步）</label><input id="batchModels" type="text" value="*" placeholder="模型列表或 *" /></div>
          <div class="form-item"><label for="batchBudgetUSD">每人密钥终身金额上限 (USD，可选)</label><input id="batchBudgetUSD" type="number" step="0.01" min="0" placeholder="留空表示不限（花完即停，不重置）" /></div>
        </div>
        <div class="field-help mb-sm">勾选要基于哪些托管真密钥的模型提供方下发：</div>
        <div id="batchProviderChecks" class="provider-checks"></div>
        <div class="row-between mt-sm">
          <label class="checkbox-label"><input type="checkbox" id="batchSkipExisting" checked /> 跳过已有同名或同权限启用密钥的成员（增量补发）</label>
          <button id="btnBatchIssue" type="button" class="btn btn-primary" data-team-action="batchIssue">${icon('zap', 'icon-sm')} 一键批量下发专属 VirtualKey</button>
        </div>
        <div id="batchResultBox" class="connect-box highlight mt-md hidden">
          <div class="connect-row"><strong id="batchResultSummary" class="text-ok">批量下发完成</strong><button type="button" class="btn btn-secondary btn-xs" data-team-action="closeBatchResult">关闭</button></div>
          <div class="table-wrap mb-sm"><table><thead><tr><th>成员</th><th>结果</th><th>Key ID</th><th>名称</th><th>完整密钥</th></tr></thead><tbody id="tblBatchResult"></tbody></table></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap"><h3 class="panel-title">${icon('keyRound')}<span>单人签发 / 管理 VirtualKey</span></h3></div>
          <div class="search-box">${icon('search', 'icon-sm')}<label for="vkTableSearch" class="sr-only">搜索 VirtualKey</label><input id="vkTableSearch" type="search" placeholder="搜索 Key ID、名称或成员..." /></div>
        </div>
        <div id="vkCreateBar" class="mb-md">
          <div class="form-grid">
            <div class="form-item"><label for="vkTeam">所属团队</label><select id="vkTeam"></select></div>
            <div class="form-item"><label for="vkMember">归属成员 (Member ID)</label><select id="vkMember"></select></div>
            <div class="form-item"><label for="vkDisplayName">备注名称（可选）</label><input id="vkDisplayName" type="text" placeholder="例如 CherryStudio 桌面端" /></div>
            <div class="form-item"><label for="vkModels">允许调用的模型 ID（逗号分隔或 *）</label><input id="vkModels" type="text" value="*" placeholder="例如 deepseek-chat, gpt-4o 或 *" /></div>
            <div class="form-item" id="vkBudgetField"><label for="vkBudgetUSD">终身金额上限 (USD，可选)</label><input id="vkBudgetUSD" type="number" step="0.01" min="0" placeholder="留空表示不限（花完即停，不重置）" /></div>
          </div>
          <div class="field-help">勾选可访问的模型提供方（自动同步允许模型）：</div>
          <div id="vkProviderChecks" class="provider-checks"></div>
          <button type="button" class="btn btn-primary" data-team-action="createVK">${icon('plus', 'icon-sm')} 签发 VirtualKey</button>
        </div>

        <div id="vkOnceBox" class="connect-box highlight mb-md hidden">
          <div class="connect-row"><strong class="text-ok">VirtualKey 签发成功！请立即复制接入信息：</strong><button type="button" class="btn btn-secondary btn-xs" data-team-action="closeOnceBox">关闭</button></div>
          <div class="connect-row"><div class="connect-meta"><strong>API 密钥：</strong><code id="vkOnceToken">-</code></div><button type="button" class="btn btn-primary btn-xs" data-team-action="copyOnceToken">${icon('copy', 'icon-sm')} 复制密钥</button></div>
          <div class="connect-row"><div class="connect-meta"><strong>API 地址：</strong><code id="vkOnceBaseURL">-</code></div><button type="button" class="btn btn-secondary btn-xs" data-team-action="copyOnceBase">${icon('copy', 'icon-sm')} 复制地址</button></div>
          <div class="connect-row">
            <div class="connect-meta"><strong>推荐模型：</strong><code id="vkOnceModel">-</code></div>
            <div class="row row-gap-sm">
              <button type="button" class="btn btn-primary btn-xs" data-team-action="openIssuedChat">${icon('messageSquare', 'icon-sm')} 打开 AI 网页版</button>
              <button type="button" class="btn btn-secondary btn-xs" data-team-action="openIssuedChatNew">${icon('externalLink', 'icon-sm')} 新窗口</button>
            </div>
          </div>
          <div class="mb-sm mt-sm"><pre id="vkOnceCurl"></pre></div>
        </div>

        <div class="table-wrap"><table><thead><tr><th>Key ID</th><th>名称</th><th>团队 / 成员</th><th>状态</th><th>终身金额额度</th><th>允许模型</th><th>操作</th></tr></thead><tbody id="tblVKs"></tbody></table></div>
      </div>
    `;

    batchCtrl = createBatchIssueController(el, {
      fetchMembers,
      onIssued: async () => {
        await onTeamSelectionChanged('vkTeam');
        await onRefreshMyKeys();
      },
    });

    el.addEventListener('click', handleClick);
    el.querySelector('#selTeam').addEventListener('change', () => onTeamSelectionChanged('selTeam'));
    el.querySelector('#vkTeam').addEventListener('change', () => onTeamSelectionChanged('vkTeam'));
    el.querySelector('#batchTeam').addEventListener('change', () => batchCtrl.loadTeamInfo());
    el.querySelector('#batchPrefix').addEventListener('input', (e) => {
      e.target.dataset.userEdited = '1';
    });
    el.querySelector('#batchProviderChecks').addEventListener('change', () => batchCtrl.syncFromChecks());
    el.querySelector('#vkProviderChecks').addEventListener('change', syncVKModelsFromChecks);
    el.querySelector('#vkTableSearch').addEventListener('input', (e) => {
      vkSearch = e.target.value.trim().toLowerCase();
      renderVKTable();
    });
  }

  function fetchMembers(team) {
    return dedupeRequest('members:' + team, () => api('GET', `/api/v1/teams/${encodeURIComponent(team)}/members`).catch(() => []));
  }

  function renderVKProviderChoices() {
    const team = rootEl.querySelector('#vkTeam').value;
    const visible = state.providers.filter((pv) => pv.scope === 'PLATFORM' || pv.owner_team_id === team);
    const wrap = rootEl.querySelector('#vkProviderChecks');
    if (!visible.length) {
      wrap.innerHTML = '<span class="muted">暂无已配置的模型提供方，将默认签发全通配 (*) VirtualKey</span>';
      return;
    }
    wrap.innerHTML =
      visible
        .map((pv, idx) => `<label class="prov-check"><input type="checkbox" data-models="${esc((pv.models || []).join(','))}" data-team-path="${esc(pv.team_base_path || '')}" ${idx === 0 ? 'checked' : ''} /> <span>${esc(pv.id)}</span> <span class="badge ${pv.scope === 'TEAM' ? 'info' : 'warn'}">${pv.scope === 'TEAM' ? '团队:' + esc(pv.owner_team_id) : '平台共享'}</span></label>`)
        .join('') + '<label class="prov-check"><input type="checkbox" id="vkAllModelsToggle" /> 全部模型 (*)</label>';
    syncVKModelsFromChecks();
  }

  function syncVKModelsFromChecks() {
    if (rootEl.querySelector('#vkAllModelsToggle')?.checked) {
      rootEl.querySelector('#vkModels').value = '*';
      return;
    }
    const picked = [];
    rootEl.querySelectorAll('#vkProviderChecks input[type="checkbox"][data-models]').forEach((cb) => {
      if (cb.checked) {
        (cb.getAttribute('data-models') || '').split(',').map((x) => x.trim()).filter(Boolean).forEach((m) => {
          if (!picked.includes(m)) picked.push(m);
        });
      }
    });
    rootEl.querySelector('#vkModels').value = picked.length > 0 ? picked.join(', ') : '*';
  }

  async function onTeamSelectionChanged(source) {
    const team = rootEl.querySelector('#' + source).value;
    if (!team) return;
    if (source === 'selTeam') rootEl.querySelector('#vkTeam').value = team;
    else if (rootEl.querySelector('#selTeam').options.length) rootEl.querySelector('#selTeam').value = team;

    renderVKProviderChoices();
    const f = roleFlags();
    const [mems, vks] = await Promise.all([
      fetchMembers(team),
      dedupeRequest('vks:' + team, () => api('GET', `/api/v1/teams/${encodeURIComponent(team)}/virtual-keys`).catch(() => [])),
    ]);

    if (f.canManageMembers) {
      rootEl.querySelector('#tblMembers').innerHTML =
        (mems || []).map((m) => `<tr><td><strong>${esc(m.member_id)}</strong></td><td><code>${esc(m.user_id || '-')}</code></td><td><span class="badge info">${esc(m.role)}</span></td><td><span class="badge ${m.status === 'STATUS_ACTIVE' ? 'ok' : 'warn'}">${esc(m.status)}</span></td></tr>`).join('') ||
        '<tr><td colspan="4" class="muted">暂无成员</td></tr>';
    }

    const memEl = rootEl.querySelector('#vkMember');
    if (!f.canManageMembers && state.me) {
      const selfID = (mems || []).find((m) => m.user_id === state.me.user_id)?.member_id || state.me.username;
      memEl.innerHTML = `<option value="${esc(selfID)}">${esc(selfID)} (本人)</option>`;
      memEl.disabled = true;
    } else {
      memEl.disabled = false;
      const opts = (mems || []).map((m) => `<option value="${esc(m.member_id)}">${esc(m.member_id)} (${esc(m.role)})</option>`);
      if (!opts.length && state.me) opts.push(`<option value="${esc(state.me.username)}">${esc(state.me.username)}</option>`);
      memEl.innerHTML = opts.join('');
    }
    cachedTeamVKs = vks || [];
    renderVKTable();
  }

  function renderVKTable() {
    if (!rootEl) return;
    const f = roleFlags();
    const list = cachedTeamVKs.filter((v) => !vkSearch || `${v.key_id} ${v.display_name} ${v.member_id}`.toLowerCase().includes(vkSearch));
    rootEl.querySelector('#tblVKs').innerHTML =
      list
        .map((v) => {
          const b = formatBudgetStatus(v.used_budget_micros, v.lifetime_budget_micros);
          let budgetCell = '<span class="badge neutral">不限</span>';
          if (b.hasLimit) {
            const statusBadge = b.exhausted
              ? '<span class="badge err">已耗尽</span>'
              : b.nearLimit
              ? `<span class="badge warn">剩 ${esc(b.remainingText)}</span>`
              : b.remainingText
              ? `<span class="badge ok">剩 ${esc(b.remainingText)}</span>`
              : '<span class="badge info">终身限额</span>';
            budgetCell = `<div class="num">${b.usedText ? `<strong>${esc(b.usedText)}</strong> / ` : '上限 '}<strong>${esc(b.limitText)}</strong> ${statusBadge}</div>`;
          }
          return `<tr>
          <td><code>${esc(v.key_id)}</code></td>
          <td>${esc(v.display_name || '-')}</td>
          <td>${esc(v.team_id)} / <strong>${esc(v.member_id)}</strong></td>
          <td><span class="badge ${v.status === 'STATUS_ACTIVE' ? 'ok' : 'warn'}">${esc(v.status)}</span></td>
          <td>${budgetCell}</td>
          <td><div class="code-list">${(v.allowed_models || []).map((m) => `<code>${esc(m)}</code>`).join('')}</div></td>
          <td>${f.canWriteVK ? `<div class="cell-actions">${f.canManageMembers ? `<button type="button" class="btn btn-secondary btn-xs" data-team-action="editBudget" data-team="${esc(v.team_id)}" data-id="${esc(v.key_id)}">调额</button>` : ''}<button type="button" class="btn btn-secondary btn-xs" data-team-action="toggleVK" data-team="${esc(v.team_id)}" data-id="${esc(v.key_id)}" data-status="${esc(v.status)}">${v.status === 'STATUS_ACTIVE' ? '禁用' : '启用'}</button><button type="button" class="btn btn-danger btn-xs" data-team-action="deleteVK" data-team="${esc(v.team_id)}" data-id="${esc(v.key_id)}">${icon('trash', 'icon-sm')}</button></div>` : '-'}</td>
        </tr>`;
        })
        .join('') || '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">暂无 VirtualKey</div></div></td></tr>';
  }

  async function handleClick(e) {
    const btn = e.target.closest('[data-team-action]');
    if (!btn) return;
    const act = btn.dataset.teamAction;
    try {
      if (act === 'batchIssue') return batchCtrl.executeBatchIssue(btn);
      if (act === 'createTeam') {
        const tid = rootEl.querySelector('#newTeamID').value.trim();
        if (!tid) return showToast('请输入团队 ID', 'err');
        await api('PUT', `/api/v1/teams/${encodeURIComponent(tid)}`, { display_name: rootEl.querySelector('#newTeamName').value.trim() || tid });
        rootEl.querySelector('#newTeamID').value = '';
        rootEl.querySelector('#newTeamName').value = '';
        showToast('团队 ' + tid + ' 创建成功');
        await onRefreshBootstrap();
        await load();
      } else if (act === 'upsertMember') {
        const team = rootEl.querySelector('#selTeam').value;
        const memberId = rootEl.querySelector('#memID').value.trim();
        if (!team || !memberId) return showToast('请填写团队和 Member ID', 'err');
        await api('PUT', `/api/v1/teams/${encodeURIComponent(team)}/members/${encodeURIComponent(memberId)}`, {
          user_id: rootEl.querySelector('#memUID').value.trim(),
          role: rootEl.querySelector('#memRole').value,
          status: 'STATUS_ACTIVE',
        });
        showToast('成员已保存');
        await onTeamSelectionChanged('selTeam');
        if (roleFlags().canManageMembers) await batchCtrl.loadTeamInfo();
      } else if (act === 'createVK') {
        const team = rootEl.querySelector('#vkTeam').value;
        const models = rootEl.querySelector('#vkModels').value.split(',').map((x) => x.trim()).filter(Boolean);
        const payload = {
          member_id: rootEl.querySelector('#vkMember').value,
          display_name: rootEl.querySelector('#vkDisplayName').value.trim(),
          allowed_models: models.length ? models : ['*'],
          allowed_routes: ['*'],
        };
        if (roleFlags().canManageMembers) {
          const parsedBudget = parseBudgetUSDToMicros(rootEl.querySelector('#vkBudgetUSD').value);
          if (!parsedBudget.ok) return showToast(parsedBudget.error, 'err');
          if (parsedBudget.micros) payload.lifetime_budget_micros = parsedBudget.micros;
        }
        const res = await api('POST', `/api/v1/teams/${encodeURIComponent(team)}/virtual-keys`, payload);
        rootEl.querySelector('#vkBudgetUSD').value = '';
        const recModel = models[0] && models[0] !== '*' ? models[0] : state.providers[0]?.models?.[0] || 'deepseek-chat';
        let effectiveBase = state.dataPlaneBase;
        const checkedPaths = Array.from(rootEl.querySelectorAll('#vkProviderChecks input[type="checkbox"][data-team-path]:checked')).map((cb) => cb.getAttribute('data-team-path')).filter(Boolean);
        if (checkedPaths.length > 0) {
          try { effectiveBase = new URL(state.dataPlaneBase).origin + checkedPaths[0]; } catch {}
        }
        rootEl.querySelector('#vkOnceBox').classList.remove('hidden');
        rootEl.querySelector('#vkOnceToken').textContent = res.token;
        rootEl.querySelector('#vkOnceBaseURL').textContent = effectiveBase;
        rootEl.querySelector('#vkOnceModel').textContent = recModel;
        rootEl.querySelector('#vkOnceCurl').textContent = buildClientSnippet('curl', { baseURL: effectiveBase, token: res.token, model: recModel });
        state.lastIssuedVK = { token: res.token, team: checkedPaths.length > 0 ? team : '', model: recModel };
        showToast('VirtualKey 签发成功');
        await onTeamSelectionChanged('vkTeam');
        await onRefreshMyKeys();
      } else if (act === 'editBudget') {
        const vk = cachedTeamVKs.find((x) => x.key_id === btn.dataset.id);
        const res = await promptBudgetModal({
          keyID: btn.dataset.id,
          displayName: vk ? vk.display_name : '',
          currentLimitMicros: vk ? vk.lifetime_budget_micros : null,
          usedMicros: vk ? vk.used_budget_micros : null,
        });
        if (!res.confirmed) return;
        await api('PATCH', `/api/v1/teams/${encodeURIComponent(btn.dataset.team)}/virtual-keys/${encodeURIComponent(btn.dataset.id)}`, {
          lifetime_budget_micros: res.micros,
        });
        showToast(res.micros > 0 ? '已更新虚拟密钥终身金额上限' : '已取消该虚拟密钥金额上限');
        await onTeamSelectionChanged('vkTeam');
        await onRefreshMyKeys();
      } else if (act === 'toggleVK') {
        await api('PATCH', `/api/v1/teams/${encodeURIComponent(btn.dataset.team)}/virtual-keys/${encodeURIComponent(btn.dataset.id)}`, { status: btn.dataset.status === 'STATUS_ACTIVE' ? 'STATUS_DISABLED' : 'STATUS_ACTIVE' });
        showToast('已更新 VirtualKey 状态');
        await onTeamSelectionChanged('vkTeam');
        await onRefreshMyKeys();
      } else if (act === 'deleteVK') {
        const ok = await confirmModal({ title: `删除 VirtualKey ${btn.dataset.id}`, message: '删除后该密钥将立即吊销且无法恢复，确认继续吗？', confirmText: '确认删除', danger: true });
        if (!ok) return;
        await api('DELETE', `/api/v1/teams/${encodeURIComponent(btn.dataset.team)}/virtual-keys/${encodeURIComponent(btn.dataset.id)}`);
        showToast('已删除 VirtualKey');
        await onTeamSelectionChanged('vkTeam');
        await onRefreshMyKeys();
      } else if (act === 'copyOnceToken') await copyText(rootEl.querySelector('#vkOnceToken').textContent, 'VirtualKey', btn);
      else if (act === 'copyOnceBase') await copyText(rootEl.querySelector('#vkOnceBaseURL').textContent, 'API 地址', btn);
      else if (act === 'copyRaw') await copyText(btn.dataset.copyVal || '', btn.dataset.copyLabel || '内容', btn);
      else if (act === 'openIssuedChat' || act === 'openIssuedChatNew') launchWebChatWithVK(state.lastIssuedVK, act === 'openIssuedChatNew', onNavigate);
      else if (act === 'closeOnceBox') rootEl.querySelector('#vkOnceBox').classList.add('hidden');
      else if (act === 'closeBatchResult') rootEl.querySelector('#batchResultBox').classList.add('hidden');
    } catch (err) {
      showToast(err.message, 'err');
    }
  }

  function render() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();
    rootEl.querySelector('#teamAdminBox').classList.toggle('hidden', !f.canManageMembers);
    rootEl.querySelector('#vkBatchPanel').classList.toggle('hidden', !f.canManageMembers);
    rootEl.querySelector('#teamCreateRow').classList.toggle('hidden', !f.isAdmin);
    rootEl.querySelector('#vkCreateBar').classList.toggle('hidden', !f.canWriteVK);
    rootEl.querySelector('#vkBudgetField').classList.toggle('hidden', !f.canManageMembers);
    const teamOpts = state.teams.map((t) => `<option value="${esc(t.team_id)}">${esc(t.team_id)} (${esc(t.display_name)})</option>`).join('');
    const adminTeams = state.teams.filter((t) => f.isAdmin || ['ROLE_OWNER', 'ROLE_ADMIN'].includes((state.me.team_roles || {})[t.team_id]));
    ['selTeam', 'vkTeam'].forEach((id) => {
      const sel = rootEl.querySelector('#' + id);
      const prev = sel.value;
      sel.innerHTML = teamOpts;
      if (prev && state.teams.some((t) => t.team_id === prev)) sel.value = prev;
    });
    const batchSel = rootEl.querySelector('#batchTeam');
    const prevBatch = batchSel.value;
    batchSel.innerHTML = adminTeams.map((t) => `<option value="${esc(t.team_id)}">${esc(t.team_id)} (${esc(t.display_name)})</option>`).join('');
    if (prevBatch && adminTeams.some((t) => t.team_id === prevBatch)) batchSel.value = prevBatch;
  }

  async function load() {
    render();
    if (state.teams.length > 0) await onTeamSelectionChanged('vkTeam');
    else { cachedTeamVKs = []; renderVKTable(); }
    if (roleFlags().canManageMembers && rootEl.querySelector('#batchTeam').options.length > 0) await batchCtrl.loadTeamInfo();
  }

  return { mount, render, load };
}
