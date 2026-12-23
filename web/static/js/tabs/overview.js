// Overview & Quickstart Onboarding Tab.

import { buildClientSnippet, esc, formatNumber } from '../core/format.js';
import { roleFlags, setDataPlaneBase, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { copyText, showToast } from '../ui/toast.js';

export function createOverviewTab({ onNavigate }) {
  let snippetLang = 'curl';
  let filterQuery = '';
  let rootEl = null;

  function renderMarkup(el) {
    rootEl = el;
    el.innerHTML = `
      <div id="noTeamNotice" class="panel panel-warn hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('alertCircle')}<span>等待分配团队权限</span></h3>
            <p class="panel-subtitle">
              你的账号已注册成功（User ID: <code id="noticeUserID">-</code>），尚未被加入任何团队。请联系平台管理员或团队负责人绑定成员后再刷新。
            </p>
          </div>
        </div>
      </div>

      <div class="steps-grid" id="ovStepsGrid">
        <button type="button" class="step-card" id="stepCard1" data-jump="providers">
          <div class="step-card-head">
            <span class="step-num" id="stepNum1">1</span>
            <span class="badge neutral" id="stepBadge1">待配置</span>
          </div>
          <div class="step-title">配置模型提供方与密钥</div>
          <div class="step-desc">由超管配置「平台共享」提供方，或由团队 Owner/Admin 配置「团队专属」BYOK 提供方。</div>
        </button>

        <button type="button" class="step-card" id="stepCard2" data-jump="teams">
          <div class="step-card-head">
            <span class="step-num" id="stepNum2">2</span>
            <span class="badge neutral" id="stepBadge2">待签发</span>
          </div>
          <div class="step-title">签发 VirtualKey</div>
          <div class="step-desc">在「团队 &amp; VirtualKey」勾选允许调用的提供方与模型，系统自动生成校验凭据并安全托管。</div>
        </button>

        <button type="button" class="step-card" id="stepCard3" data-jump="playground">
          <div class="step-card-head">
            <span class="step-num" id="stepNum3">3</span>
            <span class="badge info">即刻体验</span>
          </div>
          <div class="step-title">客户端接入或在线对话</div>
          <div class="step-desc">在 OpenAI 兼容客户端填入数据面地址与 <code>vk_...</code>，或直接在 Playground / 网页版发起测试。</div>
        </button>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card" data-role="admin">
          <div class="kpi-head">
            <span class="kpi-label">在线数据面节点</span>
            <span class="kpi-icon ok">${icon('server')}</span>
          </div>
          <div class="kpi-val num" id="kpiNodes">0</div>
          <div class="kpi-sub">xDS 实时连接数</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">可用模型提供方</span>
            <span class="kpi-icon">${icon('cpu')}</span>
          </div>
          <div class="kpi-val num" id="kpiProviders">0</div>
          <div class="kpi-sub">平台共享 + 团队专属</div>
        </div>
        <div class="kpi-card" data-role="admin">
          <div class="kpi-head">
            <span class="kpi-label">上游集群数</span>
            <span class="kpi-icon">${icon('layers')}</span>
          </div>
          <div class="kpi-val num" id="kpiClusters">0</div>
          <div class="kpi-sub">已同步至数据面</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">可见团队数</span>
            <span class="kpi-icon warn">${icon('users')}</span>
          </div>
          <div class="kpi-val num" id="kpiTeams">0</div>
          <div class="kpi-sub">当前账号可访问</div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('zap')}<span>数据面接入地址（OpenAI 兼容）</span></h3>
            <p class="panel-subtitle">统一入口支持按 <code>model</code> 自动路由至对应上游协议与密钥池。</p>
          </div>
          <div class="panel-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-jump="mykeys">${icon('keyRound', 'icon-sm')} 查看我的虚拟密钥</button>
            <button type="button" class="btn btn-primary btn-sm" data-jump="webchat">${icon('messageSquare', 'icon-sm')} 打开网页版对话</button>
            <a class="btn btn-secondary btn-sm" href="/deepseek-chat/" target="_blank" rel="noopener">${icon('externalLink', 'icon-sm')} 新窗口</a>
          </div>
        </div>

        <div class="connect-box">
          <div class="connect-row">
            <div class="connect-meta">
              <strong>全局 API 地址：</strong>
              <code id="ovBaseURL">-</code>
            </div>
            <div class="row row-gap-sm">
              <label for="dpBaseInput" class="sr-only">自定义数据面地址</label>
              <input id="dpBaseInput" class="input-sm input-wide" type="text" placeholder="如 https://gw.example.com/v1" />
              <button type="button" class="btn btn-secondary btn-sm" data-ov-action="saveBase">保存地址</button>
              <button type="button" class="btn btn-secondary btn-sm" data-ov-action="copyBase">${icon('copy', 'icon-sm')} 复制</button>
            </div>
          </div>
          <div class="connect-row">
            <div class="connect-meta">
              <strong>模型列表端点：</strong>
              <code id="ovModelsURL">-</code>
            </div>
            <span class="badge ok"><span class="badge-dot"></span>支持客户端一键拉取可用模型</span>
          </div>
        </div>

        <div class="snippet-box">
          <div class="snippet-header">
            <div class="segmented" role="tablist" aria-label="SDK 代码示例">
              <button type="button" class="active" data-snippet-lang="curl">cURL</button>
              <button type="button" data-snippet-lang="python">Python (OpenAI SDK)</button>
              <button type="button" data-snippet-lang="node">Node.js</button>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-ov-action="copySnippet">${icon('copy', 'icon-sm')} 复制示例</button>
          </div>
          <pre id="ovSnippetCode"></pre>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('cpu')}<span>当前可用模型提供方一览</span></h3>
          </div>
          <div class="search-box">
            ${icon('search', 'icon-sm')}
            <label for="ovProvSearch" class="sr-only">搜索提供方或模型</label>
            <input id="ovProvSearch" type="search" placeholder="筛选提供方、URL 或模型..." />
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>提供方 ID</th>
                <th>归属范围</th>
                <th>Base URL</th>
                <th>已配置模型</th>
                <th>密钥状态</th>
              </tr>
            </thead>
            <tbody id="tblOverviewProviders"></tbody>
          </table>
        </div>
      </div>
    `;

    el.addEventListener('click', (e) => {
      const jumpEl = e.target.closest('[data-jump]');
      if (jumpEl) {
        onNavigate(jumpEl.dataset.jump);
        return;
      }
      const langBtn = e.target.closest('[data-snippet-lang]');
      if (langBtn) {
        snippetLang = langBtn.dataset.snippetLang;
        el.querySelectorAll('[data-snippet-lang]').forEach((b) =>
          b.classList.toggle('active', b.dataset.snippetLang === snippetLang)
        );
        renderSnippet();
        return;
      }
      const actBtn = e.target.closest('[data-ov-action]');
      if (!actBtn) return;
      const act = actBtn.dataset.ovAction;
      if (act === 'saveBase') {
        const val = el.querySelector('#dpBaseInput').value;
        if (setDataPlaneBase(val)) {
          showToast('已更新数据面地址');
          render();
        }
      } else if (act === 'copyBase') {
        copyText(state.dataPlaneBase, 'API 地址', actBtn);
      } else if (act === 'copySnippet') {
        copyText(el.querySelector('#ovSnippetCode').textContent, '接入示例', actBtn);
      }
    });

    el.querySelector('#ovProvSearch').addEventListener('input', (e) => {
      filterQuery = e.target.value.trim().toLowerCase();
      renderProvidersTable();
    });
  }

  function renderSnippet() {
    if (!rootEl) return;
    const firstModel = state.providers[0]?.models?.[0] || 'deepseek-chat';
    rootEl.querySelector('#ovSnippetCode').textContent = buildClientSnippet(snippetLang, {
      baseURL: state.dataPlaneBase,
      model: firstModel,
    });
  }

  function renderProvidersTable() {
    if (!rootEl) return;
    const tbody = rootEl.querySelector('#tblOverviewProviders');
    const list = state.providers.filter((pv) => {
      if (!filterQuery) return true;
      return (
        String(pv.id || '').toLowerCase().includes(filterQuery) ||
        String(pv.base_url || '').toLowerCase().includes(filterQuery) ||
        (pv.models || []).some((m) => m.toLowerCase().includes(filterQuery))
      );
    });

    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5">
        <div class="empty-state">
          <div class="empty-state-icon">${icon('cpu', 'icon-lg')}</div>
          <div class="empty-state-title">${filterQuery ? '无匹配的模型提供方' : '暂未配置模型提供方'}</div>
          <div class="empty-state-desc">${filterQuery ? '尝试更换搜索关键字。' : '请前往「模型提供方 &amp; 密钥」添加上游提供方。'}</div>
        </div>
      </td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((pv) => {
        const scopeBadge =
          pv.scope === 'TEAM'
            ? `<span class="badge info">团队专属 (${esc(pv.owner_team_id)})</span>`
            : '<span class="badge warn">平台共享</span>';
        const defBadge = pv.is_default ? '<span class="badge ok">默认</span>' : '';
        const models = pv.models || [];
        const mods =
          models.length > 0
            ? `<div class="code-list">${models.slice(0, 6).map((m) => `<code>${esc(m)}</code>`).join('')}${
                models.length > 6 ? `<span class="badge neutral">+${models.length - 6}</span>` : ''
              }</div>`
            : '<span class="muted">通配转发</span>';
        const secState =
          pv.secret_version > 0
            ? `<span class="badge ok"><span class="badge-dot"></span>v${pv.secret_version} · 已加密</span>`
            : '<span class="badge err">未绑定</span>';
        return `<tr>
          <td><strong>${esc(pv.id)}</strong> ${defBadge}</td>
          <td>${scopeBadge}</td>
          <td><code>${esc(pv.base_url)}</code></td>
          <td>${mods}</td>
          <td>${secState}</td>
        </tr>`;
      })
      .join('');
  }

  function render() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();

    rootEl.querySelector('#noTeamNotice').classList.toggle('hidden', f.isAdmin || f.hasAnyTeam);
    rootEl.querySelector('#noticeUserID').textContent = state.me.user_id || '-';

    rootEl.querySelectorAll('[data-role="admin"]').forEach((n) => n.classList.toggle('hidden', !f.isAdmin));

    rootEl.querySelector('#kpiNodes').textContent = formatNumber(state.onlineNodesCount);
    rootEl.querySelector('#kpiProviders').textContent = formatNumber(state.providers.length);
    rootEl.querySelector('#kpiClusters').textContent = formatNumber(state.clustersCount);
    rootEl.querySelector('#kpiTeams').textContent = formatNumber(state.teams.length);

    rootEl.querySelector('#ovBaseURL').textContent = state.dataPlaneBase;
    rootEl.querySelector('#ovModelsURL').textContent = state.dataPlaneBase + '/models';
    const dpIn = rootEl.querySelector('#dpBaseInput');
    if (dpIn && document.activeElement !== dpIn) dpIn.value = state.dataPlaneBase;

    // Live onboarding step status
    const hasProviders = state.providers.length > 0;
    const hasVKs = state.myVKs.length > 0;
    const s1 = rootEl.querySelector('#stepCard1');
    const s2 = rootEl.querySelector('#stepCard2');
    s1.classList.toggle('done', hasProviders);
    rootEl.querySelector('#stepNum1').innerHTML = hasProviders ? icon('check', 'icon-sm') : '1';
    rootEl.querySelector('#stepBadge1').className = hasProviders ? 'badge ok' : 'badge neutral';
    rootEl.querySelector('#stepBadge1').textContent = hasProviders ? `已配置 ${state.providers.length} 个` : '待配置';

    s2.classList.toggle('done', hasVKs);
    rootEl.querySelector('#stepNum2').innerHTML = hasVKs ? icon('check', 'icon-sm') : '2';
    rootEl.querySelector('#stepBadge2').className = hasVKs ? 'badge ok' : 'badge neutral';
    rootEl.querySelector('#stepBadge2').textContent = hasVKs ? `已有 ${state.myVKs.length} 个密钥` : '去签发';

    // Update jump targets based on permission
    s1.dataset.jump = f.canManageMembers ? 'providers' : 'mykeys';
    s2.dataset.jump = f.isAdmin || f.hasAnyTeam ? 'teams' : 'mykeys';

    renderSnippet();
    renderProvidersTable();
  }

  return {
    mount: renderMarkup,
    render,
    async load() {
      render();
    },
  };
}
