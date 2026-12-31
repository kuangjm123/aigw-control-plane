// Personal VirtualKey Vault Tab — supports partial card updates, reveal/copy, and instant Playground/WebChat launch.

import { api } from '../core/api.js';
import { buildClientSnippet, esc, formatBudgetStatus, formatNumber, fullDPBaseForPath } from '../core/format.js';
import { dedupeRequest, notify, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal } from '../ui/modal.js';
import { copyText, showToast } from '../ui/toast.js';
import { launchWebChatWithVK } from './webchat.js';

export function createMyKeysTab({ onNavigate }) {
  let rootEl = null;
  const expandedModelCards = new Set();

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">我的可用虚拟密钥</span>
            <span class="kpi-icon ok">${icon('keyRound')}</span>
          </div>
          <div class="kpi-val num" id="myvkActiveCount">0</div>
          <div class="kpi-sub">AES-256-GCM 加密托管</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">已加入团队</span>
            <span class="kpi-icon">${icon('users')}</span>
          </div>
          <div class="kpi-val num" id="myvkTeamCount">0</div>
          <div class="kpi-sub">跨团队权限独立隔离</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">可调用模型数</span>
            <span class="kpi-icon warn">${icon('cpu')}</span>
          </div>
          <div class="kpi-val num" id="myvkModelCount">0</div>
          <div class="kpi-sub">受策略与限流实时保护</div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('lock')}<span>我的专属虚拟密钥</span></h3>
            <p class="panel-subtitle">
              团队管理员一键下发或本人签发的 VirtualKey 集中展示在此；上游真实 API Key 永不暴露给前端。
            </p>
          </div>
          <div class="panel-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-myvk-action="refresh">
              ${icon('refresh', 'icon-sm')} 刷新我的密钥
            </button>
          </div>
        </div>
        <div id="myvkList" class="myvk-grid"></div>
      </div>
    `;

    el.addEventListener('click', handleClick);
  }

  async function ensureReveal(keyID) {
    if (state.revealedMyVKTokens[keyID]) return state.revealedMyVKTokens[keyID];
    const res = await api('POST', `/api/v1/me/virtual-keys/${encodeURIComponent(keyID)}/reveal`);
    state.revealedMyVKTokens[keyID] = res.token;
    return res.token;
  }

  function updateSingleCardRevealUI(keyID) {
    if (!rootEl) return;
    const card = rootEl.querySelector(`.myvk-card[data-key-id="${CSS.escape(keyID)}"]`);
    const k = state.myVKs.find((x) => x.key_id === keyID);
    if (!card || !k) return;
    const revealed = state.revealedMyVKTokens[keyID] || '';
    const tokEl = card.querySelector('[data-role="tok-display"]');
    const btnEl = card.querySelector('[data-myvk-action="toggleReveal"]');
    if (tokEl) tokEl.textContent = revealed || k.masked_token;
    if (btnEl) {
      btnEl.innerHTML = revealed ? `${icon('eyeOff', 'icon-sm')} 隐藏` : `${icon('eye', 'icon-sm')} 查看明文`;
    }
  }

  async function handleClick(e) {
    const btn = e.target.closest('[data-myvk-action]');
    if (!btn) return;
    const act = btn.dataset.myvkAction;
    const keyID = btn.dataset.keyId;
    const teamID = btn.dataset.teamId;

    if (act === 'refresh') {
      await load(true);
      showToast('已刷新个人密钥');
      return;
    }

    if (act === 'toggleModels' && keyID) {
      if (expandedModelCards.has(keyID)) expandedModelCards.delete(keyID);
      else expandedModelCards.add(keyID);
      render();
      return;
    }

    if (act === 'copyBase') {
      await copyText(btn.dataset.baseUrl || state.dataPlaneBase, 'API 地址', btn);
      return;
    }

    try {
      if (act === 'toggleReveal') {
        if (state.revealedMyVKTokens[keyID]) {
          delete state.revealedMyVKTokens[keyID];
        } else {
          btn.disabled = true;
          await ensureReveal(keyID);
          btn.disabled = false;
        }
        // Partial DOM update — avoids tearing down the whole grid or refetching the list!
        updateSingleCardRevealUI(keyID);
      } else if (act === 'copyToken') {
        const tok = await ensureReveal(keyID);
        await copyText(tok, '个人 VirtualKey', btn);
      } else if (act === 'copyCurl') {
        const k = state.myVKs.find((x) => x.key_id === keyID);
        const tok = await ensureReveal(keyID);
        const baseURL = fullDPBaseForPath(state.dataPlaneBase, k ? k.base_url_path : '/v1');
        const model = (k && k.recommended_model) || 'deepseek-chat';
        await copyText(buildClientSnippet('curl', { baseURL, token: tok, model }), 'cURL 测试命令', btn);
      } else if (act === 'openWebChat' || act === 'openWebChatNew') {
        const k = state.myVKs.find((x) => x.key_id === keyID);
        const tok = await ensureReveal(keyID);
        launchWebChatWithVK(
          {
            token: tok,
            team: k && k.base_url_path && k.base_url_path.startsWith('/teams/') ? k.team_id : '',
            model: (k && k.recommended_model) || '',
          },
          act === 'openWebChatNew',
          onNavigate
        );
      } else if (act === 'openPlayground') {
        const k = state.myVKs.find((x) => x.key_id === keyID);
        const tok = await ensureReveal(keyID);
        state.playgroundDraft = {
          vk: tok,
          model: (k && k.recommended_model) || state.providers[0]?.models?.[0] || 'deepseek-chat',
        };
        notify('playgroundDraft');
        onNavigate('playground');
        showToast('已将 VirtualKey 与推荐模型载入 Playground');
      } else if (act === 'rotate') {
        const ok = await confirmModal({
          title: '轮换个人 VirtualKey',
          message: '轮换后旧密钥将立即失效，并重新生成加密托管的新密钥。确定继续吗？',
          confirmText: '确认轮换',
          danger: true,
        });
        if (!ok) return;
        const res = await api(
          'POST',
          `/api/v1/teams/${encodeURIComponent(teamID)}/virtual-keys/${encodeURIComponent(keyID)}/rotate`
        );
        state.revealedMyVKTokens[keyID] = res.token;
        showToast('密钥已轮换并更新加密托管');
        await load(true);
      }
    } catch (err) {
      btn.disabled = false;
      showToast(err.message, 'err');
    }
  }

  function render() {
    if (!rootEl || !state.me) return;
    const list = state.myVKs || [];
    const active = list.filter((k) => k.status === 'STATUS_ACTIVE');
    const teamSet = new Set(list.map((k) => k.team_id));
    const modelSet = new Set();
    active.forEach((k) => {
      const ms = k.effective_models && k.effective_models.length ? k.effective_models : k.allowed_models || [];
      ms.forEach((m) => modelSet.add(m));
    });

    rootEl.querySelector('#myvkActiveCount').textContent = formatNumber(active.length);
    rootEl.querySelector('#myvkTeamCount').textContent = formatNumber(teamSet.size);
    rootEl.querySelector('#myvkModelCount').textContent = modelSet.has('*') ? '全部 (*)' : formatNumber(modelSet.size);

    const wrap = rootEl.querySelector('#myvkList');
    if (list.length === 0) {
      wrap.innerHTML = `<div class="empty-state form-item span-full">
        <div class="empty-state-icon">${icon('keyRound', 'icon-lg')}</div>
        <div class="empty-state-title">名下暂无个人虚拟密钥</div>
        <div class="empty-state-desc">
          当前账号（<code>${esc(state.me.username || state.me.user_id)}</code>）尚未获得 VirtualKey。请联系团队管理员在「团队 &amp; VirtualKey」一键下发，或如你已有权限可自行签发。
        </div>
      </div>`;
      return;
    }

    wrap.innerHTML = list
      .map((k) => {
        const isActive = k.status === 'STATUS_ACTIVE';
        const revealed = state.revealedMyVKTokens[k.key_id] || '';
        const baseURL = fullDPBaseForPath(state.dataPlaneBase, k.base_url_path);
        const models = k.effective_models && k.effective_models.length ? k.effective_models : k.allowed_models || ['*'];
        const isExpanded = expandedModelCards.has(k.key_id);
        const visibleModels = isExpanded ? models : models.slice(0, 6);
        const extraCount = models.length - visibleModels.length;
        const budget = formatBudgetStatus(k.used_budget_micros, k.lifetime_budget_micros);

        return `<article class="myvk-card ${isActive ? '' : 'disabled'}" data-key-id="${esc(k.key_id)}">
          <div class="myvk-head">
            <div>
              <div class="myvk-title">${esc(k.display_name || k.key_id)}</div>
              <div class="myvk-sub">
                <span>团队: <strong>${esc(k.team_name || k.team_id)}</strong></span>
                <span>·</span>
                <span>成员: <code>${esc(k.member_id)}</code></span>
                <span class="badge info">${esc(k.role)}</span>
              </div>
            </div>
            <span class="badge ${isActive ? 'ok' : 'warn'}">
              <span class="badge-dot ${isActive ? 'live' : ''}"></span>${isActive ? '可用' : '已禁用'}
            </span>
          </div>

          <div class="myvk-kv">
            <div class="flex-1">
              <div class="myvk-kv-label">个人虚拟密钥 (VirtualKey)</div>
              <code data-role="tok-display">${esc(revealed || k.masked_token)}</code>
            </div>
            <div class="row row-gap-sm">
              ${
                isActive && k.has_token_vault
                  ? `<button type="button" class="btn btn-secondary btn-xs" data-myvk-action="toggleReveal" data-key-id="${esc(k.key_id)}">
                      ${icon(revealed ? 'eyeOff' : 'eye', 'icon-sm')} ${revealed ? '隐藏' : '查看明文'}
                    </button>
                    <button type="button" class="btn btn-primary btn-xs" data-myvk-action="copyToken" data-key-id="${esc(k.key_id)}">
                      ${icon('copy', 'icon-sm')} 复制
                    </button>`
                  : isActive && k.can_rotate
                  ? `<button type="button" class="btn btn-secondary btn-xs" data-myvk-action="rotate" data-team-id="${esc(k.team_id)}" data-key-id="${esc(k.key_id)}">
                      ${icon('rotateCw', 'icon-sm')} 轮换生成托管密钥
                    </button>`
                  : `<span class="muted">${isActive ? '旧密钥未托管' : '已禁用'}</span>`
              }
            </div>
          </div>

          <div class="myvk-kv">
            <div class="flex-1">
              <div class="myvk-kv-label">API 接入地址 (Base URL)</div>
              <code>${esc(baseURL)}</code>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-myvk-action="copyBase" data-base-url="${esc(baseURL)}">
              ${icon('copy', 'icon-sm')} 复制地址
            </button>
          </div>

          ${
            budget.hasLimit
              ? `<div class="myvk-kv">
                  <div class="flex-1">
                    <div class="myvk-kv-label">终身金额额度（花完即停，不按周期清零）</div>
                    <div class="num">
                      ${budget.usedText ? `已用 <strong>${esc(budget.usedText)}</strong> / ` : ''}上限 <strong>${esc(budget.limitText)}</strong>
                      ${budget.remainingText ? ` · 剩余 <strong>${esc(budget.remainingText)}</strong>` : ''}
                    </div>
                  </div>
                  <span class="badge ${budget.exhausted ? 'err' : budget.nearLimit ? 'warn' : 'ok'}">
                    ${budget.exhausted ? '额度已耗尽' : budget.usedText ? `已用 ${budget.pct}%` : '已限额'}
                  </span>
                </div>`
              : ''
          }

          <div>
            <div class="myvk-kv-label">可用模型（路由: ${esc((k.allowed_routes || ['*']).join(', '))}）</div>
            <div class="code-list">
              ${visibleModels.map((m) => `<code>${esc(m)}</code>`).join('')}
              ${
                extraCount > 0
                  ? `<button type="button" class="btn btn-ghost btn-xs" data-myvk-action="toggleModels" data-key-id="${esc(k.key_id)}">+${extraCount} 更多</button>`
                  : isExpanded && models.length > 6
                  ? `<button type="button" class="btn btn-ghost btn-xs" data-myvk-action="toggleModels" data-key-id="${esc(k.key_id)}">收起</button>`
                  : ''
              }
            </div>
          </div>

          ${
            isActive
              ? `<div class="myvk-footer">
                  ${
                    k.has_token_vault
                      ? `<button type="button" class="btn btn-primary btn-xs" data-myvk-action="openWebChat" data-key-id="${esc(k.key_id)}">${icon('messageSquare', 'icon-sm')} AI 网页版</button>
                         <button type="button" class="btn btn-secondary btn-xs" data-myvk-action="openPlayground" data-key-id="${esc(k.key_id)}">${icon('terminal', 'icon-sm')} Playground</button>
                         <button type="button" class="btn btn-secondary btn-xs" data-myvk-action="copyCurl" data-key-id="${esc(k.key_id)}">${icon('copy', 'icon-sm')} cURL</button>
                         <button type="button" class="btn btn-ghost btn-xs" data-myvk-action="openWebChatNew" data-key-id="${esc(k.key_id)}" aria-label="新窗口打开网页版">${icon('externalLink', 'icon-sm')}</button>`
                      : ''
                  }
                  ${
                    k.can_rotate
                      ? `<button type="button" class="btn btn-ghost btn-xs" data-myvk-action="rotate" data-team-id="${esc(k.team_id)}" data-key-id="${esc(k.key_id)}">${icon('rotateCw', 'icon-sm')} 轮换</button>`
                      : ''
                  }
                </div>`
              : ''
          }
        </article>`;
      })
      .join('');
  }

  async function load(force = false) {
    if (!state.me) return;
    if (!force && state.myVKs.length > 0 && rootEl) {
      render();
      return;
    }
    const list = await dedupeRequest('myVKs', () => api('GET', '/api/v1/me/virtual-keys').catch(() => []));
    state.myVKs = list || [];
    notify('myVKs');
    render();
  }

  return { mount, render, load };
}
