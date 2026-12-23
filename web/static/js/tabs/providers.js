// Providers & Secrets Tab — presets, form CRUD & searchable provider table.

import { api } from '../core/api.js';
import { esc, splitFirstKey, splitModelInput } from '../core/format.js';
import { roleFlags, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';
import { createProviderProbeController } from './providers-probe.js';

const PRESETS = {
  deepseek: { id: 'deepseek', baseURL: 'https://api.deepseek.com', style: 'API_STYLE_OPENAI_CHAT_COMPLETIONS', models: 'deepseek-chat, deepseek-reasoner' },
  openai: { id: 'openai', baseURL: 'https://api.openai.com', style: 'API_STYLE_OPENAI_CHAT_COMPLETIONS', models: 'gpt-4o, gpt-4o-mini' },
  anthropic: { id: 'anthropic', baseURL: 'https://api.anthropic.com', style: 'API_STYLE_ANTHROPIC_MESSAGES', models: 'claude-3-7-sonnet-latest' },
  gemini: { id: 'gemini', baseURL: 'https://generativelanguage.googleapis.com', style: 'API_STYLE_GEMINI', models: 'gemini-2.5-flash, gemini-2.5-pro' },
  ollama: { id: 'ollama', baseURL: 'https://ollama.internal', style: 'API_STYLE_OLLAMA', models: 'llama3.2, qwen2.5' },
  custom: { id: 'custom', baseURL: '', style: 'API_STYLE_OPENAI_CHAT_COMPLETIONS', models: '' },
};

export function createProvidersTab({ onRefreshBootstrap }) {
  let rootEl = null;
  let probe = null;
  let editingLabel = '';
  let tableSearch = '';

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel" id="provFormPanel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('cpu')}<span>新增 / 更新模型提供方</span></h3>
            <p class="panel-subtitle">平台共享提供方由超管维护且对全团队隐藏明文；团队专属提供方仅本团队可用并完全隔离。</p>
          </div>
          <span id="provEditBanner" class="badge info hidden"></span>
        </div>

        <div class="preset-grid" role="group" aria-label="快捷预设">
          <button type="button" class="preset-pill active" data-preset="deepseek"><span class="preset-dot deepseek"></span>DeepSeek</button>
          <button type="button" class="preset-pill" data-preset="openai"><span class="preset-dot openai"></span>OpenAI</button>
          <button type="button" class="preset-pill" data-preset="anthropic"><span class="preset-dot anthropic"></span>Anthropic</button>
          <button type="button" class="preset-pill" data-preset="gemini"><span class="preset-dot gemini"></span>Google Gemini</button>
          <button type="button" class="preset-pill" data-preset="ollama"><span class="preset-dot ollama"></span>Ollama (自托管)</button>
          <button type="button" class="preset-pill" data-preset="custom"><span class="preset-dot custom"></span>自定义 OpenAI 兼容</button>
        </div>

        <div class="form-grid">
          <div class="form-item"><label for="provScope">归属作用域</label><select id="provScope"></select></div>
          <div class="form-item"><label for="provID">提供方标识 ID（小写无斜杠）</label><input id="provID" type="text" value="deepseek" placeholder="deepseek" /></div>
          <div class="form-item"><label for="provBaseURL">上游 Base URL</label><input id="provBaseURL" type="text" value="https://api.deepseek.com" placeholder="https://api.deepseek.com" /></div>
          <div class="form-item">
            <label for="provStyle">协议类型</label>
            <select id="provStyle">
              <option value="API_STYLE_OPENAI_CHAT_COMPLETIONS">OpenAI Chat Completions</option>
              <option value="API_STYLE_OPENAI_RESPONSES">OpenAI Responses API</option>
              <option value="API_STYLE_ANTHROPIC_MESSAGES">Anthropic Messages</option>
              <option value="API_STYLE_GEMINI">Google Gemini</option>
              <option value="API_STYLE_OLLAMA">Ollama (/api/chat)</option>
            </select>
          </div>
          <div class="form-item"><label for="provAPIKey">上游 API Key 明文（留空保留现有密钥）</label><input id="provAPIKey" type="password" placeholder="sk-... (AES-256-GCM 加密存储)" /></div>
          <div class="form-item"><label for="provExistingSecret">或绑定本作用域已有密钥</label><select id="provExistingSecret"><option value="">自动创建/使用默认密钥</option></select></div>
          <div class="form-item span-2"><label for="provModels">支持模型列表（逗号或换行分隔，支持自动拉取勾选）</label><input id="provModels" type="text" value="deepseek-chat, deepseek-reasoner" placeholder="deepseek-chat, deepseek-reasoner" /></div>
        </div>

        <details class="adv-probe">
          <summary>高级探测选项（自定义 Models URL / 指定探测模型 / TLS）</summary>
          <div class="form-grid">
            <div class="form-item"><label for="provModelsURL">自定义 Models URL（留空自动推导）</label><input id="provModelsURL" type="text" placeholder="如 https://proxy.example.com/api/v1/models" /></div>
            <div class="form-item"><label for="provDetectModel">单次探测模型（留空自动挑选）</label><input id="provDetectModel" type="text" placeholder="如 gpt-4o-mini / deepseek-chat" /></div>
            <div class="form-item">
              <span class="field-help">自签名证书环境选项</span>
              <label class="checkbox-label"><input type="checkbox" id="provInsecureTLS" /> 探测时跳过自签名 TLS 校验</label>
            </div>
          </div>
        </details>

        <div class="row mb-sm">
          <button id="btnFetchModels" class="btn btn-secondary btn-sm" type="button" data-prov-action="fetchModels">${icon('refresh', 'icon-sm')} 拉取模型列表</button>
          <button id="btnDetectAPIs" class="btn btn-secondary btn-sm" type="button" data-prov-action="detectAPIs">${icon('activity', 'icon-sm')} 探测协议可用性</button>
          <button id="btnDetectMatrix" class="btn btn-secondary btn-sm" type="button" data-prov-action="detectMatrix">${icon('layers', 'icon-sm')} 逐模型探测矩阵</button>
          <span class="muted">保存前即可无副作用拉取 <code>/models</code> 或发送最小推理请求验证真可用性</span>
        </div>

        <div id="provModelPicker" class="probe-box hidden">
          <div class="probe-head">
            <div class="row row-gap-sm"><strong>供应商可用模型</strong><span id="provModelStats"></span><span id="provRetrievalHint" class="text-accent"></span></div>
            <div class="row row-gap-sm">
              <button id="btnPickAllModels" class="btn btn-secondary btn-xs" type="button" data-prov-action="pickAll">全选</button>
              <button class="btn btn-secondary btn-xs" type="button" data-prov-action="pickNone">清空</button>
            </div>
          </div>
          <div id="provModelSearchWrap" class="hidden mb-sm"><label for="provModelSearch" class="sr-only">搜索模型</label><input id="provModelSearch" class="input-sm" type="search" placeholder="搜索模型 ID 或名称..." /></div>
          <div id="provModelChips" class="model-chips"></div>
          <div id="provModelMoreWrap" class="hidden mt-sm"><button id="btnShowMoreModels" class="btn btn-secondary btn-xs" type="button" data-prov-action="showMore">展开更多</button></div>
        </div>

        <div id="provDetectBox" class="probe-box hidden">
          <div class="probe-head">
            <strong>协议与模型真可用性探测结果</strong>
            <div class="row row-gap-sm">
              <button id="btnApplyDetect" class="btn btn-primary btn-xs hidden" type="button" data-prov-action="applyDetect">采纳探测结果</button>
              <button class="btn btn-secondary btn-xs" type="button" data-prov-action="closeDetect">收起</button>
            </div>
          </div>
          <div id="provDetectContent"></div>
        </div>

        <div class="row-between mt-md">
          <label class="checkbox-label"><input type="checkbox" id="provSetDefault" checked /> 设为全局默认兜底提供方</label>
          <div class="row row-gap-sm">
            <button class="btn btn-secondary" type="button" data-prov-action="reset">重置表单</button>
            <button id="btnSaveProvider" class="btn btn-primary" type="button" data-prov-action="save">保存并下发到数据面</button>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap"><h3 class="panel-title">${icon('layers')}<span>已配置模型提供方</span></h3></div>
          <div class="search-box">${icon('search', 'icon-sm')}<label for="provTableSearch" class="sr-only">搜索提供方</label><input id="provTableSearch" type="search" placeholder="搜索提供方、Base URL 或模型..." /></div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>提供方</th><th>归属</th><th>Base URL</th><th>模型目录</th><th>关联密钥（脱敏）</th><th>操作</th></tr></thead>
            <tbody id="tblProviders"></tbody>
          </table>
        </div>
      </div>
    `;

    probe = createProviderProbeController(el, { getDraft: buildDraft });
    el.addEventListener('click', handleClick);
    el.querySelector('#provScope').addEventListener('change', loadScopeSecrets);
    el.querySelector('#provModels').addEventListener('input', () => {
      if (probe.hasModels()) probe.renderChips();
    });
    el.querySelector('#provModelSearch').addEventListener('input', () => probe.renderChips());
    el.querySelector('#provTableSearch').addEventListener('input', (e) => {
      tableSearch = e.target.value.trim().toLowerCase();
      renderTable();
    });
  }

  function buildDraft() {
    return {
      scopeTeam: rootEl.querySelector('#provScope').value,
      draft: {
        id: rootEl.querySelector('#provID').value.trim(),
        provider_type: rootEl.querySelector('#provID').value.trim(),
        base_url: rootEl.querySelector('#provBaseURL').value.trim(),
        api_style: rootEl.querySelector('#provStyle').value,
        models_url: rootEl.querySelector('#provModelsURL').value.trim(),
        api_key: splitFirstKey(rootEl.querySelector('#provAPIKey').value),
        existing_secret_name: rootEl.querySelector('#provExistingSecret').value,
        insecure_tls: rootEl.querySelector('#provInsecureTLS').checked,
      },
      picked: splitModelInput(rootEl.querySelector('#provModels').value),
    };
  }

  function applyPreset(key) {
    const p = PRESETS[key] || PRESETS.custom;
    rootEl.querySelectorAll('[data-preset]').forEach((b) => b.classList.toggle('active', b.dataset.preset === key));
    rootEl.querySelector('#provID').value = p.id;
    rootEl.querySelector('#provBaseURL').value = p.baseURL;
    rootEl.querySelector('#provStyle').value = p.style;
    rootEl.querySelector('#provModels').value = p.models;
    editingLabel = '';
    updateEditBanner();
  }

  function updateEditBanner() {
    const banner = rootEl.querySelector('#provEditBanner');
    banner.textContent = editingLabel ? '正在编辑：' + editingLabel : '';
    banner.classList.toggle('hidden', !editingLabel);
  }

  async function loadScopeSecrets() {
    const scopeTeam = rootEl.querySelector('#provScope').value;
    const path = scopeTeam ? `/api/v1/teams/${encodeURIComponent(scopeTeam)}/secrets` : '/api/v1/secrets';
    const secs = await api('GET', path).catch(() => []);
    rootEl.querySelector('#provExistingSecret').innerHTML = ['<option value="">自动创建 / 使用默认密钥</option>']
      .concat(
        (secs || [])
          .filter((s) => s.purpose === 'PROVIDER_CREDENTIAL' && (s.owner_team_id || '') === scopeTeam)
          .map((s) => `<option value="${esc(s.name)}">绑定已有: ${esc(s.name)} (v${s.active_version})</option>`)
      )
      .join('');
  }

  async function saveProvider() {
    const btn = rootEl.querySelector('#btnSaveProvider');
    btn.disabled = true;
    try {
      const { scopeTeam, draft, picked } = buildDraft();
      const path = scopeTeam ? `/api/v1/teams/${encodeURIComponent(scopeTeam)}/providers` : '/api/v1/providers';
      const saved = await api('POST', path, {
        ...draft,
        api_key: rootEl.querySelector('#provAPIKey').value.trim(),
        models: picked,
        set_default: rootEl.querySelector('#provSetDefault').checked,
      });
      rootEl.querySelector('#provAPIKey').value = '';
      editingLabel = '';
      updateEditBanner();
      if (saved && saved.live_models && saved.live_models.length > 0) {
        probe.setLiveModels(saved.live_models, saved.retrieval_count || 0);
        showToast(`已保存并自动拉取到 ${saved.live_models.length} 个可用模型`);
      } else {
        showToast('模型提供方已保存并下发至数据面');
      }
      await onRefreshBootstrap();
      render();
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  async function handleClick(e) {
    const presetBtn = e.target.closest('[data-preset]');
    if (presetBtn) return applyPreset(presetBtn.dataset.preset);
    const chipBtn = e.target.closest('[data-model-chip]');
    if (chipBtn) return probe.toggleChip(chipBtn.dataset.modelChip);

    const actBtn = e.target.closest('[data-prov-action]');
    if (!actBtn) return;
    const act = actBtn.dataset.provAction;
    if (act === 'fetchModels') return probe.fetchModels();
    if (act === 'detectAPIs') return probe.detectAPIs(false);
    if (act === 'detectMatrix') return probe.detectAPIs(true);
    if (act === 'applyDetect') return probe.applyDetected();
    if (act === 'closeDetect') return rootEl.querySelector('#provDetectBox').classList.add('hidden');
    if (act === 'pickAll') return probe.pickAll();
    if (act === 'pickNone') return probe.pickNone();
    if (act === 'showMore') return probe.showMore();
    if (act === 'save') return saveProvider();
    if (act === 'reset') {
      rootEl.querySelector('#provAPIKey').value = '';
      rootEl.querySelector('#provExistingSecret').value = '';
      rootEl.querySelector('#provModelsURL').value = '';
      rootEl.querySelector('#provDetectModel').value = '';
      rootEl.querySelector('#provInsecureTLS').checked = false;
      probe.reset();
      return applyPreset('deepseek');
    }
    if (act === 'editRow') {
      const pv = state.providers.find((x) => x.pool_name === actBtn.dataset.pool);
      if (!pv) return;
      rootEl.querySelector('#provScope').value = pv.owner_team_id || '';
      await loadScopeSecrets();
      rootEl.querySelector('#provID').value = pv.id;
      rootEl.querySelector('#provBaseURL').value = pv.base_url;
      rootEl.querySelector('#provStyle').value = pv.api_style || 'API_STYLE_OPENAI_CHAT_COMPLETIONS';
      rootEl.querySelector('#provModels').value = (pv.models || []).join(', ');
      rootEl.querySelector('#provExistingSecret').value = pv.secret_name || '';
      rootEl.querySelector('#provAPIKey').value = '';
      rootEl.querySelector('#provSetDefault').checked = !!pv.is_default;
      rootEl.querySelector('#provDetectBox').classList.add('hidden');
      editingLabel = pv.id + (pv.owner_team_id ? ` (${pv.owner_team_id})` : ' (平台共享)');
      updateEditBanner();
      probe.setLiveModels(pv.live_models || [], pv.retrieval_count || 0);
      rootEl.querySelector('#provFormPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
      showToast('已加载 ' + pv.id + ' 至表单');
    } else if (act === 'refreshRow') {
      const { id, team = '' } = actBtn.dataset;
      actBtn.disabled = true;
      try {
        const path = team ? `/api/v1/teams/${encodeURIComponent(team)}/providers/${encodeURIComponent(id)}/refresh` : `/api/v1/providers/${encodeURIComponent(id)}/refresh`;
        const res = await api('POST', path, {});
        showToast(`${id} 已刷新：共 ${(res?.models || []).length} 个在线模型`);
        await onRefreshBootstrap();
        render();
      } catch (err) {
        showToast('刷新失败：' + err.message, 'err');
      } finally {
        actBtn.disabled = false;
      }
    } else if (act === 'deleteRow') {
      const { id, team = '' } = actBtn.dataset;
      const ok = await confirmModal({
        title: `删除模型提供方 ${id}`,
        message: '仅当无残余引用时会自动清理对应集群与加密密钥。确认删除吗？',
        confirmText: '确认删除',
        danger: true,
      });
      if (!ok) return;
      try {
        const path = team ? `/api/v1/teams/${encodeURIComponent(team)}/providers/${encodeURIComponent(id)}` : `/api/v1/providers/${encodeURIComponent(id)}`;
        await api('DELETE', path);
        showToast('已删除提供方 ' + id);
        await onRefreshBootstrap();
        render();
      } catch (err) {
        showToast(err.message, 'err');
      }
    }
  }

  function renderTable() {
    if (!rootEl) return;
    const list = state.providers.filter((pv) => {
      if (!tableSearch) return true;
      return (
        String(pv.id || '').toLowerCase().includes(tableSearch) ||
        String(pv.base_url || '').toLowerCase().includes(tableSearch) ||
        (pv.models || []).some((m) => m.toLowerCase().includes(tableSearch))
      );
    });
    rootEl.querySelector('#tblProviders').innerHTML =
      list
        .map((pv) => {
          const scopeBadge = pv.scope === 'TEAM' ? `<span class="badge info">团队: ${esc(pv.owner_team_id)}</span>` : '<span class="badge warn">平台共享</span>';
          const defBadge = pv.is_default ? '<span class="badge ok">默认</span>' : '';
          const mods = (pv.models || []).length
            ? `<div class="code-list">${pv.models.slice(0, 5).map((m) => `<code>${esc(m)}</code>`).join('')}${pv.models.length > 5 ? `<span class="badge neutral">+${pv.models.length - 5}</span>` : ''}</div>`
            : '<span class="muted">-</span>';
          const liveBadge = pv.live_models?.length
            ? `<div class="mt-sm"><span class="badge ok">在线目录 ${pv.live_models.length} 个</span></div>`
            : pv.models_fetch_error
            ? `<div class="mt-sm"><span class="badge err" title="${esc(pv.models_fetch_error)}">自动拉取失败</span></div>`
            : '';
          const secInfo = `<code>${esc(pv.secret_name)}</code> <span class="muted">v${pv.secret_version} (${esc((pv.secret_sha256 || '').slice(0, 8))}…)</span>`;
          const actions = pv.can_edit
            ? `<div class="cell-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-prov-action="refreshRow" data-id="${esc(pv.id)}" data-team="${esc(pv.owner_team_id || '')}">${icon('refresh', 'icon-sm')} 刷新</button>
                <button type="button" class="btn btn-secondary btn-xs" data-prov-action="editRow" data-pool="${esc(pv.pool_name)}">${icon('edit', 'icon-sm')} 编辑</button>
                <button type="button" class="btn btn-danger btn-xs" data-prov-action="deleteRow" data-id="${esc(pv.id)}" data-team="${esc(pv.owner_team_id || '')}">${icon('trash', 'icon-sm')}</button>
              </div>`
            : '<span class="muted">只读（超管托管）</span>';
          return `<tr><td><strong>${esc(pv.id)}</strong> ${defBadge}</td><td>${scopeBadge}</td><td><code>${esc(pv.base_url)}</code></td><td>${mods}${liveBadge}</td><td>${secInfo}</td><td>${actions}</td></tr>`;
        })
        .join('') || '<tr><td colspan="6"><div class="empty-state"><div class="empty-state-title">暂无匹配的模型提供方</div></div></td></tr>';
  }

  function render() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();
    const adminTeams = state.teams.filter((t) => f.isAdmin || ['ROLE_OWNER', 'ROLE_ADMIN'].includes((state.me.team_roles || {})[t.team_id]));
    const scopeEl = rootEl.querySelector('#provScope');
    const prev = scopeEl.value;
    scopeEl.innerHTML =
      (f.isAdmin ? '<option value="">平台共享 (超管，全团队可用)</option>' : '') +
      adminTeams.map((t) => `<option value="${esc(t.team_id)}">团队专属: ${esc(t.team_id)} (仅本团队可用)</option>`).join('');
    if (prev && Array.from(scopeEl.options).some((o) => o.value === prev)) scopeEl.value = prev;
    renderTable();
  }

  return {
    mount,
    render,
    async load() {
      render();
      if (roleFlags().canManageMembers) await loadScopeSecrets();
    },
  };
}
