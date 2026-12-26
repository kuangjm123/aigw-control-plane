// Intelligent Routing Groups Tab — L1 Strategies, L2 Group/Rules/Templates/Draft,
// L3 Runtime Parameters (Affinity/Sink/Patience/FirstToken/Caps/Classifier/Review),
// and L4 Observability (Dry-Run Preview, Live Trace SSE, 7-day Replay, Git History).

import { api } from '../core/api.js';
import { esc } from '../core/format.js';
import { roleFlags, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';
import { createRoutingObservabilityController } from './routing-observability.js';

export function createRoutingTab() {
  let rootEl = null;
  let obsCtrl = null;
  let groups = [];
  let strategies = [];
  let templates = [];
  let selectedGroup = null;
  let subTab = 'groups';

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel panel-accent">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('gitBranch')}<span>智能路由组引擎（15 种策略 · 规则分流 · 缓存亲和 · 容错闭环）</span></h3>
            <p class="panel-subtitle">客户端请求 <code>model: "group/&lt;id&gt;"</code> 或自定义别名即可接入多策略编排、Pause/Turn 规则、429 沉底、首字超时切换与强模型复核。</p>
          </div>
          <div class="segmented" role="tablist" aria-label="路由视图切换">
            <button type="button" class="active" data-rg-sub="groups">编排与列表</button>
            <button type="button" data-rg-sub="dryrun">实时去向预览</button>
            <button type="button" data-rg-sub="traces">Live Trace</button>
            <button type="button" data-rg-sub="replay">历史回放</button>
            <button type="button" data-rg-sub="history">版本历史</button>
          </div>
        </div>
      </div>

      <!-- Sub-view 1: Groups List + Templates + NL Draft + Full Editor -->
      <div id="rgSub-groups">
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <h3 class="panel-title">${icon('sparkles')}<span>快捷模板与自然语言生成草稿</span></h3>
              <p class="panel-subtitle">一键套用生产级路由模板，或直接描述路由意图（如「省钱优先，夜间错峰，含图片走多模态并开启复核」）。</p>
            </div>
          </div>
          <div id="rgTemplatePills" class="rg-template-grid"></div>
          <div class="rg-draft-row">
            <input id="rgDraftPrompt" type="text" placeholder="用自然语言描述路由需求，例如：最便宜优先，夜间 00:30-08:30 优先 DeepSeek，长上下文切 Claude，开启复核..." />
            <button type="button" class="btn btn-secondary" data-rg-action="generateDraft">${icon('zap', 'icon-sm')} 智能生成草稿</button>
          </div>
          <div id="rgDraftNotes" class="callout info mt-md hidden"></div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <h3 class="panel-title">${icon('edit')}<span>新建 / 编辑智能路由组</span></h3>
            </div>
            <div class="row row-gap-sm">
              <span id="rgEditBadge" class="badge info hidden"></span>
              <button type="button" class="btn btn-secondary btn-sm" data-rg-action="resetForm">新建清空</button>
              <button type="button" class="btn btn-secondary btn-sm" data-rg-action="previewDraft">${icon('play', 'icon-sm')} 预览当前草稿去向</button>
              <button type="button" class="btn btn-primary btn-sm" data-rg-action="saveGroup">保存并经 xDS 下发</button>
            </div>
          </div>

          <div class="rg-section-label">基础标识与归属</div>
          <div class="rg-form-grid">
            <div class="form-item">
              <label for="rgScope">归属作用域</label>
              <select id="rgScope"></select>
            </div>
            <div class="form-item">
              <label for="rgID">路由组 ID（字母 / 数字 / - / _）</label>
              <input id="rgID" type="text" placeholder="coding-smart" />
            </div>
            <div class="form-item">
              <label for="rgName">显示名称</label>
              <input id="rgName" type="text" placeholder="智能编码池" />
            </div>
            <div class="form-item">
              <label for="rgListedAs">暴露模型名（默认 <code>group/&lt;id&gt;</code>）</label>
              <input id="rgListedAs" type="text" placeholder="group/coding-smart" />
            </div>
          </div>

          <div class="rg-section-label">调度策略与容错</div>
          <div class="rg-form-grid">
            <div class="form-item">
              <label for="rgRouting">路由策略（15 种）</label>
              <select id="rgRouting"></select>
            </div>
            <div class="form-item">
              <label for="rgAffinity">会话亲和模式（Prompt Cache 保护）</label>
              <select id="rgAffinity">
                <option value="">Auto（默认：Turn 内保持 + 热缓存跨 Turn）</option>
                <option value="session">Session（整会话锁定）</option>
                <option value="turn">Turn（仅单 Turn 工具循环内保持）</option>
                <option value="off">Off（每次独立选路）</option>
                <option value="strict">Strict（严格锁定原席位）</option>
              </select>
            </div>
            <div class="form-item">
              <label for="rgPatience">全失败耐心重试预算（Patience 秒，0~240）</label>
              <input id="rgPatience" type="number" min="0" max="240" value="60" />
            </div>
            <div class="form-item">
              <label for="rgFirstToken">流式首字超时切换（FirstToken 秒，0=关闭）</label>
              <input id="rgFirstToken" type="number" min="0" max="300" value="0" />
            </div>
          </div>

          <div class="rg-section-label">成员编排</div>
          <div class="rg-form-grid">
            <div class="form-item span-full">
              <label for="rgMembers">静态成员列表（每行一个：<code>provider/model[:effort]</code> 或嵌套 <code>group/&lt;id&gt;</code>）</label>
              <textarea id="rgMembers" rows="4" placeholder="deepseek/deepseek-chat&#10;openai/gpt-4o&#10;anthropic/claude-sonnet-4-5:high"></textarea>
            </div>
            <div class="form-item">
              <label for="rgMatch">动态匹配模式（逗号分隔，支持通配或 <code>re:</code> 正则）</label>
              <input id="rgMatch" type="text" placeholder="openai/gpt-*, re:^anthropic/claude-" />
            </div>
            <div class="form-item">
              <label for="rgFirst">临时置顶（<code>provider/cred</code> 或 <code>member:ref</code>）</label>
              <input id="rgFirst" type="text" placeholder="留空不置顶" />
            </div>
          </div>

          <div class="rg-toggle-bar">
            <label class="checkbox-label"><input type="checkbox" id="rgSink" checked /> 启用 429 限流沉底 (Sink)</label>
            <label class="checkbox-label"><input type="checkbox" id="rgWaitFull" /> 满载排队不溢出 (WaitFull)</label>
            <label class="checkbox-label"><input type="checkbox" id="rgUnlists" /> 隐藏底层成员 (/v1/models Unlists)</label>
            <label class="checkbox-label"><input type="checkbox" id="rgNoReroute" /> Strict 席位移除时禁止重路由</label>
          </div>

          <details class="adv-probe">
            <summary>高级编排：权重 / 并发上限 Caps / Pause 与 Turn 规则 / 意图分类器 / Advisor 终答复核 / 能力覆写</summary>
            <div class="rg-form-grid mt-md">
              <div class="form-item"><label for="rgClassifier">意图分类器 (Classifier)</label><input id="rgClassifier" type="text" placeholder="如 openai/gpt-4o-mini" /></div>
              <div class="form-item"><label for="rgClassifierMore">备用分类器降级链（逗号分隔）</label><input id="rgClassifierMore" type="text" placeholder="deepseek/deepseek-chat" /></div>
              <div class="form-item"><label for="rgReview">强模型终答复核（Advisor Review 成员）</label><input id="rgReview" type="text" placeholder="如 anthropic/claude-opus-4-6" /></div>
              <div class="form-item"><label for="rgIntentSure">分类置信度阈值（IntentSure，默认 0.4）</label><input id="rgIntentSure" type="number" step="0.05" min="0" max="1" value="0.4" /></div>
              <div class="form-item"><label for="rgFormer">兼容旧别名 Former（逗号分隔）</label><input id="rgFormer" type="text" placeholder="old-group-name" /></div>
              <div class="form-item"><label for="rgKeys">允许访问的 VirtualKey 白名单（空=不限）</label><input id="rgKeys" type="text" placeholder="vk_xxx, vk_yyy" /></div>
              <div class="form-item"><label for="rgContext">对外宣告上下文窗口 (Context)</label><input id="rgContext" type="number" min="0" placeholder="200000" /></div>
              <div class="form-item"><label for="rgOutput">对外宣告最大输出 (Output)</label><input id="rgOutput" type="number" min="0" placeholder="16384" /></div>
              <div class="form-item">
                <label for="rgWeightsJSON">成员权重 Weights JSON（支持 0.1 小数）</label>
                <textarea id="rgWeightsJSON" rows="3" placeholder='{"openai/gpt-4o": 2.0, "deepseek/deepseek-chat": 1.0}'></textarea>
              </div>
              <div class="form-item">
                <label for="rgCapsJSON">成员并发上限 Caps JSON</label>
                <textarea id="rgCapsJSON" rows="3" placeholder='{"openai/gpt-4o": 10}'></textarea>
              </div>
              <div class="form-item span-full">
                <label for="rgRulesJSON">Pause 与 Turn 路由规则 Rules JSON（支持时段 Window、目录、Agent、Token 长度、图片、意图与 Step-Up/Step-Down）</label>
                <textarea id="rgRulesJSON" rows="6" placeholder='[]'></textarea>
              </div>
              <div class="form-item span-full"><label for="rgSummary">本次变更说明（写入 Git 版本历史）</label><input id="rgSummary" type="text" placeholder="可选，如：调整夜间错峰规则" /></div>
            </div>
          </details>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap"><h3 class="panel-title">${icon('layers')}<span>已配置智能路由组</span></h3></div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>ID / 暴露模型名</th><th>归属</th><th>策略</th><th>亲和 / 容错</th><th>成员数 / 规则数</th><th>状态</th><th>操作</th></tr></thead>
              <tbody id="tblRouteGroups"></tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- Sub-view 2: Dry-Run Real-Time Preview -->
      <div id="rgSub-dryrun" class="panel hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('play')}<span>Dry-Run 实时去向预览（routes.Peek 零副作用）</span></h3>
            <p class="panel-subtitle">不修改轮询/加权/耗尽计数器，模拟下一条请求的精确候选顺位、7 桶分层、Pause 规则、峰谷 2× 降权与实时单价。</p>
          </div>
          <button type="button" class="btn btn-primary btn-sm" data-rg-obs="dryrun">立即推演顺位</button>
        </div>
        <div class="rg-form-grid">
          <div class="form-item"><label for="dryTokens">模拟 Prompt Tokens</label><input id="dryTokens" type="number" value="4000" /></div>
          <div class="form-item"><label for="dryOccurredAt">模拟时间 RFC3339（留空用当前时刻）</label><input id="dryOccurredAt" type="text" placeholder="如 2026-12-22T02:00:00Z (DeepSeek高峰)" /></div>
          <div class="form-item"><label for="dryAgent">模拟 Agent / User-Agent</label><input id="dryAgent" type="text" placeholder="claude-code" /></div>
          <div class="form-item"><label for="dryFolder">模拟工作目录 Folder</label><input id="dryFolder" type="text" placeholder="/workspace/app" /></div>
          <div class="form-item span-full"><label for="dryUserText">模拟用户输入关键词</label><input id="dryUserText" type="text" placeholder="用于验证 words 规则匹配" /></div>
        </div>
        <div class="rg-toggle-bar">
          <label class="checkbox-label"><input type="checkbox" id="dryHasImage" /> 含图片 (HasImage)</label>
          <label class="checkbox-label"><input type="checkbox" id="dryHasTools" /> 含工具定义 (HasTools)</label>
          <label class="checkbox-label"><input type="checkbox" id="dryCompact" /> 上下文压缩请求 (Compact)</label>
        </div>
        <div id="rgDryRunOut"></div>
      </div>

      <!-- Sub-view 3: Live Trace SSE -->
      <div id="rgSub-traces" class="panel hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('activity')}<span>白盒路由决策 Live Trace（SSE 实时流 · 环形保留 60 条）</span></h3>
            <p class="panel-subtitle">展示每次请求的规则/意图命中、缓存亲和状态、候选尝试链与故障分类，零事后推算。</p>
          </div>
          <div class="rg-toolbar">
            <span id="traceStreamBadge" class="badge neutral">未连接</span>
            <input id="traceGroupFilter" class="input-inline" type="text" placeholder="按 Group ID 筛选..." />
            <button type="button" class="btn btn-primary btn-sm" data-rg-obs="startTrace">连接实时流</button>
            <button type="button" class="btn btn-secondary btn-sm" data-rg-obs="stopTrace">暂停</button>
            <button type="button" class="btn btn-secondary btn-sm" data-rg-obs="clearTrace">清空</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Seq</th><th>时间</th><th>路由组 / 策略</th><th>最终命中</th><th>规则 / 变轨</th><th>亲和</th><th>尝试链 (Tries)</th><th>状态</th></tr></thead>
            <tbody id="tblLiveTraces"></tbody>
          </table>
        </div>
      </div>

      <!-- Sub-view 4: Historical Replay -->
      <div id="rgSub-replay" class="panel hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('rotateCw')}<span>历史请求回放（近 7 天最多 300 条真实 Trace）</span></h3>
            <p class="panel-subtitle">基于真实历史流量模拟当前草稿的分流变化，并标注依赖未保存正文/分类器的 Unsure 条目。</p>
          </div>
          <div class="rg-toolbar">
            <input id="replayGroupID" class="input-inline" type="text" placeholder="Group ID" />
            <input id="replayDays" class="input-inline rg-days-input" type="number" min="1" max="7" value="7" title="回放天数 (1~7)" />
            <button type="button" class="btn btn-primary btn-sm" data-rg-obs="replay">开始回放对比</button>
          </div>
        </div>
        <div id="rgReplayOut"></div>
      </div>

      <!-- Sub-view 5: Git-Style Version History -->
      <div id="rgSub-history" class="panel hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('fileCode')}<span>Git 式配置版本历史（每组保留 50 个不可变快照 · 字段级 Diff · 原子回滚）</span></h3>
          </div>
          <div class="rg-toolbar">
            <input id="histGroupID" class="input-inline" type="text" placeholder="Group ID" />
            <button type="button" class="btn btn-secondary btn-sm" data-rg-obs="loadHistory">刷新历史</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>版本</th><th>提交时间</th><th>操作者</th><th>变更说明</th><th>操作</th></tr></thead>
            <tbody id="tblGroupHistory"></tbody>
          </table>
        </div>
        <div id="rgHistoryDiff" class="mt-md"></div>
      </div>
    `;

    obsCtrl = createRoutingObservabilityController(el, {
      getCurrentDraft: readFormDraft,
      getSelectedGroup: () => selectedGroup,
      onReloadGroups: loadGroups,
    });

    el.addEventListener('click', handleClick);
  }

  function switchSubTab(next) {
    subTab = next;
    rootEl.querySelectorAll('[data-rg-sub]').forEach((b) => b.classList.toggle('active', b.dataset.rgSub === next));
    ['groups', 'dryrun', 'traces', 'replay', 'history'].forEach((id) => {
      rootEl.querySelector('#rgSub-' + id).classList.toggle('hidden', id !== next);
    });
    if (next === 'traces') {
      obsCtrl.loadInitialTraces().then(() => obsCtrl.startTraceStream());
    } else {
      obsCtrl.stopTraceStream();
    }
    if (next === 'dryrun') obsCtrl.runDryRun();
    if (next === 'history') obsCtrl.loadHistory();
  }

  function renderScopeSelect() {
    const f = roleFlags();
    const opts = [];
    if (f.isAdmin) opts.push('<option value="">平台共享（全团队可见）</option>');
    (state.teams || []).forEach((t) => {
      if (f.isAdmin || (state.me?.team_roles && ['ROLE_OWNER', 'ROLE_ADMIN'].includes(state.me.team_roles[t.team_id]))) {
        opts.push(`<option value="${esc(t.team_id)}">团队专属: ${esc(t.team_id)} (${esc(t.display_name || '')})</option>`);
      }
    });
    const sel = rootEl.querySelector('#rgScope');
    if (sel) sel.innerHTML = opts.join('') || '<option value="">平台共享</option>';
  }

  function renderStrategies() {
    const sel = rootEl.querySelector('#rgRouting');
    if (!sel) return;
    sel.innerHTML = (strategies || [])
      .map((s) => `<option value="${esc(s.name)}">${esc(s.label || s.name)} (${esc(s.name)})</option>`)
      .join('');
    if (!sel.value) sel.value = 'smart';
  }

  function renderTemplates() {
    const wrap = rootEl.querySelector('#rgTemplatePills');
    if (!wrap) return;
    wrap.innerHTML = (templates || [])
      .map((t) => `<button type="button" class="preset-pill" data-rg-template="${esc(t.id)}" title="${esc(t.description)}">${esc(t.title)}</button>`)
      .join('');
  }

  function fillForm(g) {
    if (!g) return;
    selectedGroup = g;
    rootEl.querySelector('#rgScope').value = g.team_id || '';
    rootEl.querySelector('#rgID').value = g.id || '';
    rootEl.querySelector('#rgName').value = g.name || '';
    rootEl.querySelector('#rgListedAs').value = g.listed_as || '';
    rootEl.querySelector('#rgRouting').value = g.routing || 'smart';
    rootEl.querySelector('#rgAffinity').value = g.affinity || '';
    rootEl.querySelector('#rgPatience').value = g.patience !== undefined && g.patience !== null ? g.patience : 60;
    rootEl.querySelector('#rgFirstToken').value = g.first_token || 0;
    rootEl.querySelector('#rgMembers').value = (g.members || []).join('\n');
    rootEl.querySelector('#rgMatch').value = (g.match || []).join(', ');
    rootEl.querySelector('#rgFirst').value = g.first || '';
    rootEl.querySelector('#rgSink').checked = !g.no_sink;
    rootEl.querySelector('#rgWaitFull').checked = !!g.wait_full;
    rootEl.querySelector('#rgUnlists').checked = !!g.unlists;
    rootEl.querySelector('#rgNoReroute').checked = !!g.no_reroute;
    rootEl.querySelector('#rgClassifier').value = g.classifier || '';
    rootEl.querySelector('#rgClassifierMore').value = (g.classifier_more || []).join(', ');
    rootEl.querySelector('#rgReview').value = g.review || '';
    rootEl.querySelector('#rgIntentSure').value = g.intent_sure || 0.4;
    rootEl.querySelector('#rgFormer').value = (g.former || []).join(', ');
    rootEl.querySelector('#rgKeys').value = (g.keys || []).join(', ');
    rootEl.querySelector('#rgContext').value = g.context || '';
    rootEl.querySelector('#rgOutput').value = g.output || '';
    rootEl.querySelector('#rgWeightsJSON').value = g.weights ? JSON.stringify(g.weights, null, 2) : '';
    rootEl.querySelector('#rgCapsJSON').value = g.caps ? JSON.stringify(g.caps, null, 2) : '';
    rootEl.querySelector('#rgRulesJSON').value = g.rules && g.rules.length ? JSON.stringify(g.rules, null, 2) : '[]';
    rootEl.querySelector('#rgSummary').value = '';
    rootEl.querySelector('#replayGroupID').value = g.id || '';
    rootEl.querySelector('#histGroupID').value = g.id || '';

    const badge = rootEl.querySelector('#rgEditBadge');
    badge.textContent = g.id ? `编辑中: ${g.id} (v${g.version || 0})` : '';
    badge.classList.toggle('hidden', !g.id);
  }

  function resetForm() {
    selectedGroup = null;
    fillForm({
      id: '',
      team_id: rootEl.querySelector('#rgScope').value || '',
      routing: 'smart',
      affinity: '',
      patience: 60,
      first_token: 0,
      sink: true,
      members: [],
      rules: [],
    });
    rootEl.querySelector('#rgEditBadge').classList.add('hidden');
  }

  function splitCSV(v) {
    return String(v || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function parseOptionalJSON(raw, fallback) {
    const s = String(raw || '').trim();
    if (!s) return fallback;
    return JSON.parse(s);
  }

  function readFormDraft() {
    const sinkChecked = rootEl.querySelector('#rgSink').checked;
    const patienceVal = Number(rootEl.querySelector('#rgPatience').value);
    const members = rootEl
      .querySelector('#rgMembers')
      .value.split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    return {
      id: rootEl.querySelector('#rgID').value.trim(),
      team_id: rootEl.querySelector('#rgScope').value.trim(),
      name: rootEl.querySelector('#rgName').value.trim(),
      listed_as: rootEl.querySelector('#rgListedAs').value.trim(),
      routing: rootEl.querySelector('#rgRouting').value || 'smart',
      affinity: rootEl.querySelector('#rgAffinity').value || '',
      patience: Number.isFinite(patienceVal) ? patienceVal : 60,
      first_token: Number(rootEl.querySelector('#rgFirstToken').value || 0),
      members,
      match: splitCSV(rootEl.querySelector('#rgMatch').value),
      first: rootEl.querySelector('#rgFirst').value.trim(),
      sink: sinkChecked,
      no_sink: !sinkChecked,
      wait_full: rootEl.querySelector('#rgWaitFull').checked,
      unlists: rootEl.querySelector('#rgUnlists').checked,
      no_reroute: rootEl.querySelector('#rgNoReroute').checked,
      classifier: rootEl.querySelector('#rgClassifier').value.trim(),
      classifier_more: splitCSV(rootEl.querySelector('#rgClassifierMore').value),
      review: rootEl.querySelector('#rgReview').value.trim(),
      intent_sure: Number(rootEl.querySelector('#rgIntentSure').value || 0.4),
      former: splitCSV(rootEl.querySelector('#rgFormer').value),
      keys: splitCSV(rootEl.querySelector('#rgKeys').value),
      context: Number(rootEl.querySelector('#rgContext').value || 0),
      output: Number(rootEl.querySelector('#rgOutput').value || 0),
      weights: parseOptionalJSON(rootEl.querySelector('#rgWeightsJSON').value, undefined),
      caps: parseOptionalJSON(rootEl.querySelector('#rgCapsJSON').value, undefined),
      rules: parseOptionalJSON(rootEl.querySelector('#rgRulesJSON').value, []),
      summary: rootEl.querySelector('#rgSummary').value.trim(),
    };
  }

  function renderTable() {
    const tbody = rootEl.querySelector('#tblRouteGroups');
    if (!tbody) return;
    tbody.innerHTML =
      groups
        .map((g) => {
          const exposed = g.listed_as || 'group/' + g.id;
          const scopeBadge = g.team_id
            ? `<span class="badge info">团队: ${esc(g.team_id)}</span>`
            : '<span class="badge neutral">平台共享</span>';
          const haTags = [];
          haTags.push(`<span class="badge neutral">亲和:${esc(g.affinity || 'auto')}</span>`);
          if (!g.no_sink) haTags.push('<span class="badge info">Sink</span>');
          if (g.first_token > 0) haTags.push(`<span class="badge warn">TTFT ${g.first_token}s</span>`);
          if (g.review) haTags.push('<span class="badge ok">Review</span>');

          return `<tr>
            <td>
              <strong>${esc(g.id)}</strong> ${g.name ? `<span class="muted">(${esc(g.name)})</span>` : ''}
              <div><code>${esc(exposed)}</code></div>
            </td>
            <td>${scopeBadge}</td>
            <td><span class="badge info">${esc(g.routing || 'smart')}</span></td>
            <td><div class="cell-actions">${haTags.join('')}</div></td>
            <td class="num">${(g.members || []).length} 成员 / ${(g.rules || []).length} 规则</td>
            <td>${g.disabled ? '<span class="badge err">已停用</span>' : '<span class="badge ok">已启用</span>'} <span class="muted">v${g.version || 1}</span></td>
            <td>
              <div class="cell-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-rg-row="edit" data-id="${esc(g.id)}" data-team="${esc(g.team_id || '')}">编辑</button>
                <button type="button" class="btn btn-secondary btn-xs" data-rg-row="preview" data-id="${esc(g.id)}" data-team="${esc(g.team_id || '')}">预览</button>
                <button type="button" class="btn btn-secondary btn-xs" data-rg-row="history" data-id="${esc(g.id)}" data-team="${esc(g.team_id || '')}">历史</button>
                <button type="button" class="btn btn-secondary btn-xs" data-rg-row="toggle" data-id="${esc(g.id)}" data-team="${esc(g.team_id || '')}">${g.disabled ? '启用' : '停用'}</button>
                <button type="button" class="btn btn-danger btn-xs" data-rg-row="delete" data-id="${esc(g.id)}" data-team="${esc(g.team_id || '')}">删除</button>
              </div>
            </td>
          </tr>`;
        })
        .join('') ||
      '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">暂无智能路由组</div><p class="muted">点击上方模板或自然语言生成草稿，即可快速创建并经 xDS 热下发。</p></div></td></tr>';
  }

  async function saveGroup() {
    try {
      const draft = readFormDraft();
      if (!draft.id) {
        showToast('请填写路由组 ID', 'err');
        return;
      }
      const path = draft.team_id
        ? `/api/v1/teams/${encodeURIComponent(draft.team_id)}/route-groups/${encodeURIComponent(draft.id)}`
        : `/api/v1/route-groups/${encodeURIComponent(draft.id)}`;
      const saved = await api('PUT', path, draft);
      showToast(`路由组 ${saved.id} (v${saved.version}) 已保存并热下发至数据面`);
      await loadGroups();
      fillForm(saved);
    } catch (err) {
      showToast('保存失败：' + err.message, 'err');
    }
  }

  async function handleClick(e) {
    const subBtn = e.target.closest('[data-rg-sub]');
    if (subBtn) return switchSubTab(subBtn.dataset.rgSub);

    const tmplBtn = e.target.closest('[data-rg-template]');
    if (tmplBtn) {
      const tmpl = templates.find((t) => t.id === tmplBtn.dataset.rgTemplate);
      if (tmpl) {
        fillForm({ ...tmpl.group, team_id: rootEl.querySelector('#rgScope').value || '' });
        showToast(`已套用模板「${tmpl.title}」，可微调后保存`);
      }
      return;
    }

    const actBtn = e.target.closest('[data-rg-action]');
    if (actBtn) {
      const act = actBtn.dataset.rgAction;
      if (act === 'resetForm') return resetForm();
      if (act === 'saveGroup') return saveGroup();
      if (act === 'previewDraft') return switchSubTab('dryrun');
      if (act === 'generateDraft') {
        const prompt = rootEl.querySelector('#rgDraftPrompt').value.trim();
        if (!prompt) return showToast('请先输入自然语言描述', 'err');
        try {
          const res = await api('POST', '/api/v1/route-groups/draft', {
            prompt,
            team_id: rootEl.querySelector('#rgScope').value || '',
          });
          fillForm(res.group);
          const noteEl = rootEl.querySelector('#rgDraftNotes');
          noteEl.innerHTML = '<strong>智能生成说明：</strong>' + (res.explanation || []).map(esc).join('；');
          noteEl.classList.remove('hidden');
          showToast('已生成路由组草稿，请确认或直接预览');
        } catch (err) {
          showToast('生成失败：' + err.message, 'err');
        }
      }
      return;
    }

    const rowBtn = e.target.closest('[data-rg-row]');
    if (rowBtn) {
      const id = rowBtn.dataset.id;
      const teamID = rowBtn.dataset.team || '';
      const g = groups.find((x) => x.id === id && (x.team_id || '') === teamID);
      if (!g) return;
      const act = rowBtn.dataset.rgRow;
      if (act === 'edit') {
        fillForm(g);
        return;
      }
      if (act === 'preview') {
        fillForm(g);
        return switchSubTab('dryrun');
      }
      if (act === 'history') {
        fillForm(g);
        return switchSubTab('history');
      }
      if (act === 'toggle') {
        const basePath = teamID
          ? `/api/v1/teams/${encodeURIComponent(teamID)}/route-groups/${encodeURIComponent(id)}/quick`
          : `/api/v1/route-groups/${encodeURIComponent(id)}/quick`;
        try {
          await api('POST', basePath, { disabled: !g.disabled });
          showToast(g.disabled ? `已启用路由组 ${id}` : `已停用路由组 ${id}`);
          await loadGroups();
        } catch (err) {
          showToast(err.message, 'err');
        }
        return;
      }
      if (act === 'delete') {
        const ok = await confirmModal({
          title: `删除路由组 ${id}`,
          message: '删除后该路由组将从数据面移除，使用该路由组模型名的请求将无法匹配，确认删除吗？',
          confirmText: '确认删除',
          danger: true,
        });
        if (!ok) return;
        const path = teamID
          ? `/api/v1/teams/${encodeURIComponent(teamID)}/route-groups/${encodeURIComponent(id)}`
          : `/api/v1/route-groups/${encodeURIComponent(id)}`;
        try {
          await api('DELETE', path);
          showToast(`已删除路由组 ${id}`);
          await loadGroups();
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
      return;
    }

    const obsBtn = e.target.closest('[data-rg-obs]');
    if (obsBtn) {
      const act = obsBtn.dataset.rgObs;
      if (act === 'dryrun') return obsCtrl.runDryRun();
      if (act === 'startTrace') return obsCtrl.startTraceStream();
      if (act === 'stopTrace') return obsCtrl.stopTraceStream();
      if (act === 'clearTrace') return obsCtrl.clearTraces();
      if (act === 'replay') return obsCtrl.runReplay();
      if (act === 'loadHistory') return obsCtrl.loadHistory();
      if (act === 'diff') return obsCtrl.showDiff(obsBtn.dataset.team || '', obsBtn.dataset.id, Number(obsBtn.dataset.ver));
      if (act === 'rollback') return obsCtrl.rollbackVersion(obsBtn.dataset.team || '', obsBtn.dataset.id, Number(obsBtn.dataset.ver));
    }
  }

  async function loadGroups() {
    groups = (await api('GET', '/api/v1/route-groups').catch(() => [])) || [];
    renderTable();
  }

  async function load() {
    if (!rootEl) return;
    renderScopeSelect();
    const [strats, tmpls] = await Promise.all([
      strategies.length ? Promise.resolve(strategies) : api('GET', '/api/v1/route-groups/strategies').catch(() => []),
      templates.length ? Promise.resolve(templates) : api('GET', '/api/v1/route-groups/templates').catch(() => []),
      loadGroups(),
    ]);
    strategies = strats || [];
    templates = tmpls || [];
    renderStrategies();
    renderTemplates();
  }

  return { mount, render: renderScopeSelect, load };
}
