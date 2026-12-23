// Sub-module for Providers tab: live /models chip picker and multi-protocol availability probing.

import { api } from '../core/api.js';
import { esc, splitModelInput } from '../core/format.js';
import { showToast } from '../ui/toast.js';

export function createProviderProbeController(rootEl, { getDraft }) {
  let fetchedModels = [];
  let fetchedRetrieval = 0;
  let fetchedShowLimit = 120;
  let lastDetectResult = null;

  function renderChips() {
    const box = rootEl.querySelector('#provModelPicker');
    if (!fetchedModels.length) {
      box.classList.add('hidden');
      return;
    }
    box.classList.remove('hidden');
    const picked = splitModelInput(rootEl.querySelector('#provModels').value);
    const pickedSet = new Set(picked);
    const searchWrap = rootEl.querySelector('#provModelSearchWrap');
    const searchEl = rootEl.querySelector('#provModelSearch');
    searchWrap.classList.toggle('hidden', fetchedModels.length <= 24);
    const q = fetchedModels.length > 24 ? (searchEl.value || '').trim().toLowerCase() : '';

    const filtered = q
      ? fetchedModels.filter((m) => m.id.toLowerCase().includes(q) || (m.name && m.name.toLowerCase().includes(q)))
      : fetchedModels;
    const pickedCount = fetchedModels.filter((m) => pickedSet.has(m.id)).length;
    rootEl.querySelector('#provModelStats').textContent = `已选 ${pickedCount} / 共 ${fetchedModels.length} 个`;
    rootEl.querySelector('#provRetrievalHint').textContent =
      fetchedRetrieval > 0 ? `已自动过滤 ${fetchedRetrieval} 个检索模型` : '';
    rootEl.querySelector('#btnPickAllModels').textContent = q ? '选中当前筛选' : '全选';

    const toRender = [];
    let unpickedShown = 0;
    let hiddenCount = 0;
    for (const m of filtered) {
      const isPicked = pickedSet.has(m.id);
      if (isPicked || q || unpickedShown < fetchedShowLimit) {
        toRender.push(m);
        if (!isPicked) unpickedShown++;
      } else {
        hiddenCount++;
      }
    }

    rootEl.querySelector('#provModelChips').innerHTML =
      toRender
        .map((m) => {
          const isPicked = pickedSet.has(m.id);
          const title = m.name ? `${m.id} (${m.name})` : m.id;
          return `<button type="button" class="model-chip ${isPicked ? 'picked' : ''}" aria-pressed="${isPicked}" title="${esc(title)}" data-model-chip="${esc(m.id)}">${esc(m.id)}</button>`;
        })
        .join('') || '<span class="muted">无匹配模型</span>';

    const moreWrap = rootEl.querySelector('#provModelMoreWrap');
    moreWrap.classList.toggle('hidden', hiddenCount <= 0);
    if (hiddenCount > 0) {
      rootEl.querySelector('#btnShowMoreModels').textContent = `展开其余 ${hiddenCount} 个模型`;
    }
  }

  async function fetchModels() {
    const { scopeTeam, draft } = getDraft();
    if (!draft.base_url && !draft.models_url) {
      showToast('请先填写上游 Base URL 或自定义 Models URL', 'err');
      return;
    }
    const btn = rootEl.querySelector('#btnFetchModels');
    const box = rootEl.querySelector('#provModelPicker');
    const chips = rootEl.querySelector('#provModelChips');
    btn.disabled = true;
    box.classList.remove('hidden');
    rootEl.querySelector('#provModelStats').textContent = '正在拉取 /models...';
    chips.innerHTML = '<span class="muted">正在向供应商拉取可用模型列表（最多 20s）...</span>';
    try {
      const path = scopeTeam ? `/api/v1/teams/${encodeURIComponent(scopeTeam)}/providers/list` : '/api/v1/providers/list';
      const res = await api('POST', path, draft);
      fetchedModels = (res && res.models) || [];
      fetchedRetrieval = (res && res.retrieval) || 0;
      fetchedShowLimit = 120;
      rootEl.querySelector('#provModelSearch').value = '';
      if (!fetchedModels.length) {
        rootEl.querySelector('#provModelStats').textContent = '0 个对话模型';
        chips.innerHTML = '<span class="text-warn">供应商未返回对话模型，请手动输入模型 ID 或检查 API Key / Base URL</span>';
      } else {
        renderChips();
        showToast(`已拉取 ${fetchedModels.length} 个可用模型`);
      }
    } catch (err) {
      fetchedModels = [];
      rootEl.querySelector('#provModelStats').textContent = '拉取失败';
      chips.innerHTML = `<span class="text-err">拉取失败：${esc(err.message)}</span>`;
    } finally {
      btn.disabled = false;
    }
  }

  function renderDetectResult(res, draft) {
    const content = rootEl.querySelector('#provDetectContent');
    const results = (res && res.results) || [];
    const anyOK = results.some((r) => r.ok);
    rootEl.querySelector('#btnApplyDetect').classList.toggle('hidden', !anyOK);

    let html = results
      .map((r) => {
        const badge = r.ok
          ? `<span class="badge ok num">✓ 可用 · ${r.ms}ms</span>`
          : `<span class="badge err">✗ 不可用${r.status ? ' (' + r.status + ')' : ''}</span>`;
        const effBase = r.v1 || r.base || '-';
        const v1Tag = r.v1 ? ' <span class="badge info">已补 /v1</span>' : '';
        const errLine = !r.ok && r.error ? `<div class="text-err mt-sm">${esc(r.error)}</div>` : '';
        return `<div class="detect-row">
          <div>
            <strong>${esc(r.protocol.toUpperCase())}</strong> <code>${esc(effBase)}</code>${v1Tag}
            ${r.model ? `<span class="muted"> 模型: <code>${esc(r.model)}</code></span>` : ''}
            ${errLine}
          </div>
          <div>${badge}</div>
        </div>`;
      })
      .join('');

    if (!anyOK && !draft.api_key && !draft.existing_secret_name) {
      html += '<div class="callout warn mt-sm">提示：当前未输入 API Key 且未绑定已有密钥，请填入后重新探测。</div>';
    }

    if (res && res.models && res.models.length > 0) {
      const headCols = results.map((r) => `<th>${esc(r.protocol.toUpperCase())}</th>`).join('');
      const bodyRows = res.models
        .map((mr) => {
          const cells = (mr.results || [])
            .map((c) =>
              c.ok
                ? `<td class="detect-cell-ok" title="${esc(c.v1 || c.base)}">✓ ${c.ms}ms</td>`
                : `<td class="detect-cell-err" title="${esc(c.error || 'failed')}">✗ ${c.status || '-'}</td>`
            )
            .join('');
          return `<tr><td><code>${esc(mr.model)}</code></td>${cells}</tr>`;
        })
        .join('');
      html += `<div class="table-wrap mt-sm"><table><thead><tr><th>模型 ID</th>${headCols}</tr></thead><tbody>${bodyRows}</tbody></table></div>`;
    }

    content.innerHTML = html || '<span class="muted">无探测结果</span>';
  }

  async function detectAPIs(matrixMode) {
    const { scopeTeam, draft, picked } = getDraft();
    if (!draft.base_url && !draft.models_url) {
      showToast('请先填写上游 Base URL', 'err');
      return;
    }
    if (matrixMode && !picked.length) {
      showToast('逐模型探测需要先勾选或填写至少一个模型 ID', 'err');
      return;
    }
    const btnA = rootEl.querySelector('#btnDetectAPIs');
    const btnB = rootEl.querySelector('#btnDetectMatrix');
    const box = rootEl.querySelector('#provDetectBox');
    const content = rootEl.querySelector('#provDetectContent');
    btnA.disabled = true;
    btnB.disabled = true;
    rootEl.querySelector('#btnApplyDetect').classList.add('hidden');
    box.classList.remove('hidden');
    content.innerHTML = `<span class="muted">${
      matrixMode
        ? `正在对 ${Math.min(picked.length, 30)} 个模型执行多协议最小推理探测...`
        : '正在并发探测 Chat / Responses / Anthropic / Gemini 协议可用性...'
    }</span>`;

    const payload = Object.assign({}, draft);
    if (matrixMode) payload.detect_models = picked.slice(0, 30);
    else {
      const manual = rootEl.querySelector('#provDetectModel').value.trim();
      if (manual) payload.model = manual;
      else if (picked.length > 0) payload.picked = picked.slice(0, 30);
    }

    try {
      const path = scopeTeam ? `/api/v1/teams/${encodeURIComponent(scopeTeam)}/providers/detect` : '/api/v1/providers/detect';
      const res = await api('POST', path, payload);
      lastDetectResult = res;
      renderDetectResult(res, draft);
    } catch (err) {
      lastDetectResult = null;
      content.innerHTML = `<span class="text-err">探测失败：${esc(err.message)}</span>`;
    } finally {
      btnA.disabled = false;
      btnB.disabled = false;
    }
  }

  function applyDetected() {
    if (!lastDetectResult || !lastDetectResult.results) return;
    const okList = lastDetectResult.results.filter((r) => r.ok);
    if (!okList.length) return;
    const curStyle = rootEl.querySelector('#provStyle').value;
    const chosen = okList.find((r) => r.api_style === curStyle) || okList[0];
    if (chosen.api_style) rootEl.querySelector('#provStyle').value = chosen.api_style;
    const nextBase = chosen.v1 || chosen.base;
    if (nextBase) {
      let originBase = nextBase;
      try {
        originBase = new URL(nextBase).origin;
      } catch {
        // keep as-is
      }
      rootEl.querySelector('#provBaseURL').value = originBase;
    }
    if (lastDetectResult.models && lastDetectResult.models.length > 0) {
      const usable = lastDetectResult.models.filter((m) => (m.results || []).some((r) => r.ok)).map((m) => m.model);
      if (usable.length > 0) {
        rootEl.querySelector('#provModels').value = usable.join(', ');
        if (fetchedModels.length > 0) renderChips();
      }
    }
    showToast(`已采纳探测结果：${chosen.protocol.toUpperCase()}`);
  }

  return {
    fetchModels,
    detectAPIs,
    applyDetected,
    renderChips,
    setLiveModels(models, retrieval = 0) {
      fetchedModels = models || [];
      fetchedRetrieval = retrieval || 0;
      fetchedShowLimit = 120;
      renderChips();
    },
    reset() {
      fetchedModels = [];
      fetchedRetrieval = 0;
      lastDetectResult = null;
      rootEl.querySelector('#provModelPicker').classList.add('hidden');
      rootEl.querySelector('#provDetectBox').classList.add('hidden');
    },
    toggleChip(id) {
      const picked = splitModelInput(rootEl.querySelector('#provModels').value);
      const idx = picked.indexOf(id);
      if (idx >= 0) picked.splice(idx, 1);
      else picked.push(id);
      rootEl.querySelector('#provModels').value = picked.join(', ');
      renderChips();
    },
    pickAll() {
      const q = fetchedModels.length > 24 ? (rootEl.querySelector('#provModelSearch').value || '').trim().toLowerCase() : '';
      const target = q
        ? fetchedModels.filter((m) => m.id.toLowerCase().includes(q) || (m.name && m.name.toLowerCase().includes(q)))
        : fetchedModels;
      const picked = splitModelInput(rootEl.querySelector('#provModels').value);
      target.forEach((m) => {
        if (!picked.includes(m.id)) picked.push(m.id);
      });
      rootEl.querySelector('#provModels').value = picked.join(', ');
      renderChips();
    },
    pickNone() {
      rootEl.querySelector('#provModels').value = '';
      renderChips();
    },
    showMore() {
      fetchedShowLimit = fetchedModels.length;
      renderChips();
    },
    hasModels: () => fetchedModels.length > 0,
  };
}
