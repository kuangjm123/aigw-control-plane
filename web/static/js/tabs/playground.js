// AI Playground Tab — VirtualKey picker, model autocomplete, split Reasoning/Content streaming & AbortController Stop.

import { api } from '../core/api.js';
import { esc, formatDuration } from '../core/format.js';
import { state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { showToast } from '../ui/toast.js';

export function createPlaygroundTab() {
  let rootEl = null;
  let abortCtrl = null;
  let history = [];

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="pg-layout">
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <h3 class="panel-title">${icon('cpu')}<span>调试参数</span></h3>
              <p class="panel-subtitle">直连数据面 <code>/chat/completions</code> 验证路由、协议转换与流式 TTFT。</p>
            </div>
          </div>

          <div class="form-item mb-sm">
            <label for="pgVKSelect">快速选用我的托管 VirtualKey</label>
            <select id="pgVKSelect">
              <option value="">手动输入或选择下方密钥...</option>
            </select>
          </div>

          <div class="form-item mb-sm">
            <label for="pgVK">VirtualKey (<code>vk_...</code>)</label>
            <input id="pgVK" type="password" placeholder="粘贴签发的 vk_... 完整密钥" />
          </div>

          <div class="form-item mb-sm">
            <label for="pgModel">模型名称</label>
            <input id="pgModel" type="text" list="pgModelList" value="deepseek-chat" placeholder="如 deepseek-chat / gpt-4o" />
            <datalist id="pgModelList"></datalist>
          </div>

          <div class="form-item mb-sm">
            <label for="pgSystem">System Prompt（可选）</label>
            <textarea id="pgSystem" rows="2" placeholder="例如：你是一名专业的云原生网关架构师"></textarea>
          </div>

          <div class="row-between mt-md">
            <label class="checkbox-label">
              <input id="pgMultiTurn" type="checkbox" checked /> 保留多轮上下文
            </label>
            <button type="button" class="btn btn-ghost btn-sm" data-pg-action="clear">清空对话</button>
          </div>
        </div>

        <div class="panel pg-chat-card">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <h3 class="panel-title">${icon('terminal')}<span>流式推理控制台</span></h3>
            </div>
            <div class="pg-metrics" id="pgMeta">
              <span class="badge neutral">就绪 · Ctrl/⌘ + Enter 发送</span>
            </div>
          </div>

          <div id="pgMessages" class="pg-messages" aria-live="polite">
            <div class="empty-state">
              <div class="empty-state-icon">${icon('sparkles', 'icon-lg')}</div>
              <div class="empty-state-title">开始流式对话调试</div>
              <div class="empty-state-desc">支持实时显示首字延迟 (TTFT)、独立折叠思考链 (Reasoning) 与 Token 用量统计。</div>
            </div>
          </div>

          <div class="pg-composer">
            <label for="pgPrompt" class="sr-only">输入测试消息</label>
            <textarea id="pgPrompt" rows="3" placeholder="输入测试消息...（Ctrl/⌘ + Enter 快速发送）">用一句话介绍什么是 AI Gateway。</textarea>
            <div class="row-between">
              <span class="muted">目标地址：<code id="pgTargetURL">-</code></span>
              <div class="row row-gap-sm">
                <button id="btnPgStop" type="button" class="btn btn-danger btn-sm hidden" data-pg-action="stop">
                  ${icon('square', 'icon-sm')} 停止生成
                </button>
                <button id="btnPgSend" type="button" class="btn btn-primary btn-sm" data-pg-action="send">
                  ${icon('play', 'icon-sm')} 发送流式请求
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    el.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-pg-action]');
      if (!btn) return;
      const act = btn.dataset.pgAction;
      if (act === 'send') runStream();
      else if (act === 'stop') stopStream();
      else if (act === 'clear') {
        history = [];
        renderMessages();
        el.querySelector('#pgMeta').innerHTML = '<span class="badge neutral">已清空</span>';
      }
    });

    el.querySelector('#pgVKSelect').addEventListener('change', async (e) => {
      const keyID = e.target.value;
      if (!keyID) return;
      try {
        let tok = state.revealedMyVKTokens[keyID];
        if (!tok) {
          const res = await api('POST', `/api/v1/me/virtual-keys/${encodeURIComponent(keyID)}/reveal`);
          tok = res.token;
          state.revealedMyVKTokens[keyID] = tok;
        }
        el.querySelector('#pgVK').value = tok;
        const meta = state.myVKs.find((k) => k.key_id === keyID);
        if (meta && meta.recommended_model) {
          el.querySelector('#pgModel').value = meta.recommended_model;
        }
        showToast('已填入所选 VirtualKey');
      } catch (err) {
        showToast('获取密钥失败：' + err.message, 'err');
      }
    });

    el.querySelector('#pgPrompt').addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runStream();
      }
    });
  }

  function stopStream() {
    if (abortCtrl) {
      abortCtrl.abort();
      abortCtrl = null;
    }
  }

  function renderMessages() {
    if (!rootEl) return;
    const box = rootEl.querySelector('#pgMessages');
    if (history.length === 0) {
      box.innerHTML = `<div class="empty-state">
        <div class="empty-state-icon">${icon('sparkles', 'icon-lg')}</div>
        <div class="empty-state-title">开始流式对话调试</div>
        <div class="empty-state-desc">支持实时显示首字延迟 (TTFT)、独立折叠思考链 (Reasoning) 与 Token 用量统计。</div>
      </div>`;
      return;
    }
    box.innerHTML = history
      .map((m) => {
        if (m.role === 'user') {
          return `<div class="pg-msg user"><div class="pg-msg-role"><span>User</span></div>${esc(m.content)}</div>`;
        }
        if (m.role === 'error') {
          return `<div class="pg-msg error"><div class="pg-msg-role"><span>Error</span></div>${esc(m.content)}</div>`;
        }
        const reasoningHTML = m.reasoning
          ? `<details class="pg-reasoning" ${m.streaming ? 'open' : ''}>
              <summary>思考过程 (Reasoning · ${m.reasoning.length} 字符)</summary>
              <div class="pg-reasoning-body">${esc(m.reasoning)}</div>
            </details>`
          : '';
        return `<div class="pg-msg assistant">
          <div class="pg-msg-role"><span>Assistant · ${esc(m.model || '')}</span></div>
          ${reasoningHTML}
          <div class="pg-content">${esc(m.content || (m.streaming ? '生成中...' : ''))}</div>
        </div>`;
      })
      .join('');
    box.scrollTop = box.scrollHeight;
  }

  async function runStream() {
    if (!rootEl) return;
    const vk = rootEl.querySelector('#pgVK').value.trim();
    const model = rootEl.querySelector('#pgModel').value.trim();
    const prompt = rootEl.querySelector('#pgPrompt').value.trim();
    const sysPrompt = rootEl.querySelector('#pgSystem').value.trim();
    const multiTurn = rootEl.querySelector('#pgMultiTurn').checked;

    if (!vk || !model) {
      showToast('请先选择或填写 VirtualKey 与模型名', 'err');
      return;
    }
    if (!prompt) {
      showToast('请输入测试消息', 'err');
      return;
    }

    stopStream();
    abortCtrl = new AbortController();

    const btnSend = rootEl.querySelector('#btnPgSend');
    const btnStop = rootEl.querySelector('#btnPgStop');
    const metaEl = rootEl.querySelector('#pgMeta');
    btnSend.disabled = true;
    btnStop.classList.remove('hidden');
    metaEl.innerHTML = '<span class="badge info">流式连接中...</span>';

    if (!multiTurn) history = [];
    const reqMessages = [];
    if (sysPrompt) reqMessages.push({ role: 'system', content: sysPrompt });
    history
      .filter((m) => m.role === 'user' || m.role === 'assistant')
      .forEach((m) => reqMessages.push({ role: m.role, content: m.content }));
    reqMessages.push({ role: 'user', content: prompt });

    history.push({ role: 'user', content: prompt });
    const assistantMsg = { role: 'assistant', model, content: '', reasoning: '', streaming: true };
    history.push(assistantMsg);
    renderMessages();

    const t0 = performance.now();
    let ttft = null;
    let usage = null;

    try {
      const resp = await fetch(state.dataPlaneBase + '/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer ' + vk,
        },
        body: JSON.stringify({ model, stream: true, messages: reqMessages }),
        signal: abortCtrl.signal,
      });

      if (!resp.ok) {
        const errText = await resp.text();
        history.pop();
        history.push({ role: 'error', content: `HTTP ${resp.status}\n${errText}` });
        renderMessages();
        metaEl.innerHTML = `<span class="badge err">HTTP ${resp.status}</span>`;
        return;
      }

      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          if (!line.startsWith('data:')) continue;
          const data = line.slice(5).trim();
          if (!data || data === '[DONE]') continue;
          try {
            const ev = JSON.parse(data);
            const delta = ev.choices && ev.choices[0] && ev.choices[0].delta;
            if (delta) {
              if (delta.reasoning_content) {
                if (ttft === null) ttft = Math.round(performance.now() - t0);
                assistantMsg.reasoning += delta.reasoning_content;
                renderMessages();
              }
              if (delta.content) {
                if (ttft === null) ttft = Math.round(performance.now() - t0);
                assistantMsg.content += delta.content;
                renderMessages();
              }
            }
            if (ev.usage) usage = ev.usage;
          } catch {
            // ignore non-JSON SSE keepalives
          }
        }
      }

      assistantMsg.streaming = false;
      renderMessages();
      const totalMs = Math.round(performance.now() - t0);
      const tokBadge = usage
        ? `<span class="badge neutral num">Tokens: in ${usage.prompt_tokens || 0} / out ${usage.completion_tokens || 0}</span>`
        : '';
      metaEl.innerHTML = `
        <span class="badge ok num">TTFT ${ttft !== null ? formatDuration(ttft) : '-'}</span>
        <span class="badge info num">总耗时 ${formatDuration(totalMs)}</span>
        ${tokBadge}
      `;
    } catch (err) {
      assistantMsg.streaming = false;
      if (err.name === 'AbortError') {
        metaEl.innerHTML = '<span class="badge warn">已手动停止生成</span>';
        renderMessages();
      } else {
        history.pop();
        history.push({ role: 'error', content: '请求异常：' + err.message + '\n请检查数据面地址或 CORS 配置。' });
        renderMessages();
        metaEl.innerHTML = '<span class="badge err">请求异常</span>';
      }
    } finally {
      abortCtrl = null;
      btnSend.disabled = false;
      btnStop.classList.add('hidden');
    }
  }

  function render() {
    if (!rootEl) return;
    rootEl.querySelector('#pgTargetURL').textContent = state.dataPlaneBase + '/chat/completions';

    // Populate model datalist
    const modelSet = new Set();
    (state.providers || []).forEach((pv) => (pv.models || []).forEach((m) => modelSet.add(m)));
    rootEl.querySelector('#pgModelList').innerHTML = Array.from(modelSet)
      .map((m) => `<option value="${esc(m)}"></option>`)
      .join('');

    // Populate personal VK dropdown
    const sel = rootEl.querySelector('#pgVKSelect');
    const prev = sel.value;
    const activeVaultVKs = (state.myVKs || []).filter((k) => k.status === 'STATUS_ACTIVE' && k.has_token_vault);
    sel.innerHTML =
      '<option value="">选择已托管个人 VirtualKey...</option>' +
      activeVaultVKs
        .map((k) => `<option value="${esc(k.key_id)}">${esc(k.display_name || k.key_id)} (${esc(k.team_id)})</option>`)
        .join('');
    if (prev && activeVaultVKs.some((k) => k.key_id === prev)) sel.value = prev;

    // Apply draft if navigated from MyKeys
    if (state.playgroundDraft && state.playgroundDraft.vk) {
      rootEl.querySelector('#pgVK').value = state.playgroundDraft.vk;
      if (state.playgroundDraft.model) rootEl.querySelector('#pgModel').value = state.playgroundDraft.model;
      state.playgroundDraft = { vk: '', model: '' };
    }
  }

  return {
    mount,
    render,
    async load() {
      render();
    },
  };
}
