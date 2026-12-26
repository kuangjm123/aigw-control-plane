// Sub-controller for Routing Tab L4 observability & governance views:
//   - Dry-Run real-time preview (routes.Peek, zero side effects)
//   - Live Trace SSE stream (authenticated fetch EventSource)
//   - 7-day Historical Replay (up to 300 traces with Unsure tags)
//   - Git-style Version History, Field Diff & Atomic Rollback

import { api, getToken } from '../core/api.js';
import { esc, formatNumber, formatTimestamp } from '../core/format.js';
import { confirmModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';

const BUCKET_BADGE = {
  ready: ['就绪 ready', 'ok'],
  busy: ['高载 busy', 'warn'],
  resting: ['休眠 resting', 'err'],
  credits_last: ['按量兜底', 'warn'],
  lack: ['缺模型 lack', 'err'],
  lack_resting: ['缺模型+休眠', 'err'],
  gone: ['已登出 gone', 'err'],
  paused: ['已暂停 pause', 'warn'],
  off: ['软关闭 off', 'neutral'],
};

function fmtBucket(b) {
  const [label, cls] = BUCKET_BADGE[b] || [b || '-', 'neutral'];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

export function createRoutingObservabilityController(rootEl, { getCurrentDraft, getSelectedGroup, onReloadGroups }) {
  let traceAbort = null;
  let traceRows = [];
  let tracePaused = false;
  let lastSeq = 0;

  // ---------- 1. Dry-Run Preview ----------
  async function runDryRun() {
    const outEl = rootEl.querySelector('#rgDryRunOut');
    const draft = getCurrentDraft();
    if (!draft || !draft.id) {
      outEl.innerHTML = '<div class="callout warn">请先在「编排与列表」中填写路由组 ID 与成员，或点选一个现有路由组进行编辑。</div>';
      return;
    }
    try {
      const tsInput = rootEl.querySelector('#dryOccurredAt').value.trim();
      const res = await api('POST', '/api/v1/route-groups/plan', {
        draft,
        team_id: draft.team_id || '',
        occurred_at: tsInput || undefined,
        agent: rootEl.querySelector('#dryAgent').value.trim(),
        folder: rootEl.querySelector('#dryFolder').value.trim(),
        prompt_tokens: Number(rootEl.querySelector('#dryTokens').value || 0),
        has_image: rootEl.querySelector('#dryHasImage').checked,
        has_tools: rootEl.querySelector('#dryHasTools').checked,
        compact: rootEl.querySelector('#dryCompact').checked,
        user_text: rootEl.querySelector('#dryUserText').value.trim(),
      });
      const order = res.order || [];
      const skipped = res.skipped || [];
      const ruleInfo = res.rule || {};
      const badges = [
        `<span class="badge info">策略: ${esc(res.strategy)}</span>`,
        `<span class="badge neutral">时间: ${esc(res.effective_time || '-')}</span>`,
      ];
      if (ruleInfo.rule_name || ruleInfo.rule_id) {
        badges.push(`<span class="badge ok">命中规则: ${esc(ruleInfo.rule_name || ruleInfo.rule_id)}</span>`);
      }
      if (ruleInfo.paused_members && Object.keys(ruleInfo.paused_members).length > 0) {
        badges.push(`<span class="badge warn">Pause 摘除 ${Object.keys(ruleInfo.paused_members).length} 项</span>`);
      }

      const rowsHtml = order
        .map(
          (s, i) => `<tr>
            <td class="num"><strong>#${i + 1}</strong></td>
            <td><code>${esc(s.member)}</code></td>
            <td><span class="badge neutral">${esc(s.provider)}</span></td>
            <td><code>${esc(s.model)}</code></td>
            <td>${fmtBucket(s.bucket)}</td>
            <td class="num">${s.cost > 0 ? '$' + Number(s.cost).toFixed(3) : '-'}${s.peak_applied ? ' <span class="badge warn">峰谷 2×</span>' : ''}</td>
            <td class="num">${s.ttft_ms > 0 ? Math.round(s.ttft_ms) + 'ms' : '-'}</td>
            <td>${s.sunk_seq ? `<span class="badge warn">沉底 #${s.sunk_seq}</span>` : ''} ${esc(s.reason || '')}</td>
          </tr>`
        )
        .join('');

      const skipHtml = skipped.length
        ? `<div class="mt-sm"><strong class="muted">已跳过 / 不可用候选 (${skipped.length})：</strong> ${skipped
            .map((s) => `<span class="badge neutral">${esc(s.member)} (${esc(s.reason || s.bucket)})</span>`)
            .join(' ')}</div>`
        : '';

      outEl.innerHTML = `
        <div class="connect-box highlight">
          <div class="row row-gap-sm mb-sm">${badges.join('')}</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>顺位</th><th>成员</th><th>Provider</th><th>上游模型</th><th>7 桶状态</th><th>综合价 (入+出/1M)</th><th>TTFT</th><th>备注</th></tr></thead>
              <tbody>${rowsHtml || '<tr><td colspan="8" class="muted">无可用候选（请确认成员 Provider/Model 已在「模型提供方」中配置）</td></tr>'}</tbody>
            </table>
          </div>
          ${skipHtml}
        </div>`;
    } catch (err) {
      outEl.innerHTML = `<div class="callout err">${esc(err.message)}</div>`;
    }
  }

  // ---------- 2. Live Trace SSE ----------
  function renderTraces() {
    const tbody = rootEl.querySelector('#tblLiveTraces');
    if (!tbody) return;
    tbody.innerHTML =
      traceRows
        .map((tr) => {
          const ruleLabel = tr.rule && (tr.rule.rule_name || tr.rule.rule_id) ? tr.rule.rule_name || tr.rule.rule_id : '-';
          const affBadge =
            tr.affinity && tr.affinity.hit
              ? `<span class="badge ok">命中 (${esc(tr.affinity.reason)})</span>`
              : `<span class="badge neutral">${esc((tr.affinity && tr.affinity.reason) || 'off')}</span>`;
          const triesStr = (tr.tries || [])
            .map((t) => {
              const cls = t.status_code >= 200 && t.status_code < 300 ? 'ok' : 'err';
              return `<span class="badge ${cls}">#${t.attempt} ${esc(t.provider)}/${esc(t.model)} ${t.status_code || t.failure_kind || 'err'} (${t.latency_ms || 0}ms)</span>`;
            })
            .join(' ');
          return `<tr>
            <td class="num">#${tr.seq || 0}</td>
            <td><code>${esc(formatTimestamp(tr.occurred_at))}</code></td>
            <td><strong>${esc(tr.group_id)}</strong><div class="muted">${esc(tr.strategy)}</div></td>
            <td><code>${esc(tr.selected_member || tr.requested_model || '-')}</code></td>
            <td>${esc(ruleLabel)}${tr.rule && tr.rule.step ? ` <span class="badge warn">Step:${esc(tr.rule.step)}</span>` : ''}${tr.rule && tr.rule.down ? ' <span class="badge info">StepDown</span>' : ''}</td>
            <td>${affBadge}</td>
            <td><div class="cell-actions">${triesStr || '<span class="muted">-</span>'}</div></td>
            <td><span class="badge ${tr.success ? 'ok' : 'err'}">${tr.final_status || (tr.success ? 'OK' : 'ERR')}</span></td>
          </tr>`;
        })
        .join('') ||
      '<tr><td colspan="8"><div class="empty-state"><div class="empty-state-title">暂无实时路由追踪记录</div><p class="muted">当请求命中智能路由组（如 model: "group/xxx"）后，决策链路会实时推送到此面板。</p></div></td></tr>';
  }

  async function loadInitialTraces() {
    const gid = rootEl.querySelector('#traceGroupFilter')?.value.trim() || '';
    const qs = new URLSearchParams({ limit: '60' });
    if (gid) qs.set('group_id', gid);
    const list = (await api('GET', '/api/v1/route-groups/traces?' + qs.toString()).catch(() => [])) || [];
    traceRows = list;
    lastSeq = list.reduce((mx, x) => Math.max(mx, Number(x.seq || 0)), 0);
    renderTraces();
  }

  async function startTraceStream() {
    stopTraceStream();
    tracePaused = false;
    updateTraceStatus('已连接 SSE 实时流', 'ok');
    const gid = rootEl.querySelector('#traceGroupFilter')?.value.trim() || '';
    const qs = new URLSearchParams({ after_seq: String(lastSeq) });
    if (gid) qs.set('group_id', gid);

    traceAbort = new AbortController();
    const headers = { Accept: 'text/event-stream' };
    const tok = getToken();
    if (tok) headers.Authorization = 'Bearer ' + tok;

    try {
      const resp = await fetch('/api/v1/route-groups/traces/stream?' + qs.toString(), {
        headers,
        signal: traceAbort.signal,
      });
      if (!resp.ok || !resp.body) {
        updateTraceStatus('SSE 连接失败 (' + resp.status + ')', 'err');
        return;
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let sep;
        while ((sep = buf.indexOf('\n\n')) >= 0) {
          const block = buf.slice(0, sep);
          buf = buf.slice(sep + 2);
          const dataLine = block
            .split('\n')
            .filter((l) => l.startsWith('data:'))
            .map((l) => l.slice(5).trim())
            .join('\n');
          if (!dataLine) continue;
          try {
            const tr = JSON.parse(dataLine);
            if (tr.seq && tr.seq > lastSeq) lastSeq = tr.seq;
            if (!tracePaused) {
              traceRows = [tr, ...traceRows.filter((x) => x.trace_id !== tr.trace_id)].slice(0, 60);
              renderTraces();
            }
          } catch (_) {
            // ignore malformed event
          }
        }
      }
    } catch (err) {
      if (err && err.name !== 'AbortError') {
        updateTraceStatus('SSE 已断开', 'warn');
      }
    }
  }

  function stopTraceStream() {
    if (traceAbort) {
      traceAbort.abort();
      traceAbort = null;
    }
    updateTraceStatus('已暂停 / 未连接', 'neutral');
  }

  function updateTraceStatus(text, cls) {
    const el = rootEl.querySelector('#traceStreamBadge');
    if (!el) return;
    el.className = 'badge ' + cls;
    el.textContent = text;
  }

  function clearTraces() {
    traceRows = [];
    renderTraces();
  }

  // ---------- 3. Historical Replay (7d, <= 300) ----------
  async function runReplay() {
    const outEl = rootEl.querySelector('#rgReplayOut');
    const draft = getCurrentDraft();
    const sel = getSelectedGroup();
    const targetID = (draft && draft.id) || (sel && sel.id) || rootEl.querySelector('#replayGroupID')?.value.trim();
    const teamID = (draft && draft.team_id) || (sel && sel.team_id) || '';
    if (!targetID) {
      outEl.innerHTML = '<div class="callout warn">请先选择要回放的路由组 ID。</div>';
      return;
    }
    try {
      const basePath = teamID
        ? `/api/v1/teams/${encodeURIComponent(teamID)}/route-groups/${encodeURIComponent(targetID)}/replay`
        : `/api/v1/route-groups/${encodeURIComponent(targetID)}/replay`;
      const res = await api('POST', basePath, {
        draft: draft && draft.id === targetID ? draft : undefined,
        days: Number(rootEl.querySelector('#replayDays').value || 7),
        limit: 300,
      });
      const origDist = Object.entries(res.original_dist || {})
        .map(([k, v]) => `<span class="badge neutral">${esc(k)}: ${v}</span>`)
        .join(' ');
      const newDist = Object.entries(res.new_dist || {})
        .map(([k, v]) => `<span class="badge info">${esc(k)}: ${v}</span>`)
        .join(' ');

      const rows = (res.items || [])
        .map(
          (it) => `<tr>
            <td><code>${esc(formatTimestamp(it.occurred_at))}</code></td>
            <td class="num">${formatNumber(it.prompt_tokens || 0)}</td>
            <td><code>${esc(it.original_member || '-')}</code> <span class="muted">${esc(it.original_rule || '')}</span></td>
            <td><code>${esc(it.new_member || '-')}</code> <span class="muted">${esc(it.new_rule || '')}</span></td>
            <td>${it.changed ? '<span class="badge warn">分流变化</span>' : '<span class="badge ok">保持不变</span>'} ${
              it.unsure ? `<span class="badge err">Unsure: ${esc(it.unsure)}</span>` : ''
            }</td>
          </tr>`
        )
        .join('');

      outEl.innerHTML = `
        <div class="connect-box">
          <div class="row row-gap-sm mb-sm">
            <span class="badge info">回放样本: ${res.total_traces || 0}</span>
            <span class="badge warn">发生分流变更: ${res.changed_count || 0}</span>
            <span class="badge neutral">不确定 (Unsure): ${res.unsure_count || 0}</span>
          </div>
          <div class="mb-sm"><strong>原分布：</strong> ${origDist || '<span class="muted">无</span>'}</div>
          <div class="mb-sm"><strong>新分布：</strong> ${newDist || '<span class="muted">无</span>'}</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>时间</th><th>Prompt Tokens</th><th>原去向 / 规则</th><th>新去向 / 规则</th><th>结论</th></tr></thead>
              <tbody>${rows || '<tr><td colspan="5" class="muted">近 7 天暂无该路由组的历史追踪样本</td></tr>'}</tbody>
            </table>
          </div>
        </div>`;
    } catch (err) {
      outEl.innerHTML = `<div class="callout err">${esc(err.message)}</div>`;
    }
  }

  // ---------- 4. Git-Style Version History & Rollback ----------
  async function loadHistory() {
    const tbody = rootEl.querySelector('#tblGroupHistory');
    const diffBox = rootEl.querySelector('#rgHistoryDiff');
    if (diffBox) diffBox.innerHTML = '';
    const sel = getSelectedGroup();
    const id = (sel && sel.id) || rootEl.querySelector('#histGroupID')?.value.trim();
    const teamID = (sel && sel.team_id) || '';
    if (!id) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">请先在「编排与列表」中点击某个路由组的「编辑」或「历史」按钮</td></tr>';
      return;
    }
    const basePath = teamID
      ? `/api/v1/teams/${encodeURIComponent(teamID)}/route-groups/${encodeURIComponent(id)}`
      : `/api/v1/route-groups/${encodeURIComponent(id)}`;
    const list = (await api('GET', basePath + '/history').catch(() => [])) || [];
    tbody.innerHTML =
      list
        .map(
          (v) => `<tr>
            <td class="num"><strong>v${v.version}</strong></td>
            <td><code>${esc(formatTimestamp(v.created_at))}</code></td>
            <td>${esc(v.actor || '-')}</td>
            <td>${esc(v.summary || '-')}</td>
            <td>
              <div class="cell-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-rg-obs="diff" data-id="${esc(id)}" data-team="${esc(teamID)}" data-ver="${v.version}">对比当前 Diff</button>
                <button type="button" class="btn btn-primary btn-xs" data-rg-obs="rollback" data-id="${esc(id)}" data-team="${esc(teamID)}" data-ver="${v.version}">原子回滚</button>
              </div>
            </td>
          </tr>`
        )
        .join('') || '<tr><td colspan="5" class="muted">暂无配置变更历史（运行态开关/置顶不产生冗余版本）</td></tr>';
  }

  async function showDiff(teamID, id, fromVer) {
    const diffBox = rootEl.querySelector('#rgHistoryDiff');
    const basePath = teamID
      ? `/api/v1/teams/${encodeURIComponent(teamID)}/route-groups/${encodeURIComponent(id)}`
      : `/api/v1/route-groups/${encodeURIComponent(id)}`;
    try {
      const res = await api('GET', `${basePath}/history/diff?from=${fromVer}`);
      const diffs = res.diffs || [];
      if (diffs.length === 0) {
        diffBox.innerHTML = `<div class="callout ok">版本 v${res.from} 与当前版本 v${res.to} 配置完全一致。</div>`;
        return;
      }
      diffBox.innerHTML = `<div class="connect-box">
        <strong>字段级 Diff (v${res.from} → v${res.to})</strong>
        <div class="table-wrap mt-sm">
          <table>
            <thead><tr><th>字段</th><th>历史值 (v${res.from})</th><th>当前值 (v${res.to})</th></tr></thead>
            <tbody>${diffs
              .map(
                (d) => `<tr>
                  <td><code>${esc(d.field)}</code></td>
                  <td><pre>${esc(JSON.stringify(d.old, null, 2))}</pre></td>
                  <td><pre>${esc(JSON.stringify(d.new, null, 2))}</pre></td>
                </tr>`
              )
              .join('')}</tbody>
          </table>
        </div>
      </div>`;
    } catch (err) {
      diffBox.innerHTML = `<div class="callout err">${esc(err.message)}</div>`;
    }
  }

  async function rollbackVersion(teamID, id, ver) {
    const ok = await confirmModal({
      title: `回滚路由组 ${id} 到 v${ver}`,
      message: '将生成一条新的修订并立即经 xDS ADS 热下发至所有 go-voy 数据面节点，确认回滚吗？',
      confirmText: '确认回滚',
    });
    if (!ok) return;
    const basePath = teamID
      ? `/api/v1/teams/${encodeURIComponent(teamID)}/route-groups/${encodeURIComponent(id)}`
      : `/api/v1/route-groups/${encodeURIComponent(id)}`;
    try {
      await api('POST', `${basePath}/history/${ver}/rollback`, {});
      showToast(`已原子回滚 ${id} 至 v${ver} 并下发至数据面`);
      await onReloadGroups();
      await loadHistory();
    } catch (err) {
      showToast('回滚失败：' + err.message, 'err');
    }
  }

  return {
    runDryRun,
    loadInitialTraces,
    startTraceStream,
    stopTraceStream,
    clearTraces,
    runReplay,
    loadHistory,
    showDiff,
    rollbackVersion,
  };
}
