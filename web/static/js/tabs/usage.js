// Usage, TTFT & Spend Observability Tab — time-range selector, SVG charts & searchable logs.

import { api } from '../core/api.js';
import { esc, formatDuration, formatNumber, formatSpendMicros, formatTimestamp } from '../core/format.js';
import { roleFlags, state } from '../core/store.js';
import { renderModelBarChartSVG, renderTokenCompositionSVG } from '../ui/charts.js';
import { icon } from '../ui/icons.js';

export function createUsageTab() {
  let rootEl = null;
  let hours = 24;
  let logs = [];
  let search = '';
  let ctrl = null;

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="row-between mb-md">
        <div class="segmented" role="tablist" aria-label="统计时间范围">
          <button type="button" data-hours="1">近 1 小时</button>
          <button type="button" class="active" data-hours="24">近 24 小时</button>
          <button type="button" data-hours="168">近 7 天</button>
          <button type="button" data-hours="720">近 30 天</button>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" data-usage-action="refresh">
          ${icon('refresh', 'icon-sm')} 刷新统计
        </button>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">总请求数</span>
            <span class="kpi-icon">${icon('activity')}</span>
          </div>
          <div class="kpi-val num" id="kpiUsageReqs">0</div>
          <div class="kpi-sub" id="kpiUsageErrSub">错误请求：0</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">总 Token (含缓存/思考)</span>
            <span class="kpi-icon ok">${icon('layers')}</span>
          </div>
          <div class="kpi-val num" id="kpiUsageTokens">0</div>
          <div class="kpi-sub" id="kpiUsageTokSub">输入 / 输出汇总</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">平均 TTFT</span>
            <span class="kpi-icon warn">${icon('zap')}</span>
          </div>
          <div class="kpi-val num" id="kpiUsageTTFT">0ms</div>
          <div class="kpi-sub" id="kpiUsageDurSub">平均总耗时：0ms</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head">
            <span class="kpi-label">累计花费 (USD)</span>
            <span class="kpi-icon">${icon('coins')}</span>
          </div>
          <div class="kpi-val num" id="kpiUsageSpend">$0.0000</div>
          <div class="kpi-sub">基于定价表精确结算</div>
        </div>
      </div>

      <div class="charts-grid">
        <div class="chart-card">
          <div class="chart-title">
            <span>热门模型 Token 消耗分布</span>
            <span class="muted">Top 6</span>
          </div>
          <div id="usageModelChart"></div>
        </div>
        <div class="chart-card">
          <div class="chart-title">
            <span>Token 构成分析</span>
            <span class="muted">Prompt · Output · Cache · Reasoning</span>
          </div>
          <div id="usageTokenChart"></div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('barChart')}<span>最近 AI 调用明细 (UsageReport)</span></h3>
          </div>
          <div class="search-box">
            ${icon('search', 'icon-sm')}
            <label for="usageLogSearch" class="sr-only">筛选调用明细</label>
            <input id="usageLogSearch" type="search" placeholder="筛选团队、Key、模型或状态码..." />
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>团队 / Key</th>
                <th>模型 (请求 → 上游)</th>
                <th>状态</th>
                <th>总耗时 / TTFT</th>
                <th>Prompt / Comp (Cache / Reason)</th>
                <th>模式</th>
              </tr>
            </thead>
            <tbody id="tblUsageLogs"></tbody>
          </table>
        </div>
      </div>
    `;

    el.addEventListener('click', (e) => {
      const hBtn = e.target.closest('[data-hours]');
      if (hBtn) {
        hours = Number(hBtn.dataset.hours) || 24;
        el.querySelectorAll('[data-hours]').forEach((b) => b.classList.toggle('active', Number(b.dataset.hours) === hours));
        load();
        return;
      }
      if (e.target.closest('[data-usage-action="refresh"]')) {
        load();
      }
    });

    el.querySelector('#usageLogSearch').addEventListener('input', (e) => {
      search = e.target.value.trim().toLowerCase();
      renderLogs();
    });
  }

  function renderLogs() {
    if (!rootEl) return;
    const filtered = logs.filter((u) => {
      if (!search) return true;
      return (
        String(u.team_id || '').toLowerCase().includes(search) ||
        String(u.virtual_key_id || '').toLowerCase().includes(search) ||
        String(u.requested_model || '').toLowerCase().includes(search) ||
        String(u.upstream_model || '').toLowerCase().includes(search) ||
        String(u.response_code || '').includes(search)
      );
    });

    rootEl.querySelector('#tblUsageLogs').innerHTML =
      filtered
        .map((u) => {
          const ok = u.response_code >= 200 && u.response_code < 300;
          return `<tr>
            <td class="num">${esc(formatTimestamp(u.occurred_at))}</td>
            <td>${esc(u.team_id || '-')} / <code>${esc(u.virtual_key_id || '-')}</code></td>
            <td><code>${esc(u.requested_model || '-')}</code> → <code>${esc(u.upstream_model || '-')}</code></td>
            <td><span class="badge ${ok ? 'ok' : 'err'}">${u.response_code} ${esc(u.failure_reason || '')}</span></td>
            <td class="num">${esc(formatDuration(u.duration_ms))} / ${esc(formatDuration(u.ttft_ms))}</td>
            <td class="num">${formatNumber(u.prompt_tokens)} / ${formatNumber(u.completion_tokens)} <span class="muted">(${formatNumber(u.cached_input_tokens)} / ${formatNumber(u.reasoning_tokens)})</span></td>
            <td><span class="badge neutral">${u.streamed ? 'SSE' : 'JSON'}</span></td>
          </tr>`;
        })
        .join('') ||
      '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">暂无调用记录</div></div></td></tr>';
  }

  async function load() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();
    if (!f.canReadAudit) return;

    if (ctrl) ctrl.abort();
    ctrl = new AbortController();

    const teamQuery = f.isAdmin ? '' : '?team_id=' + encodeURIComponent(Object.keys(state.me.team_roles || {})[0] || '');
    const sumPath = '/api/v1/usage/summary' + (teamQuery ? `${teamQuery}&hours=${hours}` : `?hours=${hours}`);
    const logPath = '/api/v1/usage/logs' + (teamQuery ? `${teamQuery}&limit=100` : '?limit=100');

    try {
      const [sum, list] = await Promise.all([
        api('GET', sumPath, undefined, { signal: ctrl.signal }).catch(() => null),
        api('GET', logPath, undefined, { signal: ctrl.signal }).catch(() => []),
      ]);
      logs = list || [];

      const s = sum || {};
      rootEl.querySelector('#kpiUsageReqs').textContent = formatNumber(s.total_requests || 0);
      rootEl.querySelector('#kpiUsageErrSub').textContent = `错误请求：${formatNumber(s.error_requests || 0)}`;
      rootEl.querySelector('#kpiUsageTokens').textContent = formatNumber(s.total_tokens || 0);
      rootEl.querySelector('#kpiUsageTokSub').textContent = `输入 ${formatNumber(s.prompt_tokens || 0)} · 输出 ${formatNumber(s.completion_tokens || 0)}`;
      rootEl.querySelector('#kpiUsageTTFT').textContent = formatDuration(s.avg_ttft_ms || 0);
      rootEl.querySelector('#kpiUsageDurSub').textContent = `平均总耗时：${formatDuration(s.avg_duration_ms || 0)}`;
      rootEl.querySelector('#kpiUsageSpend').textContent = formatSpendMicros(s.total_spend_micros || 0);

      rootEl.querySelector('#usageModelChart').innerHTML = renderModelBarChartSVG(s.by_model || []);
      rootEl.querySelector('#usageTokenChart').innerHTML = renderTokenCompositionSVG(s);
      renderLogs();
    } catch (err) {
      if (err.name !== 'AbortError') console.error(err);
    }
  }

  return { mount, render: () => {}, load };
}
