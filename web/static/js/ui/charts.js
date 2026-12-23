// Pure SVG zero-dependency charts (CSP-safe: uses SVG presentation attributes, no inline style="").

import { esc, formatNumber } from '../core/format.js';

export function renderModelBarChartSVG(byModel = []) {
  const items = (byModel || [])
    .slice()
    .sort((a, b) => (b.total_tokens || 0) - (a.total_tokens || 0))
    .slice(0, 6);

  if (items.length === 0) {
    return `<div class="empty-state">
      <div class="empty-state-title">暂无模型分布数据</div>
      <div class="empty-state-desc">发起 AI 调用后将自动按模型聚合 Token 与请求量。</div>
    </div>`;
  }

  const maxTokens = Math.max(1, ...items.map((x) => Number(x.total_tokens || x.requests || 0)));
  const rowH = 38;
  const padTop = 6;
  const svgH = padTop + items.length * rowH + 6;
  const svgW = 540;
  const labelW = 165;
  const barMaxW = 275;
  const colors = ['#38bdf8', '#818cf8', '#34d399', '#fbbf24', '#f472b6', '#22d3ee'];

  const rows = items
    .map((m, idx) => {
      const y = padTop + idx * rowH;
      const val = Number(m.total_tokens || 0);
      const w = Math.max(4, Math.round((val / maxTokens) * barMaxW));
      const label = (m.model || 'unknown').length > 22 ? m.model.slice(0, 21) + '…' : m.model || 'unknown';
      const errTag = m.errors > 0 ? ` (${m.errors} err)` : '';
      const fill = colors[idx % colors.length];
      return `
        <g transform="translate(0, ${y})">
          <text x="0" y="16" fill="currentColor" font-size="12" font-family="var(--font-mono)">${esc(label)}</text>
          <rect x="${labelW}" y="5" width="${barMaxW}" height="14" rx="7" fill="currentColor" fill-opacity="0.09" />
          <rect x="${labelW}" y="5" width="${w}" height="14" rx="7" fill="${fill}" />
          <text x="${labelW + barMaxW + 10}" y="16" fill="currentColor" fill-opacity="0.82" font-size="11.5" font-family="var(--font-mono)">
            ${esc(formatNumber(val))} tok · ${m.requests}req${esc(errTag)}
          </text>
        </g>
      `;
    })
    .join('');

  return `<svg class="svg-chart" viewBox="0 0 ${svgW} ${svgH}" role="img" aria-label="模型 Token 消耗分布">${rows}</svg>`;
}

export function renderTokenCompositionSVG(summary) {
  const prompt = Number(summary?.prompt_tokens || 0);
  const comp = Number(summary?.completion_tokens || 0);
  const cached = Number(summary?.cached_input_tokens || 0);
  const reason = Number(summary?.reasoning_tokens || 0);
  const total = prompt + comp + cached + reason;

  const segments = [
    { key: 'prompt', label: 'Prompt 输入', val: prompt, color: '#38bdf8' },
    { key: 'completion', label: 'Completion 输出', val: comp, color: '#818cf8' },
    { key: 'cached', label: 'Cache Read 命中', val: cached, color: '#34d399' },
    { key: 'reasoning', label: 'Reasoning 思考', val: reason, color: '#fbbf24' },
  ];

  const barW = 420;
  let offset = 0;
  const rects =
    total > 0
      ? segments
          .filter((s) => s.val > 0)
          .map((s) => {
            const w = Math.max(3, Math.round((s.val / total) * barW));
            const x = offset;
            offset += w;
            return `<rect x="${x}" y="0" width="${Math.min(w, barW - x)}" height="18" fill="${s.color}" />`;
          })
          .join('')
      : `<rect x="0" y="0" width="${barW}" height="18" fill="currentColor" fill-opacity="0.12" />`;

  const legend = segments
    .map((s) => {
      const pct = total > 0 ? Math.round((s.val / total) * 100) : 0;
      return `<div class="token-legend-item">
        <span class="row row-gap-sm"><span class="legend-dot ${s.key}"></span><span>${esc(s.label)}</span></span>
        <strong class="num">${esc(formatNumber(s.val))} <span class="muted">(${pct}%)</span></strong>
      </div>`;
    })
    .join('');

  return `
    <svg class="svg-chart" viewBox="0 0 ${barW} 18" role="img" aria-label="Token 组成比例">
      <defs><clipPath id="tokBarClip"><rect x="0" y="0" width="${barW}" height="18" rx="9" /></clipPath></defs>
      <g clip-path="url(#tokBarClip)">${rects}</g>
    </svg>
    <div class="token-legend">${legend}</div>
  `;
}
