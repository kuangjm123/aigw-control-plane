// Data Plane Nodes & Configuration Revisions Tab (Admin).

import { api } from '../core/api.js';
import { esc, formatTimestamp } from '../core/format.js';
import { state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal, showContentModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';

export function createNodesTab({ onRefreshBootstrap }) {
  let rootEl = null;
  let nodesCache = [];

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('server')}<span>go-voy 数据面节点同步状态</span></h3>
            <p class="panel-subtitle">实时查看数据面 ADS 节点连接、TypeURL ACK/NACK 摘要与最近心跳。</p>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-nodes-action="refresh">
            ${icon('refresh', 'icon-sm')} 刷新节点
          </button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Node ID</th>
                <th>Peer 身份</th>
                <th>状态</th>
                <th>TypeURL ACK / NACK</th>
                <th>最近心跳</th>
              </tr>
            </thead>
            <tbody id="tblNodes"></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('rotateCw')}<span>配置修订历史 (Revisions)</span></h3>
            <p class="panel-subtitle">支持一键回滚至任意历史配置快照，数据面通过 xDS 增量自动同步。</p>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Revision</th>
                <th>来源</th>
                <th>操作人</th>
                <th>摘要</th>
                <th>时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody id="tblRevs"></tbody>
          </table>
        </div>
      </div>
    `;

    el.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-nodes-action]');
      if (!btn) return;
      const act = btn.dataset.nodesAction;
      if (act === 'refresh') {
        await load();
        showToast('已刷新节点与修订列表');
      } else if (act === 'inspectNode') {
        const node = nodesCache.find((n) => n.node_id === btn.dataset.nodeId);
        if (!node) return;
        showContentModal({
          title: `节点 TypeURL 同步详情 — ${node.node_id}`,
          bodyHTML: `<pre>${esc(JSON.stringify(node.type_states || {}, null, 2))}</pre>`,
          large: true,
        });
      } else if (act === 'rollback') {
        const rev = btn.dataset.rev;
        const ok = await confirmModal({
          title: `回滚至修订版本 #${rev}`,
          message: `确认将整个控制面配置回滚至修订版本 #${rev} 并立即下发至所有在线数据面节点？`,
          confirmText: '确认回滚',
          danger: true,
        });
        if (!ok) return;
        try {
          await api('POST', `/api/v1/revisions/${encodeURIComponent(rev)}/rollback`, {});
          showToast('已回滚至 #' + rev);
          await onRefreshBootstrap();
          await load();
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });
  }

  function renderTypeStateSummary(node) {
    const entries = Object.entries(node.type_states || {});
    if (entries.length === 0) return '<span class="muted">暂无订阅状态</span>';
    const badges = entries
      .slice(0, 4)
      .map(([typeUrl, st]) => {
        const shortName = typeUrl.split('/').pop() || typeUrl;
        const hasErr = st && (st.last_error || st.nack_count > 0);
        return `<span class="badge ${hasErr ? 'err' : 'ok'}">${esc(shortName)}</span>`;
      })
      .join('');
    return `<div class="cell-actions">
      ${badges}
      <button type="button" class="btn btn-ghost btn-xs" data-nodes-action="inspectNode" data-node-id="${esc(node.node_id)}">查看 JSON (${entries.length})</button>
    </div>`;
  }

  async function load() {
    if (!rootEl) return;
    const [nodes, revs] = await Promise.all([
      api('GET', '/api/v1/nodes').catch(() => []),
      api('GET', '/api/v1/revisions').catch(() => []),
    ]);
    nodesCache = nodes || [];
    state.onlineNodesCount = nodesCache.filter((n) => n.connected).length;

    rootEl.querySelector('#tblNodes').innerHTML =
      nodesCache
        .map(
          (n) => `<tr>
            <td><strong>${esc(n.node_id)}</strong></td>
            <td><code>${esc(n.peer_identity || '-')}</code></td>
            <td><span class="badge ${n.connected ? 'ok' : 'err'}"><span class="badge-dot ${n.connected ? 'live' : ''}"></span>${n.connected ? 'ONLINE' : 'OFFLINE'}</span></td>
            <td>${renderTypeStateSummary(n)}</td>
            <td class="num">${esc(formatTimestamp(n.last_seen_at))}</td>
          </tr>`
        )
        .join('') || '<tr><td colspan="5"><div class="empty-state"><div class="empty-state-title">暂无数据面节点记录</div></div></td></tr>';

    rootEl.querySelector('#tblRevs').innerHTML =
      (revs || [])
        .map(
          (r) => `<tr>
            <td class="num"><strong>#${esc(r.revision)}</strong></td>
            <td><span class="badge neutral">${esc(r.source)}</span></td>
            <td><code>${esc(r.actor)}</code></td>
            <td>${esc(r.summary)}</td>
            <td class="num">${esc(formatTimestamp(r.created_at))}</td>
            <td><button type="button" class="btn btn-secondary btn-xs" data-nodes-action="rollback" data-rev="${esc(r.revision)}">${icon('rotateCw', 'icon-sm')} 回滚</button></td>
          </tr>`
        )
        .join('') || '<tr><td colspan="6"><div class="empty-state"><div class="empty-state-title">暂无修订历史</div></div></td></tr>';
  }

  return { mount, render: () => {}, load };
}
