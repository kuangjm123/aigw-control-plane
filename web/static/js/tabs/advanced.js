// Advanced SDS Secrets & Raw Routing Snapshot Tab (Admin).

import { api } from '../core/api.js';
import { esc } from '../core/format.js';
import { roleFlags, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal } from '../ui/modal.js';
import { copyText, showToast } from '../ui/toast.js';

export function createAdvancedTab() {
  let rootEl = null;

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('lock')}<span>底层密钥托管库 (SDS) — 高级操作</span></h3>
            <p class="panel-subtitle">直接管理 TLS 证书、CA 信任链、VK_HMAC 签名密钥或原始加密凭证。</p>
          </div>
        </div>

        <div class="row mb-sm">
          <label for="secTeam" class="sr-only">密钥归属作用域</label>
          <select id="secTeam" class="input-inline"></select>
          <label for="secName" class="sr-only">密钥名称</label>
          <input id="secName" class="input-inline" type="text" placeholder="名称 (如 sds/vk-hmac-v1)" />
          <label for="secKind" class="sr-only">密钥类型</label>
          <select id="secKind" class="input-inline">
            <option value="GENERIC">GENERIC</option>
            <option value="TLS_CERTIFICATE">TLS_CERTIFICATE</option>
            <option value="VALIDATION_CONTEXT">VALIDATION_CONTEXT</option>
          </select>
          <label for="secPurpose" class="sr-only">密钥用途</label>
          <select id="secPurpose" class="input-inline">
            <option value="PROVIDER_CREDENTIAL">PROVIDER_CREDENTIAL</option>
            <option value="VK_HMAC">VK_HMAC</option>
            <option value="LISTENER_TLS">LISTENER_TLS</option>
            <option value="UPSTREAM_TLS">UPSTREAM_TLS</option>
            <option value="CLIENT_CA">CLIENT_CA</option>
          </select>
          <label for="secValue" class="sr-only">密钥明文</label>
          <input id="secValue" class="input-inline input-wide" type="password" placeholder="密钥明文 (GENERIC)" />
          <button type="button" class="btn btn-primary" data-adv-action="putSecret">加密保存</button>
        </div>

        <div id="secPEMFields" class="form-grid hidden mt-sm">
          <div class="form-item">
            <label for="secCertPEM">Cert PEM / CA PEM</label>
            <textarea id="secCertPEM" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
          </div>
          <div class="form-item" id="secKeyPEMWrap">
            <label for="secKeyPEM">Private Key PEM (TLS_CERTIFICATE)</label>
            <textarea id="secKeyPEM" rows="3" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
          </div>
        </div>

        <div class="table-wrap mt-md">
          <table>
            <thead>
              <tr>
                <th>名称</th>
                <th>归属</th>
                <th>类型</th>
                <th>用途</th>
                <th>版本</th>
                <th>SHA-256 摘要</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody id="tblSecrets"></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('fileCode')}<span>底层 Clusters / ProviderPools / Routes 原始配置（只读排查）</span></h3>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-adv-action="copyDump">
            ${icon('copy', 'icon-sm')} 复制 JSON
          </button>
        </div>
        <pre id="routingDump">{}</pre>
      </div>
    `;

    el.querySelector('#secTeam').addEventListener('change', loadSecrets);
    el.querySelector('#secKind').addEventListener('change', syncKindFields);
    el.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-adv-action]');
      if (!btn) return;
      const act = btn.dataset.advAction;
      try {
        if (act === 'putSecret') {
          const team = el.querySelector('#secTeam').value;
          const kind = el.querySelector('#secKind').value;
          const path = team ? `/api/v1/teams/${encodeURIComponent(team)}/secrets` : '/api/v1/secrets';
          const payload = {
            name: el.querySelector('#secName').value.trim(),
            kind,
            purpose: el.querySelector('#secPurpose').value,
          };
          if (kind === 'TLS_CERTIFICATE') {
            payload.cert_pem = el.querySelector('#secCertPEM').value;
            payload.key_pem = el.querySelector('#secKeyPEM').value;
          } else if (kind === 'VALIDATION_CONTEXT') {
            payload.ca_pem = el.querySelector('#secCertPEM').value;
          } else {
            payload.value = el.querySelector('#secValue').value;
          }
          await api('POST', path, payload);
          el.querySelector('#secValue').value = '';
          el.querySelector('#secCertPEM').value = '';
          el.querySelector('#secKeyPEM').value = '';
          showToast('密钥已加密保存');
          await loadSecrets();
        } else if (act === 'deleteSecret') {
          const name = btn.dataset.name;
          const ownerTeam = btn.dataset.team || '';
          const ok = await confirmModal({
            title: `删除底层密钥 ${name}`,
            message: '删除后依赖该密钥的提供方或监听证书可能失效，确认删除吗？',
            confirmText: '确认删除',
            danger: true,
          });
          if (!ok) return;
          const encName = String(name).split('/').map(encodeURIComponent).join('/');
          const path = ownerTeam
            ? `/api/v1/teams/${encodeURIComponent(ownerTeam)}/secrets/${encName}`
            : `/api/v1/secrets/${encName}`;
          await api('DELETE', path);
          showToast('密钥已删除');
          await loadSecrets();
        } else if (act === 'copyDump') {
          await copyText(el.querySelector('#routingDump').textContent, '原始路由 JSON', btn);
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
  }

  function syncKindFields() {
    const kind = rootEl.querySelector('#secKind').value;
    const isPEM = kind === 'TLS_CERTIFICATE' || kind === 'VALIDATION_CONTEXT';
    rootEl.querySelector('#secValue').classList.toggle('hidden', isPEM);
    rootEl.querySelector('#secPEMFields').classList.toggle('hidden', !isPEM);
    rootEl.querySelector('#secKeyPEMWrap').classList.toggle('hidden', kind !== 'TLS_CERTIFICATE');
  }

  async function loadSecrets() {
    if (!rootEl || !roleFlags().isAdmin) return;
    const team = rootEl.querySelector('#secTeam').value;
    const path = team ? `/api/v1/teams/${encodeURIComponent(team)}/secrets` : '/api/v1/secrets';
    const secrets = (await api('GET', path).catch(() => [])) || [];
    rootEl.querySelector('#tblSecrets').innerHTML =
      secrets
        .map(
          (s) => `<tr>
            <td><code>${esc(s.name)}</code></td>
            <td>${s.owner_team_id ? `<span class="badge info">${esc(s.owner_team_id)}</span>` : '<span class="badge warn">平台全局</span>'}</td>
            <td><span class="badge neutral">${esc(s.kind)}</span></td>
            <td>${esc(s.purpose)}</td>
            <td class="num">v${s.active_version}</td>
            <td><code>${esc((s.payload_sha256 || '').slice(0, 12))}…</code></td>
            <td><button type="button" class="btn btn-danger btn-xs" data-adv-action="deleteSecret" data-name="${esc(s.name)}" data-team="${esc(s.owner_team_id || '')}">${icon('trash', 'icon-sm')} 删除</button></td>
          </tr>`
        )
        .join('') || '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">当前作用域暂无密钥</div></div></td></tr>';
  }

  function render() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();
    const sel = rootEl.querySelector('#secTeam');
    const prev = sel.value;
    sel.innerHTML =
      (f.isAdmin ? '<option value="">平台全局密钥</option>' : '') +
      state.teams.map((t) => `<option value="${esc(t.team_id)}">团队专属: ${esc(t.team_id)}</option>`).join('');
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
  }

  async function load() {
    render();
    if (!roleFlags().isAdmin) return;
    const [, clusters, pools, routes] = await Promise.all([
      loadSecrets(),
      api('GET', '/api/v1/clusters').catch(() => []),
      api('GET', '/api/v1/provider-pools').catch(() => []),
      api('GET', '/api/v1/routes').catch(() => []),
    ]);
    rootEl.querySelector('#routingDump').textContent = JSON.stringify(
      { clusters, provider_pools: pools, routes },
      null,
      2
    );
  }

  return { mount, render, load };
}
