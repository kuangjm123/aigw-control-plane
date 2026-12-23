// Embedded AI Web Chat Tab + credential bridge contract to /deepseek-chat/.

import { state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { showToast } from '../ui/toast.js';

export function writeWebChatCredentials({ token, team = '', model = '' }) {
  try {
    localStorage.setItem('aigw:chat-vk', token);
    localStorage.setItem('chat-demo:api-key', token);
    if (team) {
      localStorage.setItem('aigw:chat-team', team);
      document.cookie = 'aigw_chat_team=' + encodeURIComponent(team) + '; path=/deepseek-chat; SameSite=Lax';
    } else {
      localStorage.removeItem('aigw:chat-team');
      document.cookie = 'aigw_chat_team=; path=/deepseek-chat; max-age=0; SameSite=Lax';
    }
    if (model) {
      document.cookie = 'aigw_chat_model=' + encodeURIComponent(model) + '; path=/deepseek-chat; SameSite=Lax';
    }
  } catch {
    // ignore storage quota or privacy restrictions
  }
}

export function launchWebChatWithVK(vkInfo, newWindow, onNavigate) {
  if (!vkInfo || !vkInfo.token) {
    showToast('请先签发或选择一个 VirtualKey', 'err');
    return;
  }
  state.lastIssuedVK = {
    token: vkInfo.token,
    team: vkInfo.team || '',
    model: vkInfo.model || '',
  };
  writeWebChatCredentials(state.lastIssuedVK);

  if (newWindow) {
    window.open('/deepseek-chat/', '_blank', 'noopener');
    return;
  }
  onNavigate('webchat');
  const frame = document.getElementById('webchatFrame');
  if (frame) frame.setAttribute('src', '/deepseek-chat/?t=' + Date.now());
  showToast('已将该 VirtualKey 注入 AI 网页版');
}

export function createWebChatTab() {
  let rootEl = null;

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="webchat-bar">
        <div class="row row-gap-sm">
          ${icon('messageSquare')}
          <span><strong>内嵌 AI 网页版对话</strong> · 全部请求携带 <code>VirtualKey (vk_...)</code> 经由数据面转发与鉴权</span>
        </div>
        <div class="row row-gap-sm">
          <button type="button" class="btn btn-secondary btn-sm" data-webchat-action="reload">
            ${icon('refresh', 'icon-sm')} 重新加载
          </button>
          <a class="btn btn-primary btn-sm" href="/deepseek-chat/" target="_blank" rel="noopener">
            ${icon('externalLink', 'icon-sm')} 全屏独立窗口打开
          </a>
        </div>
      </div>
      <iframe id="webchatFrame" class="webchat-iframe" title="AI Web Chat"></iframe>
    `;

    el.addEventListener('click', (e) => {
      if (e.target.closest('[data-webchat-action="reload"]')) {
        const frame = el.querySelector('#webchatFrame');
        if (frame) frame.setAttribute('src', '/deepseek-chat/?t=' + Date.now());
      }
    });
  }

  function load() {
    if (!rootEl) return;
    const frame = rootEl.querySelector('#webchatFrame');
    if (frame && !frame.getAttribute('src')) {
      frame.setAttribute('src', '/deepseek-chat/');
    }
  }

  return { mount, render: () => {}, load };
}
