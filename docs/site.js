(() => {
  'use strict';
  const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)], root = document.documentElement;
  const el = (tag, props) => Object.assign(document.createElement(tag), props);

  $('#theme').onclick = () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('azapicall-theme', root.dataset.theme); } catch { /* storage blocked */ }
  };

  // menu: mark the current page; on small screens it opens with the button
  const file = p => p.split('/').pop().replace(/\.html$/, '') || 'index', nav = $('#nav'), menu = $('#menu'), area = $('.scroll');
  $$('#nav a').forEach(a => { if (a.host === location.host && file(a.pathname) === file(location.pathname)) a.setAttribute('aria-current', 'page'); });
  const open = on => { nav.classList.toggle('open', on); menu.setAttribute('aria-expanded', on); };
  menu.onclick = () => open(!nav.classList.contains('open'));
  addEventListener('keydown', e => { if (e.key === 'Escape') open(false); });
  area.addEventListener('click', () => open(false));

  // wide tables scroll on their own; code gets a copy button
  $$('main table').forEach(t => { const w = el('div', { className: 'table' }); t.replaceWith(w); w.append(t); });
  $$('main pre').forEach(pre => {
    const w = el('div', { className: 'code' }), b = el('button', { type: 'button', textContent: 'Copy' }), text = pre.textContent.trimEnd();
    pre.replaceWith(w); w.append(pre);
    if (!navigator.clipboard) return;
    b.onclick = async () => {
      try { await navigator.clipboard.writeText(text); b.textContent = 'Copied'; } catch { b.textContent = 'Failed'; }
      setTimeout(() => { b.textContent = 'Copy'; }, 1500);
    };
    w.append(b);
  });

  // no line break inside short code, for example after the hyphen of a parameter
  $$('main :not(pre) > code').forEach(c => { if (c.textContent.length < 32) c.style.whiteSpace = 'nowrap'; });

  // "On this page"
  const heads = $$('main h2[id], main h3[id]'), toc = $('#toc'), links = new Map();
  heads.forEach(h => {
    const text = h.textContent, a = el('a', { href: '#' + h.id, textContent: text, className: h.tagName === 'H3' ? 'sub' : '' });
    links.set(h, a); toc.append(a);
    const link = el('a', { href: '#' + h.id, className: 'anchor', textContent: '#' });
    link.setAttribute('aria-label', 'Link to "' + text + '"'); h.append(link);
  });
  toc.hidden = heads.length < 2;
  const mark = () => {
    const end = area.scrollTop > 0 && area.scrollTop + area.clientHeight >= area.scrollHeight - 4;
    const now = end ? heads.at(-1) : heads.filter(h => h.getBoundingClientRect().top < 130).at(-1);
    links.forEach((a, h) => a.classList.toggle('on', h === now));
  };
  area.addEventListener('scroll', mark, { passive: true });
  mark();
  // the text scrolls inside the page, so focus it: the arrow and page keys work at once
  if (!location.hash) area.focus({ preventScroll: true });
})();
