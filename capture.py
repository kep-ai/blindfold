"""Turn a live Playwright page into a raw shared.types.Observation.

The Observation never leaves the process: it goes to the redactor and nowhere else.
"""
from __future__ import annotations

from urllib.parse import urlparse

from shared.types import BBox, DomElement, Observation

_JS = r"""
() => {
  const sx = window.scrollX, sy = window.scrollY;
  const vis = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none' && s.opacity !== '0';
  };
  const uniqueId = (el) => el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1;
  const path = (el) => {
    const parts = [];
    while (el && el.nodeType === 1 && el !== document.documentElement) {
      if (uniqueId(el)) { parts.unshift('#' + CSS.escape(el.id)); break; }
      let p = el.tagName.toLowerCase();
      const parent = el.parentElement;
      if (parent) {
        const sibs = [...parent.children].filter(c => c.tagName === el.tagName);
        if (sibs.length > 1) p += ':nth-of-type(' + (sibs.indexOf(el) + 1) + ')';
      }
      parts.unshift(p);
      el = parent;
    }
    return parts.join(' > ');
  };
  const own = (el) => [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent.trim()).filter(Boolean).join(' ');
  const FORM = new Set(['INPUT', 'SELECT', 'TEXTAREA']);
  const dom = [];
  for (const el of document.body.querySelectorAll('*')) {
    if (['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(el.tagName) || !vis(el)) continue;
    const tag = el.tagName.toLowerCase();
    let text = '';
    if (FORM.has(el.tagName)) text = el.getAttribute('aria-label') || el.getAttribute('placeholder') || '';
    else if (tag === 'img') text = el.getAttribute('alt') || '';
    else if (tag === 'button' || tag === 'label' || tag === 'a') text = (el.innerText || '').trim();
    else text = own(el);
    if (!text && !FORM.has(el.tagName) && tag !== 'img') continue;
    const r = el.getBoundingClientRect();
    dom.push({
      selector: path(el), tag, text,
      value: FORM.has(el.tagName) && el.type !== 'checkbox' && el.type !== 'radio' ? (el.value || '') : '',
      input_type: el.type && FORM.has(el.tagName) ? el.type : '',
      autocomplete: el.getAttribute('autocomplete') || '',
      name: el.getAttribute('name') || '', element_id: el.id || '',
      bbox: { x: r.left + sx, y: r.top + sy, w: r.width, h: r.height },
    });
  }
  const walk = (el, depth) => {
    if (!vis(el) || ['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(el.tagName)) return null;
    const tag = el.tagName.toLowerCase();
    const node = { tag, role: el.getAttribute('role') || '' };
    const name = el.getAttribute('aria-label') || (FORM.has(el.tagName) ? '' : own(el));
    if (name) node.name = name.slice(0, 200);
    if (FORM.has(el.tagName)) { node.type = el.type || ''; node.value = el.type === 'checkbox' ? '' : (el.value || ''); }
    if (depth < 8) {
      const kids = [...el.children].map(c => walk(c, depth + 1)).filter(Boolean);
      if (kids.length) node.children = kids;
    }
    return node;
  };
  return { dom, tree: walk(document.body, 0), text: document.body.innerText, origin: location.origin };
}
"""


def origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def capture(page, session_id: str) -> Observation:
    data = page.evaluate(_JS)
    png = page.screenshot(full_page=True)
    dom = [
        DomElement(
            selector=d["selector"], tag=d["tag"], text=d["text"], value=d["value"],
            input_type=d["input_type"], autocomplete=d["autocomplete"], name=d["name"],
            element_id=d["element_id"], bbox=BBox(**d["bbox"]),
        )
        for d in data["dom"]
    ]
    return Observation(
        session_id=session_id,
        url=page.url,
        origin=origin_of(page.url),
        screenshot_png=png,
        page_text=data["text"],
        dom=dom,
        accessibility_tree=data["tree"] or {},
    )
