"""Visible titled links shared by live search and sampled page comparisons."""

import re

from .surfaces import surface_safe

# Take the visible title in an actual list row. Text from the input, a toast,
# the navigation bar, or a recommended link cannot satisfy a positive check.
TITLE_ROWS = r"""() => {
 const ok=e=>e && e.checkVisibility({visibilityProperty:true,opacityProperty:true}) && e.getClientRects().length
   && !e.closest('form,nav,aside,footer,header[role=banner],[role=alert],[role=dialog],[aria-hidden=true],[hidden],[inert]');
 const out=[];
 for (const a of document.querySelectorAll('a[href]')) {
   if(!ok(a)||!a.innerText.trim()||a.hasAttribute("download")||a.origin!==location.origin||a.hash||a.search) continue;
   const keys='h1,h2,h3,h4,h5,[role=heading],[itemprop=name],[itemprop=headline],.title,[class$="-title"],[class$="__title"]';
   const parts=[...a.querySelectorAll(keys)].filter(ok);
   const title = parts.length===1?parts[0]:(a.matches(keys)||a.closest("h1,h2,h3,h4,h5,[role=heading],article,li,tr,[role=row],[role=listitem]")?a:null);
   if(title) out.push([title.innerText.trim().replace(/\s+/g,' '),a.pathname]);
 }
 return {entries:out,busy:[...document.querySelectorAll('[aria-busy=true]')].some(ok)}
}"""


def family(path):
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path) or ".." in path or "//" in path:
        return None
    head, sep, tail = path.rstrip("/").rpartition("/")
    if not sep or not head or not surface_safe(head) or not tail:
        return None
    return head + "/"


def families(values):
    groups = {}
    for title, path in values:
        key = family(path)
        if key and title:
            groups.setdefault(key, []).append((title, path))
    return {
        k: v
        for k, v in groups.items()
        if len(v) >= 2 and len({p for _, p in v}) == len(v)
    }
