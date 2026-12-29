"""Compare the same first-party article or schedule across fresh sessions.

Never return raw headings, prose, date strings or user values. An equal pair of
observations establishes only the sampled layout and content, not a requirement,
a permission guarantee or proof of a business transition.
"""

from __future__ import annotations

import re

from ..verifyagent.schema import digest

BROWSER = r"""() => {
  const visible = e => e.checkVisibility({visibilityProperty:true,opacityProperty:true})
   && e.getClientRects().length
   && !e.closest('nav,aside,footer,dialog,form,template,[hidden],[inert],[aria-hidden=true],'+
      '[contenteditable],[role=alert],[role=dialog],[role=status],[role=banner],[role=navigation],'+
      '[role=complementary],[role=menu],[aria-live],.alert,.notice,.toast,.breadcrumb,.pagination');
  const text = e => e.innerText.trim().replace(/\s+/g,' ');
  if(document.contentType!=='text/html'||document.visibilityState==='prerender'||
     [...document.querySelectorAll('input[type=password]')].some(e=>e.checkVisibility()&&e.getClientRects().length)||
     [...document.querySelectorAll('input[type=password],[aria-busy=true],[role=progressbar]')].some(visible))return;
  let roots = [...document.querySelectorAll('main,[role=main]')].filter(visible);
  if(!roots.length) roots = [...document.querySelectorAll('article')].filter(visible);
  if(roots.length!==1)return;
  const main=roots[0];
  const title=[...main.querySelectorAll('h1,[role=heading][aria-level="1"]')].filter(visible);
  if(title.length!==1 || title[0].querySelector('input,textarea,select,button,a[download]'))return;
  const heading=text(title[0]);
  if(!heading||heading.length<2)return;
  const out=[];
  for(const n of main.querySelectorAll('p,time,h2,h3,[role=heading][aria-level="2"],dt,dd,blockquote,pre')) {
    if(!visible(n)||!(title[0].compareDocumentPosition(n)&Node.DOCUMENT_POSITION_FOLLOWING)||
       n.closest('table,button,label,header,figure')||n.querySelector('input,select,textarea,button,[contenteditable],form')||
       n.parentElement?.closest('p,blockquote,dd,dt,pre,h2,h3'))continue;
    const value=text(n);
    if(!value||value===heading||n.querySelector('a[download], [aria-hidden=true], [role=alert]'))continue;
    let type=({P:'paragraph',TIME:'time',H2:'heading',H3:'heading',DT:'term',DD:'definition',
              BLOCKQUOTE:'quotation',PRE:'code'})[n.tagName]||'heading';
    const style=getComputedStyle(n);
    const onlyChild=n.children.length===1?n.children[0]:null;
    const full=onlyChild && visible(onlyChild) && text(onlyChild)===value;
    const weight=parseInt((full?getComputedStyle(onlyChild):style).fontWeight);
    const emph=!![...n.querySelectorAll('strong,b')].some(el=>visible(el)&&text(el)&&parseInt(getComputedStyle(el).fontWeight)>=600);
    out.push({kind:type,value,weight,emph,time:!!(n.matches("time")||[...n.querySelectorAll("time")].some(visible))});
  }
  return {heading,rows:out};
}"""


# BEGIN VISIBLE SAMPLE
VISIBLE_GUIDE = (
    "compare_content 可在本页用主读者、另一身份、另一身份、主读者四次独立复查正文。"
    "baseline 的 blocks 为可见正文块数，first 为首块类型，times 为带时间标签的块数，"
    "emphasis 为含加粗内容的块序号，从 1 开始。仅记录摘要，不能猜测原文或把顺序等同语义。"
    "适合核对有明确要求的页面内容、展现或跨身份差异，不能用于代替编辑或提交。"
)


def visible_shape(value):
    if (
        type(value) is not dict
        or set(value) != {"heading", "blocks"}
        or type(value["blocks"]) is not list
        or len(value["blocks"]) < 2
    ):
        return False

    def sha(v):
        return type(v) is str and bool(re.fullmatch("[a-f0-9]{64}", v))

    types = {"paragraph", "time", "heading", "term", "definition", "quotation", "code"}
    if not sha(value["heading"]):
        return False
    seen = set()
    for b in value["blocks"]:
        if (
            type(b) is not dict
            or set(b) != {"kind", "text", "weight", "emph", "time"}
            or not sha(b["text"])
            or b["text"] == value["heading"]
            or type(b["kind"]) is not str
            or b["kind"] not in types
            or type(b["weight"]) is not int
            or not 1 <= b["weight"] <= 1000
            or type(b["emph"]) is not bool
            or type(b["time"]) is not bool
            or b["kind"] == "time"
            and not b["time"]
        ):
            return False
        seen.add(b["text"])
    return len(seen) >= 2 and any(
        x["kind"] not in ("heading", "term") for x in value["blocks"]
    )


def visible_summary(data):
    if not visible_shape(data):
        return None
    return {
        "fingerprint": digest(data),
        "blocks": len(data["blocks"]),
        "first": data["blocks"][0]["kind"],
        "times": sum(x["time"] for x in data["blocks"]),
        "emphasis": [
            i
            for i, x in enumerate(data["blocks"], 1)
            if x["weight"] >= 600 or x["emph"]
        ],
    }


def visible_candidates(prompt):
    # Project shape and positions only. Keep the complete fingerprints in the
    # original offer and the archived reads, never multiply them by actor in the prompt.
    for k, option in list(prompt["choices"].items()):
        if option["kind"] == "compare_content":
            prompt["choices"][k] = dict(
                option, baseline=visible_summary(option["baseline"])
            )


# END VISIBLE SAMPLE


async def profile(page):
    raw = await page.evaluate(BROWSER)
    if not raw:
        return None
    profile = {
        "heading": digest(raw["heading"]),
        "blocks": [
            dict(
                text=digest(b["value"]),
                **{k: b[k] for k in ("kind", "weight", "emph", "time")},
            )
            for b in raw["rows"]
        ],
    }
    return profile if visible_shape(profile) else None
