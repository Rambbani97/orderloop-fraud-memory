#!/usr/bin/env python3
"""Generate the Fraud M8 phone-rating widget HTML from the 72-item sample.

TRUE BLIND pass (blind_human_rating skill):
  - NO assistant suggestion anywhere ("Saran Jarvis" removed).
  - NO auto score anywhere (no m8_quality_auto lookup at all).
  - Controls start BLANK: number input empty, slider thumb hidden until the
    rater chooses a value, verdict "Belum dipilih", Save disabled until chosen.
  - Rater sees only the item + the 0-100 scale (both ends labelled) + rubric
    + ground-truth collapsible.
  - BILINGUAL from the start: each item shows the INDONESIAN text first; the
    original English sits in a collapsible <details> "Teks asli (Inggris)".
    Translations live in files/m8-rating-fraud/m8-rating-sample-72-id.json
    (blind_id-keyed); the original English sample file is untouched.

Rubric (Fraud): keputusan benar 30, timing 20, penalaran 25, label pattern 15,
pemakaian memori 10; lulus >= 70.

Output: hidden_files/fraud-m8-rating-widget.html  (embedded data, <1MB)
State: window.hatchWidget bridge {scores: {blind_id: 0-100}, idx: int}
"""
import json
from pathlib import Path

GOAL = Path.home() / "workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice"
items = json.loads((GOAL / "files/m8-rating-fraud/m8-rating-sample-72.json").read_text())
items_id = json.loads((GOAL / "files/m8-rating-fraud/m8-rating-sample-72-id.json").read_text())
assert len(items) == 72 and len(items_id) == 72
id_by_blind = {i["blind_id"]: i for i in items_id}
assert [i["blind_id"] for i in items] == [i["blind_id"] for i in items_id]

# Data embedded in the widget: item content only. No run/condition labels,
# no auto scores, no suggestions. Blind ids S-001..S-072 only.
# Indonesian fields are primary; *_en holds the original English.
data = []
for i in items:
    t = id_by_blind[i["blind_id"]]
    data.append(
        {
            "blind_id": i["blind_id"],
            "scenario": t["scenario_text"],
            "agent": t["agent_text"],
            "gt": t["ground_truth_text"],
            "scenario_en": i["scenario_text"],
            "agent_en": i["agent_text"],
            "gt_en": i["ground_truth_text"],
            "text_source": i["text_source"],
            "hitl": bool(i["hitl_pattern_proposed"]),
        }
    )
data_json = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
seed_json = json.dumps({"scores": {}, "idx": 0}, ensure_ascii=False).replace("<", "\\u003c")

HTML = r"""<div id="m8app" style="font-family:system-ui,-apple-system,sans-serif;color:var(--hatch-widget-text);background:var(--hatch-widget-bg);padding:12px;box-sizing:border-box;max-width:640px;margin:0 auto;">
<style>
#m8app .card{background:var(--hatch-widget-surface);border:1px solid var(--hatch-widget-border);border-radius:12px;padding:12px;margin:10px 0}
#m8app .box{background:var(--hatch-widget-surface-muted);border:1px solid var(--hatch-widget-border);border-radius:8px;padding:10px;max-height:180px;overflow:auto;white-space:pre-wrap;font-size:14px;line-height:1.5;margin:6px 0}
#m8app .lbl{font-size:12px;font-weight:700;letter-spacing:.04em;color:var(--hatch-widget-muted);text-transform:uppercase;margin:10px 0 2px}
#m8app button{font-size:16px;padding:12px 16px;border-radius:10px;border:1px solid var(--hatch-widget-border);background:var(--hatch-widget-surface);color:var(--hatch-widget-text);min-height:48px;cursor:pointer}
#m8app button.primary{background:var(--hatch-widget-accent);color:var(--hatch-widget-on-accent);border-color:var(--hatch-widget-accent);font-weight:700}
#m8app button:disabled{opacity:.45}
#m8app .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
#m8app .row button{flex:1}
#m8app .quick button{flex:1;padding:10px 4px;font-size:15px}
#m8app input[type=range]{width:100%;height:36px}
#m8app input[type=range].unset{opacity:.45}
#m8app input[type=range].unset::-webkit-slider-thumb{opacity:0}
#m8app input[type=range].unset::-moz-range-thumb{opacity:0}
#m8app .bar{height:10px;border-radius:6px;background:var(--hatch-widget-surface-muted);overflow:hidden;margin:6px 0}
#m8app .bar>i{display:block;height:100%;background:var(--hatch-widget-accent)}
#m8app details{font-size:14px}
#m8app summary{cursor:pointer;font-weight:600;padding:6px 0}
#m8app .verdict{font-size:18px;font-weight:700;margin:6px 0}
#m8app .note{font-size:13px;color:var(--hatch-widget-muted)}
#m8app .scaleends{display:flex;justify-content:space-between;font-size:13px;color:var(--hatch-widget-muted)}
</style>
<div style="display:flex;justify-content:space-between;align-items:baseline">
<b style="font-size:18px">Rating M8 — 72 item</b>
<span id="prog" style="font-size:14px;color:var(--hatch-widget-muted)"></span>
</div>
<div class="bar"><i id="barfill" style="width:0%"></i></div>
<details><summary>Rubrik (lulus ≥ 70)</summary>
<div style="font-size:14px;line-height:1.6">Keputusan benar 30 · Timing 20 · Penalaran 25 · Label pattern 15 · Pemakaian memori 10.<br>Beri skor total 0–100 sesuai rubrik, dari penilaianmu sendiri. Nilai keputusan dan penalaran agen vs ground truth.</div></details>
<div id="view"></div>
<script>
const ITEMS = __DATA__;
const SEED = __SEED__;
let state = SEED;
let cur = null;
function el(tag, text, cls){ const e=document.createElement(tag); if(text!=null) e.textContent=text; if(cls) e.className=cls; return e; }
function enDetails(text){ const d=document.createElement('details'); d.appendChild(el('summary','Teks asli (Inggris)')); d.appendChild(el('div', text,'box')); return d; }
function load(){ try{ state = window.hatchWidget.getState(SEED) || SEED; }catch(e){} if(!state.scores) state.scores={}; if(state.idx==null) state.idx=0; render(); }
window.addEventListener('hatch-widget-state', function(e){ if(e.detail && e.detail.state){ state=e.detail.state; render(); } });
function persist(){ try{ window.hatchWidget.setState(state); }catch(e){} }
function done(){ return Object.keys(state.scores).length; }
function render(){
  const v=document.getElementById('view'); v.innerHTML='';
  document.getElementById('prog').textContent = done() + '/72 dinilai';
  document.getElementById('barfill').style.width = Math.round(done()/72*100) + '%';
  if(done()>=72){
    const c=el('div',null,'card');
    c.appendChild(el('b','Selesai — 72/72 sudah dinilai.'));
    c.appendChild(el('p','Kabarin Jarvis di chat kalau sudah selesai, nanti Jarvis buka kunci dan hitung hasilnya. Terima kasih, bang.'));
    const b=el('button','Lihat lagi item pertama',''); b.onclick=function(){ state.idx=0; persist(); render(); };
    c.appendChild(b); v.appendChild(c); return;
  }
  if(state.idx<0) state.idx=0; if(state.idx>=ITEMS.length) state.idx=ITEMS.length-1;
  const it=ITEMS[state.idx];
  const saved = state.scores[it.blind_id];
  cur = (saved!=null) ? saved : null;
  const card=el('div',null,'card');
  const head=el('div',null,''); head.style.display='flex'; head.style.justifyContent='space-between';
  head.appendChild(el('b', it.blind_id + '  ·  item ' + (state.idx+1) + '/72'));
  head.appendChild(el('span', saved!=null ? ('Skor tersimpan: ' + saved) : 'Belum dinilai'));
  card.appendChild(head);
  if(it.hitl){
    const n=el('div','Catatan: agen mengajukan pattern ini untuk disimpan ke memori — teks proposalnya ada di bagian keputusan.','note'); card.appendChild(n);
  }
  card.appendChild(el('div','Skenario','lbl')); const sb=el('div', it.scenario,'box'); card.appendChild(sb);
  card.appendChild(enDetails(it.scenario_en));
  card.appendChild(el('div','Keputusan agen yang dinilai','lbl')); const ab=el('div', it.agent,'box'); card.appendChild(ab);
  card.appendChild(enDetails(it.agent_en));
  const det=document.createElement('details'); const sum=el('summary','Ground truth (pembanding)'); det.appendChild(sum);
  det.appendChild(el('div', it.gt)); det.lastChild.style.cssText='font-size:14px;line-height:1.5;margin:4px 0;white-space:pre-wrap';
  det.appendChild(enDetails(it.gt_en));
  card.appendChild(det);
  card.appendChild(el('div','Skor total (0–100)','lbl'));
  const ends=el('div',null,'scaleends');
  ends.appendChild(el('span','0 — tidak bisa dipakai'));
  ends.appendChild(el('span','100 — sempurna'));
  card.appendChild(ends);
  const range=document.createElement('input'); range.type='range'; range.min=0; range.max=100; range.step=1;
  if(saved!=null){ range.value=saved; } else { range.className='unset'; range.value=0; }
  card.appendChild(range);
  const num=document.createElement('input'); num.type='number'; num.min=0; num.max=100; num.placeholder='—';
  if(saved!=null){ num.value=saved; }
  num.style.cssText='width:90px;font-size:18px;padding:8px;border-radius:8px;border:1px solid var(--hatch-widget-border);background:var(--hatch-widget-surface);color:var(--hatch-widget-text)';
  const verdict=el('div','', 'verdict');
  function showVerdict(){
    if(cur==null){ verdict.textContent='Belum dipilih — ketuk angka atau isi skor.'; }
    else { verdict.textContent = cur + ' — ' + (cur>=70 ? 'Lulus' : 'Belum lulus'); }
  }
  function setScore(s){
    s=Math.max(0,Math.min(100,parseInt(s,10)));
    if(isNaN(s)) return;
    cur=s; range.value=s; num.value=s; range.classList.remove('unset'); showVerdict(); saveBtn.disabled=false;
  }
  function clearScore(){
    cur=null; num.value=''; range.classList.add('unset'); showVerdict(); saveBtn.disabled=true;
  }
  range.oninput=function(){ setScore(range.value); };
  num.oninput=function(){ if(num.value===''||num.value==null){ clearScore(); } else { setScore(num.value); } };
  const mid=el('div',null,''); mid.style.cssText='display:flex;gap:10px;align-items:center;margin:6px 0'; mid.appendChild(num); mid.appendChild(verdict); card.appendChild(mid);
  const q=el('div',null,'row quick');
  [0,50,70,85,100].forEach(function(s){ const b=el('button',String(s)); b.onclick=function(){ setScore(s); }; q.appendChild(b); });
  card.appendChild(q); card.appendChild(el('div','Ketuk angka cepat, ketik skor, atau geser slider — lalu simpan.','note'));
  const row=el('div',null,'row');
  const prev=el('button','← Sebelumnya'); prev.disabled = state.idx===0;
  prev.onclick=function(){ state.idx=Math.max(0,state.idx-1); persist(); render(); };
  const saveBtn=el('button', state.idx>=ITEMS.length-1 ? 'Simpan' : 'Simpan & lanjut →','primary');
  saveBtn.disabled = (cur==null);
  saveBtn.onclick=function(){ if(cur==null) return; state.scores[it.blind_id]=cur; if(state.idx<ITEMS.length-1){ state.idx=state.idx+1; } persist(); render(); };
  row.appendChild(prev); row.appendChild(saveBtn); card.appendChild(row);
  const row2=el('div',null,'row');
  const jump=el('button','Ke item yang belum dinilai');
  jump.onclick=function(){ for(let k=0;k<ITEMS.length;k++){ if(state.scores[ITEMS[k].blind_id]==null){ state.idx=k; persist(); render(); return; } } };
  row2.appendChild(jump); card.appendChild(row2);
  v.appendChild(card);
  showVerdict();
}
load();
</script></div>
"""
HTML = HTML.replace("__DATA__", data_json).replace("__SEED__", seed_json)
out = GOAL / "hidden_files/fraud-m8-rating-widget.html"
out.write_text(HTML, encoding="utf-8")
print("wrote", out, len(HTML), "bytes")
# verification: embedded data carries only the allowed keys (no run/condition/
# saran/score fields); no suggestion or auto-score markers in the HTML.
# NOTE: bare "saran"/"fraud" are NOT checked — the words occur legitimately
# inside domain prose ("menyarankan", "fraud pattern"); the '"saran"' JSON-key
# check and the run-id checks below are the real leak tests.
EXPECTED_KEYS = {"blind_id", "scenario", "agent", "gt",
                 "scenario_en", "agent_en", "gt_en", "text_source", "hitl"}
assert all(set(d.keys()) == EXPECTED_KEYS for d in data), "unexpected data keys"
assert all(d[k].strip() for d in data for k in EXPECTED_KEYS - {"blind_id", "text_source", "hitl"}), "empty field in widget data"
txt = out.read_text()
for marker in ('"BASE1"', '"BASE2"', '"BASE3"', '"FRAUD1"', '"FRAUD2"', '"FRAUD3"',
               '"condition"', '"saran"', "m8_quality_auto", "Saran Jarvis"):
    assert marker not in txt, f"leak: {marker}"
assert "range.className='unset'" in txt and "cur = (saved!=null) ? saved : null" in txt
print("widget checks: no run/condition labels, no saran, no auto scores, blank-start logic present")
print("size <1MB:", len(HTML) < 1_000_000)
