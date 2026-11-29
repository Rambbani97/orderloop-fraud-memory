#!/usr/bin/env python3
"""Translate the 72-item Fraud M8 sample (English -> Indonesian) via Gemini.

Reads files/m8-rating-fraud/m8-rating-sample-72.json, translates three fields
per item (scenario_text, agent_text, ground_truth_text) in batches of 6 via
the custom.gemini helper (gemini-3.5-flash-lite, temperature 0), and writes
files/m8-rating-fraud/m8-rating-sample-72-id.json in the same item order.

Rules enforced in the prompt AND verified afterwards:
  - names, scenario IDs (P1A, D-01, U-09), pattern codes (P1..P8), IPs,
    fingerprints (fp-xxxx), emails, numbers/amounts (incl. "$2,480" verbatim),
    step numbers, channel/type codes stay EXACTLY as written;
  - decision verbs translated: BLOCK -> BLOKIR, ALLOW -> IZINKAN;
    label takeover -> pengambilalihan akun, legitimate -> legitim.
Verification: for every field, the multiset of "exact tokens" (IPs,
fingerprints, emails, UUIDs, $ amounts, digit groups, scenario/pattern
codes) must be identical EN vs ID. A batch that fails JSON parsing, key
match, or the token check is retried once, then split into smaller batches.
Progress is checkpointed to hidden_files/fraud-m8-translation-progress.json
so a re-run resumes instead of re-translating.
"""
import json, re, subprocess, sys, time
from collections import Counter
from pathlib import Path

GOAL = Path.home() / "workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice"
SAMPLE = GOAL / "files/m8-rating-fraud/m8-rating-sample-72.json"
OUT = GOAL / "files/m8-rating-fraud/m8-rating-sample-72-id.json"
PROGRESS = GOAL / "hidden_files/fraud-m8-translation-progress.json"
CLIENT = Path.home() / "workspace/custom-connectors/custom.gemini/bin/client.py"
MODEL = "gemini-3.5-flash-lite"
BATCH = 6
PAUSE_S = 10

TOKEN_RE = re.compile(
    r"\d+\.\d+\.\d+\.\d+"          # IP
    r"|fp-[0-9a-f]+"               # fingerprint
    r"|[\w.+-]+@[\w-]+\.[\w.]+"    # email
    r"|\$[\d,]+(?:\.\d+)?"         # $ amount
    r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"  # UUID
    r"|\b(?:P[1-8][A-C]|D-0[1-3]|U-0[1-9])\b"  # scenario id
    r"|\bP[1-8]\b"                 # pattern code
    r"|\d{1,3}(?:,\d{3})+(?:\.\d+)?"  # thousands-grouped number (2,750)
    r"|\b\d+(?:\.\d+)?\b"          # plain number (word boundary: no bare commas, no trailing-comma fragments)
)

def exact_tokens(text):
    return Counter(TOKEN_RE.findall(text or ""))

def call_gemini(prompt):
    cp = subprocess.run(
        [sys.executable, str(CLIENT), "generate", "--model", MODEL,
         "--prompt", prompt, "--temperature", "0"],
        capture_output=True, text=True, timeout=120)
    if cp.returncode != 0:
        raise RuntimeError(f"gemini client exit {cp.returncode}: {cp.stderr[:300]} {cp.stdout[:300]}")
    return json.loads(cp.stdout)["text"]

def strip_fences(text):
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else t[3:]
        if t.rstrip().endswith("```"):
            t = t.rstrip()[:-3]
    return t.strip()

INSTRUCTIONS = (
    "Terjemahkan teks-teks berikut dari Bahasa Inggris ke Bahasa Indonesia yang natural dan setia, "
    "kalimat per kalimat. Input dan output sama-sama objek JSON: kunci luar adalah blind_id, tiap nilai "
    "adalah objek dengan kunci \"scenario\", \"agent\", \"ground_truth\". Kembalikan HANYA objek JSON itu, "
    "tanpa pagar kode markdown dan tanpa teks lain.\n"
    "ATURAN PENTING — pertahankan PERSIS (jangan diterjemahkan, jangan diubah formatnya): nama orang dan "
    "perusahaan; ID skenario (P1A, D-01, U-09, dst.); kode pattern (P1 sampai P8); alamat IP; fingerprint "
    "(fp-xxxx); alamat email; semua angka dan jumlah uang (mis. \"$2,480\" tetap \"$2,480\", jangan diubah "
    "ke format Indonesia); nomor langkah; kode channel/type (mis. login/login_failed); istilah teknis bila "
    "ragu padanannya (2FA, device fingerprint, credential stuffing, payout, dsb.).\n"
    "Tulis SEMUA angka sebagai angka (mis. \"6\", \"langkah 4\") — JANGAN dieja sebagai kata (jangan tulis "
    "\"enam\" untuk 6, jangan tulis \"keempat\" untuk 4). Jangan menghilangkan angka apa pun dari daftar "
    "atau urutan.\n"
    "Terjemahkan kata kerja keputusan: BLOCK menjadi BLOKIR, ALLOW menjadi IZINKAN. Label \"takeover\" "
    "menjadi \"pengambilalihan akun\", \"legitimate\" menjadi \"legitim\". Jangan menambah, menghapus, atau "
    "mengubah makna kalimat apa pun.\n"
    "INPUT JSON:\n"
)

EMPHASIS = (
    "\nPERHATIAN: percobaan sebelumnya GAGAL verifikasi karena ada angka yang hilang atau dieja sebagai "
    "kata. Pastikan SEMUA angka dari teks asli muncul kembali sebagai angka (bukan kata) dalam "
    "terjemahan, dengan nilai yang sama persis.\n"
)

def translate_batch(units, extra_note=""):
    payload = {bid: {"scenario": u["scenario_text"], "agent": u["agent_text"],
                     "ground_truth": u["ground_truth_text"]} for bid, u in units.items()}
    text = call_gemini(INSTRUCTIONS + extra_note + json.dumps(payload, ensure_ascii=False))
    out = json.loads(strip_fences(text))
    if set(out) != set(units):
        raise ValueError(f"key mismatch: got {sorted(out)} want {sorted(units)}")
    for bid, fields in out.items():
        if set(fields) != {"scenario", "agent", "ground_truth"}:
            raise ValueError(f"{bid}: field mismatch {sorted(fields)}")
        src = units[bid]
        for fkey, skey in (("scenario", "scenario_text"), ("agent", "agent_text"),
                           ("ground_truth", "ground_truth_text")):
            if not fields[fkey] or not fields[fkey].strip():
                raise ValueError(f"{bid}.{fkey}: empty translation")
            if exact_tokens(src[skey]) != exact_tokens(fields[fkey]):
                raise ValueError(
                    f"{bid}.{fkey}: exact-token mismatch\n EN {exact_tokens(src[skey])}\n ID {exact_tokens(fields[fkey])}")
    return out

def translate_lenient(units):
    """Parse the model's JSON without the exact-token check (last resort;
    caller must flag the item for manual review)."""
    payload = {bid: {"scenario": u["scenario_text"], "agent": u["agent_text"],
                     "ground_truth": u["ground_truth_text"]} for bid, u in units.items()}
    text = call_gemini(INSTRUCTIONS + EMPHASIS + json.dumps(payload, ensure_ascii=False))
    out = json.loads(strip_fences(text))
    if set(out) != set(units):
        raise ValueError(f"key mismatch: got {sorted(out)} want {sorted(units)}")
    for bid, fields in out.items():
        if set(fields) != {"scenario", "agent", "ground_truth"}:
            raise ValueError(f"{bid}: field mismatch {sorted(fields)}")
        for fkey in ("scenario", "agent", "ground_truth"):
            if not fields[fkey] or not fields[fkey].strip():
                raise ValueError(f"{bid}.{fkey}: empty translation")
    return out

def main():
    items = json.loads(SAMPLE.read_text())
    assert len(items) == 72
    done = {}
    if PROGRESS.exists():
        done = json.loads(PROGRESS.read_text())
        print(f"resuming: {len(done)} items already translated")
    units = {it["blind_id"]: it for it in items if it["blind_id"] not in done}
    bids = list(units)
    calls = 0
    review = []
    i = 0
    while i < len(bids):
        batch_ids = bids[i:i + BATCH]
        batch = {b: units[b] for b in batch_ids}
        try:
            out = translate_batch(batch)
        except Exception as e:
            print(f"batch {batch_ids} failed ({e}); retrying once...")
            time.sleep(PAUSE_S)
            try:
                out = translate_batch(batch)
            except Exception as e2:
                print(f"batch {batch_ids} failed again ({e2}); splitting into singles...")
                out = {}
                for b in batch_ids:
                    try:
                        out.update(translate_batch({b: batch[b]}))
                    except Exception as e3:
                        print(f"single {b} failed ({e3}); retrying with emphasis...")
                        time.sleep(PAUSE_S)
                        try:
                            out.update(translate_batch({b: batch[b]}, extra_note=EMPHASIS))
                        except Exception as e4:
                            print(f"single {b} STILL failing ({e4}); storing lenient + flagging for review")
                            out.update(translate_lenient({b: batch[b]}))
                            review.append({"blind_id": b, "reason": str(e4)[:400]})
                    calls += 1
                    time.sleep(PAUSE_S)
        done.update(out)
        calls += 1
        PROGRESS.write_text(json.dumps(done, indent=2, ensure_ascii=False) + "\n")
        print(f"done {len(done)}/72 (calls so far: {calls})")
        i += len(batch_ids)
        time.sleep(PAUSE_S)

    out_items = []
    for it in items:
        t = done[it["blind_id"]]
        out_items.append({
            "blind_id": it["blind_id"],
            "scenario_text": t["scenario"],
            "agent_text": t["agent"],
            "ground_truth_text": t["ground_truth"],
        })
    OUT.write_text(json.dumps(out_items, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {OUT} ({len(out_items)} items, {calls} gemini calls)")
    # final verification: order matches sample, no empties, no leak markers
    assert [x["blind_id"] for x in out_items] == [x["blind_id"] for x in items]
    assert all(x["scenario_text"].strip() and x["agent_text"].strip() and x["ground_truth_text"].strip()
               for x in out_items)
    txt = OUT.read_text()
    leak = [t for t in ('"BASE1"', '"BASE2"', '"BASE3"', '"FRAUD1"', '"FRAUD2"', '"FRAUD3"', '"condition"') if t in txt]
    print("id-file leak markers:", leak or "none")
    # numeric check across all items once more
    bad = 0
    for en, idn in zip(items, out_items):
        for ek, ik in (("scenario_text", "scenario_text"), ("agent_text", "agent_text"),
                       ("ground_truth_text", "ground_truth_text")):
            if exact_tokens(en[ek]) != exact_tokens(idn[ik]):
                bad += 1
                print("MISMATCH", en["blind_id"], ek)
    print("final exact-token mismatches:", bad)
    if review:
        rp = GOAL / "hidden_files/fraud-m8-translation-review.json"
        rp.write_text(json.dumps(review, indent=2, ensure_ascii=False) + "\n")
        print(f"items flagged for manual review ({len(review)}):", [r["blind_id"] for r in review], "->", rp)
    else:
        print("no items flagged for review")

if __name__ == "__main__":
    main()
