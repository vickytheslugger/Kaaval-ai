import os
import time
from urllib.parse import urlparse
import httpx
import pandas as pd

ZONE_A = os.getenv("ZONE_A_URL", "http://127.0.0.1:8000")

def fetch_live_phishing_urls(limit: int = 5) -> list[str]:
    seen_domains = set()
    distinct_urls = []
    for feed_url in ["https://openphish.com/feed.txt", "https://phishunt.io/feed.txt"]:
        try:
            with httpx.Client(timeout=12.0, follow_redirects=True) as client:
                r = client.get(feed_url)
                if r.status_code != 200:
                    continue
                for line in r.text.splitlines():
                    u = line.strip()
                    if not u.startswith(("http://", "https://")):
                        continue
                    host = (urlparse(u).hostname or "").lower().removeprefix("www.")
                    if not host or "." not in host or host in seen_domains:
                        continue
                    seen_domains.add(host)
                    distinct_urls.append(u)
                    if len(distinct_urls) >= limit:
                        return distinct_urls
        except Exception:
            continue
    return distinct_urls

def main():
    print("Fetching 5 DISTINCT live phishing domains from OpenPhish / phishunt.io...")
    live_phish = fetch_live_phishing_urls(5)
    for i, u in enumerate(live_phish, 1):
        print(f"  [{i}] {u}")

    csv_path = "datasets/real_world_audit_batch.csv"
    if not live_phish:
        print("Live phishing feeds unreachable; preserving existing datasets/real_world_audit_batch.csv without overwriting.")
        df_existing = pd.read_csv(csv_path)
        rows = df_existing.to_dict("records")
        for r in rows:
            r["expected_malicious"] = not str(r.get("Acknowledgement_No", "")).startswith("REAL_BENIGN")
    else:
        rows = []
        scam_templates = [
            ("EN", "Received SMS claiming my bank KYC expired and asking me to verify on {url}. Money Rs 18500 debited after login.", "Unknown caller +91-9876543210"),
            ("TA", "வங்கி KYC உடனே அப்டேட் செய்ய {url} லிங்கை கிளிக் செய்ய சொன்னார்கள். ரூ 24000 போய்விட்டது.", "WhatsApp +91-9123456789"),
            ("TANGLISH", "Bro Telegram la part-time YouTube like task nu solli {url} open panna sonnanga, Rs 5000 UPI anupinen return varala.", "Telegram @task_admin_pay"),
            ("EN", "Caller impersonating TRAI/Police threatened Digital Arrest and sent verification form link {url}.", "Skype ID: cyber_officer_hq"),
            ("TANGLISH", "Courier delivery hold aagiduchu nu SMS vanthuchu, {url} la Rs 10 pay panna sonnanga, card details eduthutanga.", "SMS sender VM-BLUDRT"),
        ]
        for idx, u in enumerate(live_phish):
            lang, tmpl, susp = scam_templates[idx % len(scam_templates)]
            rows.append({
                "Acknowledgement_No": f"REAL_PHISH_2026_{idx+1:02d}",
                "Language": lang,
                "Crime_Additional_Information": tmpl.format(url=u),
                "Suspect_Details": susp,
                "expected_malicious": True,
            })

        benign_sites = [
            ("EN", "I checked my electricity bill status on https://www.tangedco.org successfully."),
            ("EN", "Visited https://www.tnpolice.gov.in to read cyber safety guidelines."),
            ("EN", "Logged into https://www.zoho.com for official business mail."),
            ("TA", "ரயில் டிக்கெட் முன்பதிவு செய்ய https://www.irctc.co.in இணையதளத்தை பயன்படுத்தினேன்."),
            ("TANGLISH", "Official bank portal https://www.sbi.co.in la than balance check pannen."),
        ]
        for idx, (lang, narr) in enumerate(benign_sites):
            rows.append({
                "Acknowledgement_No": f"REAL_BENIGN_2026_{idx+1:02d}",
                "Language": lang,
                "Crime_Additional_Information": narr,
                "Suspect_Details": "",
                "expected_malicious": False,
            })

        df = pd.DataFrame(rows)
        df[["Acknowledgement_No", "Language", "Crime_Additional_Information", "Suspect_Details"]].to_csv(
            csv_path, index=False, encoding="utf-8"
        )

    username = os.getenv("KAAVAL_BENCHMARK_USERNAME", "").strip()
    password = os.getenv("KAAVAL_BENCHMARK_PASSWORD", "")
    if not username or not password:
        raise RuntimeError(
            "Set KAAVAL_BENCHMARK_USERNAME and KAAVAL_BENCHMARK_PASSWORD env vars to run authenticated benchmarks."
        )

    print("\n1. Ingesting 10 real-world complaints (Regex + Ollama qwen3.5:4b)...")
    t0 = time.perf_counter()
    with httpx.Client(timeout=240.0) as client:
        login_res = client.post(f"{ZONE_A}/api/auth/login", json={"username": username, "password": password})
        login_res.raise_for_status()
        hdrs = {"Authorization": f"Bearer {login_res.json()['access_token']}"}
        with open(csv_path, "rb") as f:
            ing = client.post(
                f"{ZONE_A}/api/ingest/ncrp?use_llm=true",
                headers=hdrs,
                files={"file": ("real_world_audit_batch.csv", f, "text/csv")},
            ).json()
        ingest_s = time.perf_counter() - t0
        results_list = ing.get("results") or []
        extracted_ok = sum(1 for r in results_list if (r.get("indicators_found") or r.get("indicators_extracted") or 0) > 0)
        print(f"   Complaints Processed: {ing.get('complaints_processed')} | Extracted Indicators: {extracted_ok}/{len(rows)} ({ingest_s:.1f}s)")

        print("\n2. Running LIVE Zone B Playwright + WHOIS + DNS + SSL + Dual Risk Scoring...")
        t1 = time.perf_counter()
        client.post(f"{ZONE_A}/api/pipeline/run", headers=hdrs).raise_for_status()
        pipe_s = time.perf_counter() - t1

        all_assessments = client.get(f"{ZONE_A}/api/assessments", headers=hdrs).json()
        expected_by_cid = {r["Acknowledgement_No"]: r["expected_malicious"] for r in rows}
        real_rows = [a for a in all_assessments if a.get("ncrp_complaint_id") in expected_by_cid]
        detailed = [client.get(f"{ZONE_A}/api/assessments/{a['id']}", headers=hdrs).json() for a in real_rows]

    tp = fp = tn = fn = online_cnt = 0
    print("\n" + "=" * 116)
    print(f"{'COMPLAINT':<20} {'DOMAIN':<28} {'HTTP':<8} {'AGE(d)':<7} {'WEB%':<7} {'PAY%':<7} {'LEVEL':<9} {'PREDICTED FRAUD TYPE'}")
    print("-" * 116)
    for d in sorted(detailed, key=lambda x: x["ncrp_complaint_id"]):
        is_mal = expected_by_cid[d["ncrp_complaint_id"]]
        pred_mal = (d["risk_level"] in ("Medium", "High", "Critical")) or (d["ai_fraud_type"] != "Benign/legitimate website")
        is_online = d.get("http_status") is not None and not d.get("capture_failure_reason")
        if is_online:
            online_cnt += 1
        if is_mal and pred_mal: tp += 1
        elif not is_mal and pred_mal: fp += 1
        elif not is_mal and not pred_mal: tn += 1
        else: fn += 1

        http_str = str(d.get("http_status")) if is_online else (d.get("capture_failure_reason") or "ERR")[:7]
        age = (d.get("domain_intel") or {}).get("domain_age_days")
        age_str = str(age) if age is not None else "N/A"
        print(
            f"{d['ncrp_complaint_id']:<20} {d['domain'][:27]:<28} {http_str:<8} {age_str:<7} "
            f"{d['website_risk_pct']:<7} {d['payment_risk_pct']:<7} {d['risk_level']:<9} {d['ai_fraud_type']}"
        )

    print("=" * 116)
    total = tp + fp + tn + fn
    prec = (tp / (tp + fp) * 100) if (tp + fp) else 0.0
    rec = (tp / (tp + fn) * 100) if (tp + fn) else 0.0
    fpr = (fp / (fp + tn) * 100) if (fp + tn) else 0.0
    print(f"LIVE ZONE B CAPTURE RATE : {online_cnt}/{total} sites reachable ({pipe_s:.1f}s total)")
    print(f"TRUE POSITIVES (Scams)   : {tp} | FALSE NEGATIVES (Missed Scams): {fn}")
    print(f"TRUE NEGATIVES (Benign)  : {tn} | FALSE POSITIVES (Benign Flagged): {fp}")
    print(f"PRECISION: {prec:.1f}% | RECALL: {rec:.1f}% | BENIGN FPR: {fpr:.1f}%")
    print("=" * 116)

if __name__ == "__main__":
    main()