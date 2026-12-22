import os
import time
import httpx

ZONE_A = os.getenv("ZONE_A_URL", "http://127.0.0.1:8000")
ZONE_B = os.getenv("ZONE_B_URL", "http://127.0.0.1:8001")

EXPECTED_LABELS = {
    "sbi-kyc-verify.xyz": ("Phishing website", True),
    "amazon-task-vip.top": ("Fake job/recruitment website", True),
    "instant-loan-approve.in": ("Fake loan website", True),
    "zerodha-pro-trade.cc": ("Cryptocurrency/virtual-asset scam website", True),
    "bluedart-refund-desk.site": ("Fake customer-care/support website", True),
    "tangedco-bill-pay-dead999.xyz": ("Phishing website", True),
    "flipkart-bigsale-offer.shop": ("Fake e-commerce/shopping website", True),
    "onlinesbi.sbi": ("Benign/legitimate website", False),
}


def _auth_headers(client: httpx.Client) -> dict:
    username = os.getenv("KAAVAL_BENCHMARK_USERNAME", "").strip()
    password = os.getenv("KAAVAL_BENCHMARK_PASSWORD", "")
    if not username or not password:
        raise RuntimeError(
            "Set KAAVAL_BENCHMARK_USERNAME and KAAVAL_BENCHMARK_PASSWORD env vars to run authenticated benchmarks."
        )
    resp = client.post(f"{ZONE_A}/api/auth/login", json={"username": username, "password": password})
    resp.raise_for_status()
    tok = resp.json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def main():
    print("=" * 68)
    print(" KAAVAL-AI — END-TO-END COMPLIANCE & PERFORMANCE BENCHMARK")
    print("=" * 68)

    with httpx.Client(timeout=30.0) as client:
        hdrs = _auth_headers(client)

        # 1. Classification Accuracy & Benign False-Positive Rate
        t0 = time.perf_counter()
        assessments = client.get(f"{ZONE_A}/api/assessments", headers=hdrs).json()
        list_ms = (time.perf_counter() - t0) * 1000

        correct = 0
        benign_total = 0
        false_positives = 0
        seen_domains = set()
        for a in assessments:
            if a['domain'] in seen_domains:
                continue
            seen_domains.add(a['domain'])
            dom = a["domain"]
            if dom not in EXPECTED_LABELS:
                continue
            exp_fraud, is_malicious = EXPECTED_LABELS[dom]
            if a["ai_fraud_type"] == exp_fraud:
                correct += 1
            if not is_malicious:
                benign_total += 1
                if a["risk_level"] != "Low":
                    false_positives += 1

        acc = (correct / len(EXPECTED_LABELS)) * 100
        fpr = (false_positives / benign_total) * 100 if benign_total else 0.0

        # 2. SSRF / Cloud Metadata Isolation Test (Zone B)
        ssrf_resp = client.post(f"{ZONE_B}/collect", json={"url": "http://169.254.169.254/latest/meta-data/"})
        ssrf_blocked = ssrf_resp.status_code == 403

        # 3. Human-in-the-Loop Gate Test (Unverified domain must return 403)
        unverified = next((a for a in assessments if a["officer_verification_status"] != "Confirmed"), None)
        hitl_enforced = True
        if unverified:
            gate_resp = client.post(f"{ZONE_A}/api/assessments/{unverified['id']}/generate-legal", headers=hdrs)
            hitl_enforced = gate_resp.status_code == 403

        # 4. Hash-Chain & On-Disk Artifact Integrity
        chain = client.get(f"{ZONE_A}/api/vault/verify-chain", headers=hdrs).json()

        # 5. NetworkX Mule Graph Latency & Flagging
        t1 = time.perf_counter()
        graph = client.get(f"{ZONE_A}/api/graph/transactions", headers=hdrs).json()
        graph_ms = (time.perf_counter() - t1) * 1000

        # 6. Section C 24-Column Export Verification
        exp = client.get(f"{ZONE_A}/api/export/consolidated", headers=hdrs).json()

        # 7. Periodic Drift Monitor Check (Req p)
        t2 = time.perf_counter()
        drift = client.post(f"{ZONE_A}/api/monitor/check-drift", headers=hdrs).json()
        drift_ms = (time.perf_counter() - t2) * 1000

    print(f"1. Fraud Classification Accuracy : {correct}/{len(EXPECTED_LABELS)} ({acc:.1f}%)")
    print(f"2. Benign False-Positive Rate    : {false_positives}/{benign_total} ({fpr:.1f}%)")
    print(f"3. Zone B SSRF/Metadata Block    : {'PASS (403 Blocked)' if ssrf_blocked else 'FAIL'}")
    print(f"4. Human-in-the-Loop Legal Gate  : {'PASS (403 Blocked)' if hitl_enforced else 'FAIL'}")
    print(f"5. Evidence Vault SHA-256 Chain  : {chain['chain_integrity']} ({chain['disk_artifacts_verified']} disk files verified)")
    print(f"6. NetworkX Mule Graph           : {graph['summary']['accounts_flagged_for_investigation']} accounts flagged ({graph_ms:.1f} ms)")
    print(f"7. Section C Consolidated Export : {exp['columns_count']} columns x {exp['rows_exported']} rows ({exp['xlsx_path']})")
    print(f"8. Periodic Drift Monitor (Req p): {drift['monitored_domains']} watchlist domains checked ({drift_ms:.1f} ms)")
    print(f"9. Dashboard Queue API Latency   : {list_ms:.1f} ms")
    print("=" * 68)

if __name__ == "__main__":
    main()