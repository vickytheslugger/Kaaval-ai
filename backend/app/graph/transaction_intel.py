import networkx as nx
from typing import Dict, Any, List
from backend.app.db.connection import get_db_conn

def analyze_transaction_graph() -> Dict[str, Any]:
    conn = get_db_conn()
    G = nx.DiGraph()

    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT txn_ref_id, sender_account, receiver_account, payment_rail, amount_inr, txn_timestamp
                FROM transactions
                ORDER BY txn_timestamp ASC
            """)
            rows = cur.fetchall()

        for r in rows:
            src = r["sender_account"]
            dst = r["receiver_account"]
            amt = float(r["amount_inr"])
            if G.has_edge(src, dst):
                G[src][dst]["amount_inr"] += amt
                G[src][dst]["txn_count"] += 1
                G[src][dst]["txn_refs"].append(r["txn_ref_id"])
            else:
                G.add_edge(
                    src,
                    dst,
                    amount_inr=amt,
                    txn_count=1,
                    rail=r["payment_rail"],
                    txn_refs=[r["txn_ref_id"]],
                    first_ts=r["txn_timestamp"].isoformat(),
                )

        nodes: List[Dict[str, Any]] = []
        alerts: List[Dict[str, Any]] = []
        flagged_accounts = set()

        for node in G.nodes():
            in_deg = G.in_degree(node)
            out_deg = G.out_degree(node)
            total_in = sum(d["amount_inr"] for _, _, d in G.in_edges(node, data=True))
            total_out = sum(d["amount_inr"] for _, _, d in G.out_edges(node, data=True))

            triggers = []
            if in_deg >= 2:
                triggers.append(f"Repeated beneficiary ({in_deg} distinct senders)")
            if in_deg >= 2 and out_deg >= 1:
                triggers.append(f"Fan-in/Fan-out pass-through pattern ({in_deg} in -> {out_deg} out)")
            if total_in >= 100000:
                triggers.append(f"High-value inflow aggregation (INR {total_in:,.2f})")

            needs_investigation = len(triggers) > 0
            if needs_investigation:
                flagged_accounts.add(node)
                alerts.append({
                    "account": node,
                    "status": "Flagged for Officer Investigation (Not a Criminal Determination)",
                    "in_degree": in_deg,
                    "out_degree": out_deg,
                    "total_in_inr": round(total_in, 2),
                    "total_out_inr": round(total_out, 2),
                    "triggers": triggers,
                })

            role = "Victim/Origin" if in_deg == 0 else ("Suspected Mule/Aggregator (Review)" if needs_investigation else "Exit/Recipient")
            nodes.append({
                "id": node,
                "role": role,
                "in_degree": in_deg,
                "out_degree": out_deg,
                "total_in_inr": round(total_in, 2),
                "total_out_inr": round(total_out, 2),
                "flagged_for_investigation": needs_investigation,
                "triggers": triggers,
            })

        # Mark flagged transactions in PostgreSQL for investigation
        if flagged_accounts:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE transactions SET flagged_for_investigation = TRUE WHERE receiver_account = ANY(%s) OR sender_account = ANY(%s)",
                    (list(flagged_accounts), list(flagged_accounts)),
                )
            conn.commit()

        edges = [
            {
                "source": u,
                "target": v,
                "amount_inr": round(d["amount_inr"], 2),
                "txn_count": d["txn_count"],
                "payment_rail": d["rail"],
                "txn_refs": d["txn_refs"],
            }
            for u, v, d in G.edges(data=True)
        ]

        return {
            "summary": {
                "total_accounts": G.number_of_nodes(),
                "total_edges": G.number_of_edges(),
                "accounts_flagged_for_investigation": len(flagged_accounts),
                "total_tracked_volume_inr": round(sum(e["amount_inr"] for e in edges), 2),
                "disclaimer": "Pattern triggers officer investigation only; does not label any account holder as a criminal.",
            },
            "investigative_alerts": sorted(alerts, key=lambda x: x["total_in_inr"], reverse=True),
            "nodes": nodes,
            "edges": edges,
        }
    finally:
        conn.close()