import ipaddress
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import networkx as nx

from backend.app.agents.correlator import PUBLIC_DNS_PROVIDERS, check_typosquat
from backend.app.agents.platforms import (
    SOCIAL_PLATFORM_DOMAINS,
    is_non_correlatable_domain,
    is_social_platform_domain,
)
from backend.app.db.connection import get_db_conn

GENERIC_REGISTRAR_MARKERS = (
    "unknown",
    "none",
    "n/a",
    "na",
    "redacted",
    "privacy",
    "whoisguard",
    "data protected",
    "not disclosed",
)

IGNORED_SOCIAL_DOMAINS = SOCIAL_PLATFORM_DOMAINS


def _is_valid_public_ip(ip_val: Optional[str]) -> bool:
    if not ip_val:
        return False
    try:
        ip_obj = ipaddress.ip_address(str(ip_val).strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified)
    except ValueError:
        return False


def _clean_registrar_asn(dom_intel: Dict[str, Any]) -> Optional[str]:
    registrar = str(dom_intel.get("registrar") or "").strip()
    asn = str(dom_intel.get("asn") or "").strip()
    hosting_provider = str(dom_intel.get("hosting_provider") or "").strip()

    reg_low = registrar.lower()
    if not registrar or any(m in reg_low for m in GENERIC_REGISTRAR_MARKERS):
        registrar = ""

    infra_val = ""
    if asn and asn.lower() not in ("none", "unknown", "n/a"):
        infra_val = asn
    elif hosting_provider and hosting_provider.lower() not in ("none", "unknown", "n/a"):
        infra_val = hosting_provider

    if registrar and infra_val:
        return f"{registrar} | {infra_val}"
    if registrar and not infra_val:
        return registrar
    if infra_val and not registrar:
        return infra_val
    return None


def _add_typed_node(G: nx.Graph, node_id: str, node_type: str, label: str, **attrs: Any) -> None:
    if node_id in G:
        G.nodes[node_id].update({k: v for k, v in attrs.items() if v is not None})
        return
    G.add_node(node_id, node_type=node_type, label=label, **attrs)


def _add_typed_edge(G: nx.Graph, u: str, v: str, relation: str, **attrs: Any) -> None:
    if G.has_edge(u, v):
        existing = G[u][v]
        rels = set(existing.get("relations", []))
        rels.add(relation)
        existing["relations"] = sorted(rels)
        existing["relation"] = ", ".join(existing["relations"])
        return
    G.add_edge(u, v, relation=relation, relations=[relation], **attrs)


def build_fraud_ring_graph(
    syndicates_only: bool = False,
    include_transactions: bool = True,
) -> Dict[str, Any]:
    """
    Build a unified NetworkX fraud-ring graph linking NCRP complaints automatically across:
    Domain, Hosting IP, Registrar+ASN, UPI ID, Phone Number, Bank Account, and optional UPI transactions.
    Multi-complaint connected components are highlighted as Syndicate Clusters.
    """
    conn = get_db_conn()
    G = nx.Graph()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, ncrp_complaint_id, source_file, ingested_at
                FROM complaints
                WHERE COALESCE(is_archived, FALSE) = FALSE
                ORDER BY ingested_at DESC
                """
            )
            complaints = cur.fetchall()

            cur.execute(
                """
                SELECT c.ncrp_complaint_id, i.id AS indicator_id, i.indicator_type,
                       LOWER(i.normalized_value) AS norm_val, i.correlation_status
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                WHERE COALESCE(c.is_archived, FALSE) = FALSE
                  AND i.indicator_type IN ('domain', 'upi_id', 'phone', 'bank_acc', 'social_handle')
                """
            )
            indicators = cur.fetchall()

            cur.execute(
                """
                SELECT DISTINCT ON (LOWER(i.normalized_value))
                    LOWER(i.normalized_value) AS domain,
                    e.domain_intel,
                    e.redirect_chain,
                    e.final_url,
                    r.risk_level,
                    r.ai_fraud_type
                FROM evidence_vault e
                JOIN indicators i ON i.id = e.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN risk_assessments r ON r.evidence_id = e.id
                WHERE COALESCE(c.is_archived, FALSE) = FALSE
                  AND i.indicator_type = 'domain'
                ORDER BY LOWER(i.normalized_value), e.captured_at DESC
                """
            )
            domain_intel_rows = cur.fetchall()

            txn_rows = []
            if include_transactions:
                cur.execute(
                    """
                    SELECT t.txn_ref_id, t.sender_account, t.receiver_account, t.payment_rail,
                           t.amount_inr, t.flagged_for_investigation, c.ncrp_complaint_id
                    FROM transactions t
                    LEFT JOIN complaints c ON c.id = t.complaint_id
                    ORDER BY t.txn_timestamp ASC
                    """
                )
                txn_rows = cur.fetchall()
    finally:
        conn.close()

    # 1. Seed Complaint nodes
    for c in complaints:
        cid = c["ncrp_complaint_id"]
        _add_typed_node(
            G,
            f"complaint:{cid}",
            "complaint",
            cid,
            ncrp_complaint_id=cid,
            source_file=c["source_file"],
        )

    # 2. Link Complaints -> Indicators (Domain, UPI ID, Phone, Bank Acc)
    domain_complaints: Dict[str, Set[str]] = {}
    for ind in indicators:
        cid = ind["ncrp_complaint_id"]
        itype = ind["indicator_type"]
        val = ind["norm_val"]
        if itype == "domain" and (is_social_platform_domain(val) or is_non_correlatable_domain(val)):
            continue

        c_node = f"complaint:{cid}"
        if itype == "domain":
            n_id = f"domain:{val}"
            _add_typed_node(G, n_id, "domain", val, domain=val, correlation_status=ind["correlation_status"])
            _add_typed_edge(G, c_node, n_id, "REPORTED_DOMAIN")
            domain_complaints.setdefault(val, set()).add(cid)
        elif itype == "upi_id":
            n_id = f"upi_id:{val}"
            _add_typed_node(G, n_id, "upi_id", val)
            _add_typed_edge(G, c_node, n_id, "REPORTED_UPI")
        elif itype == "phone":
            n_id = f"phone:{val}"
            _add_typed_node(G, n_id, "phone", val)
            _add_typed_edge(G, c_node, n_id, "REPORTED_PHONE")
        elif itype == "bank_acc":
            n_id = f"bank_acc:{val}"
            _add_typed_node(G, n_id, "bank_acc", val)
            _add_typed_edge(G, c_node, n_id, "REPORTED_BANK_ACC")
        elif itype == "social_handle":
            n_id = f"social_handle:{val}"
            _add_typed_node(G, n_id, "social_handle", val)
            _add_typed_edge(G, c_node, n_id, "REPORTED_SOCIAL_HANDLE")

    # 3. Link Domains -> Hosting IPs, Nameservers, SSL Certs, Registrar+ASN & Redirects
    all_reported_domains: List[str] = sorted(domain_complaints.keys())
    for row in domain_intel_rows:
        dom = row["domain"]
        if is_social_platform_domain(dom) or is_non_correlatable_domain(dom):
            continue
        d_node = f"domain:{dom}"
        if d_node not in G:
            continue

        intel = row["domain_intel"] or {}
        _add_typed_node(
            G,
            d_node,
            "domain",
            dom,
            risk_level=row["risk_level"],
            fraud_type=row["ai_fraud_type"],
        )

        cdn_proxy = str(intel.get("cdn_proxy") or "None")
        ips_list = list(dict.fromkeys(
            [str(x).strip() for x in (intel.get("dns_a") or []) if x]
            + ([str(intel.get("ip")).strip()] if intel.get("ip") else [])
        ))
        for ip_val in ips_list:
            if _is_valid_public_ip(ip_val):
                ip_node = f"hosting_ip:{ip_val}"
                _add_typed_node(
                    G,
                    ip_node,
                    "hosting_ip",
                    ip_val,
                    is_cdn=(cdn_proxy not in ("", "None")),
                    cdn_proxy=cdn_proxy,
                )
                _add_typed_edge(G, d_node, ip_node, "RESOLVES_TO_IP")

        # Shared non-generic nameservers
        for ns in (intel.get("dns_ns") or []):
            ns_low = str(ns).strip().lower()
            if ns_low and not any(pub in ns_low for pub in PUBLIC_DNS_PROVIDERS):
                ns_node = f"nameserver:{ns_low}"
                _add_typed_node(G, ns_node, "nameserver", ns_low)
                _add_typed_edge(G, d_node, ns_node, "USES_NAMESERVER")

        # Shared SSL certificate SHA-256 fingerprint
        ssl_fp = str(intel.get("ssl_sha256_fingerprint") or "").strip().lower()
        if ssl_fp:
            ssl_node = f"ssl_cert:{ssl_fp[:16]}"
            _add_typed_node(G, ssl_node, "ssl_cert", f"SSL:{ssl_fp[:16]}", ssl_issuer=intel.get("ssl_issuer"))
            _add_typed_edge(G, d_node, ssl_node, "USES_SSL_CERT")

        # Redirect-linked domains
        for u in list(row.get("redirect_chain") or []) + ([row.get("final_url")] if row.get("final_url") else []):
            if not u:
                continue
            r_host = (urlparse(u).hostname or "").lower().removeprefix("www.")
            if r_host and r_host != dom and "." in r_host and not is_social_platform_domain(r_host) and not is_non_correlatable_domain(r_host):
                r_node = f"domain:{r_host}"
                _add_typed_node(G, r_node, "domain", r_host)
                _add_typed_edge(G, d_node, r_node, "REDIRECTS_TO_DOMAIN")

        reg_asn = _clean_registrar_asn(intel)
        if reg_asn:
            ra_node = f"registrar_asn:{reg_asn.lower()}"
            _add_typed_node(
                G,
                ra_node,
                "registrar_asn",
                reg_asn,
                registrar=intel.get("registrar"),
                asn=intel.get("asn") or intel.get("hosting_provider"),
            )
            _add_typed_edge(G, d_node, ra_node, "REGISTERED_ON_INFRA")

    # 3b. Link TLD / typographical domain variations among reported domains
    for idx_i, d1 in enumerate(all_reported_domains):
        peers = all_reported_domains[idx_i + 1:]
        if not peers:
            continue
        sim = check_typosquat(d1, candidate_domains=peers)
        matched = sim.get("matched_brand")
        if sim.get("is_lookalike") and matched and matched in peers:
            _add_typed_edge(
                G,
                f"domain:{d1}",
                f"domain:{matched}",
                (sim.get("match_type") or "LOOKALIKE").upper(),
            )

    # 4. Optionally link uploaded UPI/IMPS transactions into the same graph
    for tx in txn_rows:
        src = str(tx["sender_account"]).strip()
        dst = str(tx["receiver_account"]).strip()
        src_type = "upi_id" if "@" in src else "bank_acc"
        dst_type = "upi_id" if "@" in dst else "bank_acc"
        s_node = f"{src_type}:{src.lower()}"
        d_node = f"{dst_type}:{dst.lower()}"
        _add_typed_node(G, s_node, src_type, src)
        _add_typed_node(G, d_node, dst_type, dst, flagged_mule=bool(tx["flagged_for_investigation"]))
        _add_typed_edge(G, s_node, d_node, f"TXN_{tx['payment_rail']}")
        if tx["ncrp_complaint_id"]:
            c_node = f"complaint:{tx['ncrp_complaint_id']}"
            if c_node in G:
                _add_typed_edge(G, c_node, d_node, "TXN_LINKED")

    # 5. Compute connected components and identify Syndicate Clusters (>= 2 linked complaints)
    raw_components = sorted(nx.connected_components(G), key=lambda c: len(c), reverse=True)

    syndicate_clusters: List[Dict[str, Any]] = []
    node_to_cluster: Dict[str, Tuple[str, bool]] = {}
    syndicate_idx = 0
    solo_idx = 0

    for comp in raw_components:
        comp_nodes = list(comp)
        comp_complaints = sorted(G.nodes[n]["label"] for n in comp_nodes if G.nodes[n].get("node_type") == "complaint")
        comp_domains = sorted(G.nodes[n]["label"] for n in comp_nodes if G.nodes[n].get("node_type") == "domain")
        is_syndicate = len(comp_complaints) >= 2

        if is_syndicate:
            syndicate_idx += 1
            cluster_id = f"SYNDICATE-{syndicate_idx:02d}"
        else:
            solo_idx += 1
            cluster_id = f"CASE-{solo_idx:02d}"

        for n in comp_nodes:
            node_to_cluster[n] = (cluster_id, is_syndicate)

        # Find shared pivot nodes (connect >= 2 distinct complaints or >= 2 distinct domains)
        subG = G.subgraph(comp_nodes)
        shared_pivots: List[Dict[str, Any]] = []
        pivot_types_seen: Set[str] = set()

        for n in comp_nodes:
            ntype = G.nodes[n].get("node_type")
            if ntype == "complaint":
                continue
            neighbors = list(subG.neighbors(n))
            direct_complaints = sorted(
                G.nodes[nb]["label"] for nb in neighbors if G.nodes[nb].get("node_type") == "complaint"
            )
            direct_domains = sorted(
                G.nodes[nb]["label"] for nb in neighbors if G.nodes[nb].get("node_type") == "domain"
            )
            # Reachable complaints within 2 hops (e.g., complaint -> domain -> IP/Registrar+ASN)
            reachable_complaints: Set[str] = set(direct_complaints)
            for nb in neighbors:
                if G.nodes[nb].get("node_type") == "domain":
                    reachable_complaints.update(domain_complaints.get(G.nodes[nb]["label"], set()))

            is_pivot = len(reachable_complaints) >= 2 or len(direct_domains) >= 2 or len(neighbors) >= 2
            if is_pivot and (len(reachable_complaints) >= 2 or ntype in ("hosting_ip", "nameserver", "ssl_cert", "registrar_asn", "upi_id", "phone", "bank_acc")):
                if len(reachable_complaints) >= 2 or len(direct_domains) >= 2:
                    pivot_types_seen.add(ntype)
                    shared_pivots.append({
                        "node_id": n,
                        "pivot_type": ntype,
                        "value": G.nodes[n]["label"],
                        "linked_complaints": sorted(reachable_complaints),
                        "linked_domains": direct_domains,
                        "degree": len(neighbors),
                        "is_cdn": bool(G.nodes[n].get("is_cdn", False)),
                    })

        if is_syndicate:
            severity = "Critical" if (len(comp_complaints) >= 3 or len(pivot_types_seen) >= 2) else "High"
            pivot_summary = ", ".join(f"{p['pivot_type']}: {p['value']}" for p in shared_pivots[:4])
            explanation = (
                f"Links {len(comp_complaints)} complaints across {len(comp_domains)} domain(s) "
                f"via {len(shared_pivots)} shared pivot(s)"
                + (f" ({pivot_summary})" if pivot_summary else "")
            )
            syndicate_clusters.append({
                "cluster_id": cluster_id,
                "label": f"Syndicate Cluster #{syndicate_idx}",
                "is_syndicate": True,
                "severity": severity,
                "complaint_count": len(comp_complaints),
                "complaint_ids": comp_complaints,
                "domain_count": len(comp_domains),
                "domains": comp_domains,
                "pivot_types": sorted(pivot_types_seen),
                "shared_pivots": sorted(shared_pivots, key=lambda x: len(x["linked_complaints"]), reverse=True),
                "node_count": len(comp_nodes),
                "edge_count": subG.number_of_edges(),
                "explanation": explanation,
            })

    syndicate_clusters.sort(key=lambda c: (c["complaint_count"], len(c["shared_pivots"])), reverse=True)

    # Filter nodes/edges if syndicates_only=True
    nodes_out: List[Dict[str, Any]] = []
    allowed_node_ids: Set[str] = set()
    pivot_ids = {p["node_id"] for cl in syndicate_clusters for p in cl["shared_pivots"]}

    for n, attrs in G.nodes(data=True):
        cluster_id, is_syndicate = node_to_cluster.get(n, ("CASE-00", False))
        if syndicates_only and not is_syndicate:
            continue
        allowed_node_ids.add(n)
        nodes_out.append({
            "id": n,
            "node_type": attrs.get("node_type"),
            "label": attrs.get("label"),
            "cluster_id": cluster_id,
            "is_syndicate": is_syndicate,
            "is_shared_pivot": n in pivot_ids,
            "degree": G.degree(n),
            "risk_level": attrs.get("risk_level"),
            "is_cdn": attrs.get("is_cdn", False),
            "cdn_proxy": attrs.get("cdn_proxy"),
        })

    edges_out: List[Dict[str, Any]] = []
    for u, v, attrs in G.edges(data=True):
        if u in allowed_node_ids and v in allowed_node_ids:
            cluster_id, is_syndicate = node_to_cluster.get(u, ("CASE-00", False))
            edges_out.append({
                "source": u,
                "target": v,
                "relation": attrs.get("relation"),
                "cluster_id": cluster_id,
                "is_syndicate": is_syndicate,
            })

    complaints_in_syndicates = len({cid for cl in syndicate_clusters for cid in cl["complaint_ids"]})

    return {
        "summary": {
            "total_complaints": len(complaints),
            "total_nodes": len(nodes_out),
            "total_edges": len(edges_out),
            "syndicate_cluster_count": len(syndicate_clusters),
            "complaints_in_syndicates": complaints_in_syndicates,
            "shared_pivots_count": len(pivot_ids),
            "transactions_included": include_transactions and len(txn_rows) > 0,
            "disclaimer": "Pattern triggers officer investigation only; automated infrastructure correlation does not establish criminal liability.",
        },
        "syndicate_clusters": syndicate_clusters,
        "nodes": nodes_out,
        "edges": edges_out,
    }
