"""DNS features: volume, name length, uniqueness and entropy.

DNS tunnel ka pattern: bahut se lambe, high-entropy, unique subdomains ek hi
parent domain ke andar.
"""

from __future__ import annotations

from typing import Sequence

from ..utils import shannon_entropy


def compute_dns_features(observations: Sequence) -> dict[str, float]:
    dns = [o for o in observations if o.dns_qname]
    if not dns:
        return {
            "dns_queries": 0.0,
            "dns_unique_names": 0.0,
            "dns_max_qname_len": 0.0,
            "dns_avg_qname_len": 0.0,
            "dns_avg_entropy": 0.0,
            "dns_unique_parents": 0.0,
            "dns_long_query_ratio": 0.0,
        }

    names = [o.dns_qname for o in dns]
    unique = set(names)
    lengths = [len(n or "") for n in names]
    parents = {".".join((n or "").split(".")[-2:]) for n in names}
    long_names = sum(1 for length in lengths if length >= 50)
    entropies = [shannon_entropy((n or "").split(".")[0]) for n in names]

    return {
        "dns_queries": float(len(dns)),
        "dns_unique_names": float(len(unique)),
        "dns_max_qname_len": float(max(lengths, default=0)),
        "dns_avg_qname_len": round(sum(lengths) / len(lengths), 2),
        "dns_avg_entropy": round(sum(entropies) / len(entropies), 3),
        "dns_unique_parents": float(len(parents)),
        "dns_long_query_ratio": round(long_names / len(dns), 3),
    }
