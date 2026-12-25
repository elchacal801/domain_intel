/**
 * Auto-generated from config/fingerprints/*.yaml
 * Do not edit manually — run: python scripts/generate_fp_registry.py
 */

export const fpRegistry = {
    "FP-0001": {
        "name": "OVH cPanel DEA Infrastructure",
        "description": "Bulk DEA domains on OVH (ASN 16276) using cprapid.com nameservers and temp-mail-pro.com MX.",
        "flame_tp_ids": [
            "TP-0003"
        ]
    },
    "FP-0002": {
        "name": "Alibaba App Sideloading Infrastructure",
        "description": "Domains on Alibaba Cloud (ASN 45102) with app sideloading/download keywords, common for malicious APK distribution.",
        "flame_tp_ids": [
            "TP-0012"
        ]
    },
    "FP-0003": {
        "name": "Crypto/Finance Fraud Co-hosting",
        "description": "Domains with financial/crypto keywords in titles hosted alongside DEA-pattern MX, common for investment scam infrastructure.",
        "flame_tp_ids": [
            "TP-0017"
        ]
    },
    "FP-0004": {
        "name": "Gname Registrar + Cloudflare China Hosting",
        "description": "Domains registered through Gname using Cloudflare NS with Chinese hosting ASN, pattern seen in bulk fraud domain registration campaigns.",
        "flame_tp_ids": [
            "TP-0017"
        ]
    },
    "FP-0005": {
        "name": "GoDaddy Bulk Registration Pattern",
        "description": "Domains registered through GoDaddy with bulk registration indicators, pattern associated with mass domain registration for fraud campaigns.",
        "flame_tp_ids": [
            "TP-0019"
        ]
    },
    "FP-0006": {
        "name": "Coordinated Shell Domain Network (MX Clustering)",
        "description": "Domains sharing non-standard MX infrastructure with no web content and short registration age, indicating coordinated shell domain networks.",
        "flame_tp_ids": [
            "TP-0003"
        ]
    },
    "FP-0007": {
        "name": "Typosquat Evasion Infrastructure",
        "description": "Domains confirmed as typosquats (via dnstwist) exhibiting evasion behaviors: strategic redirects to brand, active MX, registrant mismatch, or sanctions matches.",
        "flame_tp_ids": [
            "TP-0012"
        ]
    },
    "FP-0008": {
        "name": "pickelhost/eye-mail ULA SPF Phishing Platform",
        "description": "Domains using any of 18+ confirmed actor-operated disposable email services as MX, typically with ULA IPv6 SPF records (fd00::/8 range). This fingerprint identifies a large-scale phishing-as-a-service operation with 40+ mail server IPs, 200K+ estimated domains, targeting US military, defense contractors, financial services, insurance companies, and tech brands. Connected to the Okta-reported vishing campaign (Jan 2026). Investigation origin: FS-ISAC (mysecurepasskey.com, Apr 2026).",
        "flame_tp_ids": [
            "TP-0001"
        ]
    },
    "FP-0009": {
        "name": "IPIDEA Residential Proxy Network Infrastructure",
        "description": "Domains associated with the IPIDEA residential proxy network, the world's largest at ~9M compromised devices. Disrupted by Google GTIG in January 2026. 550+ threat groups including DPRK, China, Iran, and Russia observed using IPIDEA exit nodes. Brands include 360 Proxy, 922 Proxy, ABC Proxy, Cherry Proxy, IP2World, Luna Proxy, PIA S5 Proxy, PyProxy, and others. SDKs (Packet SDK, Hex SDK, Castar SDK, Earn SDK) are distributed via Android apps and Windows binaries to recruit residential exit nodes. Source: Google GTIG (Jan 2026), SecurityScorecard Operation Phantom Circuit.",
        "flame_tp_ids": []
    },
    "FP-0010": {
        "name": "Doppelganger / KadNap Residential Proxy Infrastructure",
        "description": "Domains associated with the Doppelganger criminal residential-proxy service (doppelganger.shop) \u2014 the customer-facing storefront for the KadNap botnet (~14K compromised Asus/edge devices; Spur shows ~26.5K total active proxy IPs, peaking ~42K in Apr 2026). Doppelganger is assessed (Lumen Black Lotus Labs, Spur) to be a rebrand of the defunct Faceless service, historically powered by TheMoon malware and run by the Russian-speaking actor \"MrMurza\" (iSocks 2014 -> Faceless 2016). SOCKS, no-log, crypto-only, buy-individual-IP web portal; launched ~May/June 2025. NOTE: KadNap C2 discovery is BitTorrent-DHT / IP based, NOT domain based. This fingerprint targets the STOREFRONT + operator domain surface only. C2/node tracking is IP/ASN/Shodan/DHT \u2014 see data/kadnap_doppelganger_infra.txt and the hunt package. Source: Lumen \"Silence of the hops: the KadNap botnet\" (Mar 2026); Spur DOPPELGANGER_PROXY tag; Krebs \"Giving a Face to ... Faceless\" (Apr 2023).",
        "flame_tp_ids": []
    },
    "FP-0011": {
        "name": "IP-KVM / Remote-Management Exposure",
        "description": "Infrastructure exposing IP-KVM hardware or remote-management (RMM) services to the public internet. 2026 reporting on DPRK IT-worker operations describes laptop farms built on IP-KVM devices -- PiKVM, TinyPilot, JetKVM -- with RMM tooling (AnyDesk, TeamViewer, RustDesk, Chrome Remote Desktop, GoTo/LogMeIn) as the fallback layer where KVM hardware is unavailable. Those connections are reported to originate predominantly from Astrill VPN addresses, a population this pipeline already resolves.\nMITRE ATT&CK covers the technique as T1219.003 (Remote Access Hardware); detection strategy DET0159 targets TinyPilot and PiKVM specifically, but is host-based (USB enumeration, EDID announcements, mount paths) and therefore unavailable to an external pipeline. This fingerprint is the complementary network-side view.\nPopulated by scripts/enrich_rmm_exposure.py. Signatures (HTTP titles and favicon hashes) come from runZero, \"Out-of-Band, Part 1: the new gen of IP KVMs & how to find them\"; ports are vendor defaults.\nSCOPING NOTE: an IP-KVM on the public internet is unusual and worth a look; RDP and VNC are ubiquitous and are scored far lower on purpose. A hit inside a large shared-hosting ASN is a lead, not an attribution -- the ASN's other customers are unrelated.",
        "flame_tp_ids": []
    }
};

// --- Static registries (maintained manually) ---

export const tpRegistry = {
    'TP-0001': 'Brand impersonation typosquat — single-character deviation from major brands',
    'TP-0002': 'Insurance/healthcare brand typosquat cluster targeting Aetna and similar',
    'TP-0003': 'Bulk DEA hosting infrastructure on OVH using disposable MX',
    'TP-0005': 'Allstate brand typosquat cluster with character substitution',
    'TP-0010': 'GName registrar bulk registration with Cloudflare, China nexus',
    'TP-0012': 'Character-substitution typosquat targeting tier-1 brands (Google, Amazon)',
    'TP-0013': 'Adobe brand typosquat cluster with suffix/prefix manipulation',
    'TP-0015': 'High-confidence typosquat evidence cluster for financial/enterprise brands (BMO, Adobe)',
    'TP-0017': 'Numeric domain cluster on .xyz TLD — suspected automated registration',
    'TP-0019': 'Prefix-manipulation typosquat cluster targeting insurance brands',
};

/** Column header tooltips */
export const columnTooltips = {
    domain: 'Fully qualified domain name being investigated',
    fp_id: 'Infrastructure fingerprint ID — a pattern of shared hosting, registrar, or DNS indicators',
    confidence: 'Match confidence score (0-100%). Higher = stronger evidence the domain matches the fingerprint pattern',
    flame_tp_ids: 'FLAME Threat Path IDs — structured threat intelligence tracking identifiers',
    tld: 'Top-level domain extension (e.g. .com, .xyz, .info)',
    registrar: 'Domain registrar organization (from WHOIS/RDAP)',
};

/** KPI tooltips */
export const kpiTooltips = {
    total_domains: 'Total number of domains monitored in the pipeline, including all sources',
    matched_domains: 'Domains matching at least one infrastructure fingerprint pattern',
    unique_fingerprints: 'Number of distinct fingerprint patterns that matched at least one domain',
    total_clusters: 'Infrastructure clusters where ≥3 domains share MX, IP, or registrar+NS',
};
