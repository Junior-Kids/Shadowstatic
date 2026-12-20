import re
from rules.signatures import IOC_PATTERNS, IGNORED_IPS, NOTABLE_IPS, PUBLIC_DNS_IPS

def _is_template_url(url):
    # Format-string placeholders ({domain}, {encoded}, ...) are code templates, not hardcoded endpoints.
    return "{" in url or "}" in url

def extract_iocs(text):
    iocs = {}
    for ioc_type, pattern in IOC_PATTERNS.items():
        matches = set(re.findall(pattern, text))

        if ioc_type == "URL":
            matches = {u for u in matches if not _is_template_url(u)}

        if ioc_type == "IPv4":
            matches = {ip for ip in matches if all(int(o) <= 255 for o in ip.split("."))}
            notable = {ip for ip in matches if ip in NOTABLE_IPS}
            matches = {
                ip for ip in matches
                if ip not in notable and not any(ip.startswith(x) for x in IGNORED_IPS)
            }
            dns = {ip for ip in matches if ip in PUBLIC_DNS_IPS}
            matches -= dns
            if dns:   # info only: public DNS is not C2, not scored
                iocs["Public DNS (info)"] = sorted(f"{ip} ({PUBLIC_DNS_IPS[ip]})" for ip in dns)
            if notable:
                iocs["Notable IPv4"] = sorted(
                    f"{ip} ({NOTABLE_IPS[ip]})" for ip in notable
                )

        if matches:
            iocs[ioc_type] = sorted(matches)

    return iocs
