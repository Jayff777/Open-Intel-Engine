import re

def detect_ioc_type(value: str) -> str:
    v = value.strip()
    if re.match(r'^https?://', v, re.IGNORECASE):
        return "URL"
    if re.match(r'^[a-f0-9]{64}$', v, re.IGNORECASE):
        return "SHA256"
    if re.match(r'^[a-f0-9]{40}$', v, re.IGNORECASE):
        return "SHA1"
    if re.match(r'^[a-f0-9]{32}$', v, re.IGNORECASE):
        return "MD5"
    if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', v):
        parts = v.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            return "IPv4"
    if re.match(r'^[0-9a-f:]{2,39}$', v, re.IGNORECASE) and ':' in v:
        return "IPv6"
    if re.match(r'^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$', v, re.IGNORECASE):
        return "Domain"
    return "Unknown"

def is_ip(ioc_type: str) -> bool:
    return ioc_type in ("IPv4", "IPv6")

def is_hash(ioc_type: str) -> bool:
    return ioc_type in ("MD5", "SHA1", "SHA256")

def is_domain(ioc_type: str) -> bool:
    return ioc_type == "Domain"

def is_url(ioc_type: str) -> bool:
    return ioc_type == "URL"
