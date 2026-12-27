
import re
from urllib.parse import urlparse, unquote

BAD_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "bank", "password", "wallet", "bonus", "gift", "free", "support",
    "vhod", "proverka", "podtverdit",
]
BAD_ZONES = {"xyz", "top", "click", "icu", "work", "tk", "ml", "ga",
                   "cf", "gq", "buzz", "monster", "rest", "cam"}

SHORT_LINKS = {"goo.gl", "t.co", "clck.ru", "vk.cc", "ok.me"}

BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "sberbank": ["sberbank.ru", "sber.ru"],
    "sber": ["sberbank.ru", "sber.ru"],
    "tbank": ["tbank.ru"],
    "gosuslugi": ["gosuslugi.ru"],
    "vk": ["vk.com", "vk.ru"],
    "yandex": ["yandex.ru", "yandex.com"],
}

FEATURE_NAMES = [
    "url_length", "num_dots", "num_hyphens", "num_digits", "num_subdomains",
    "has_at", "has_ip", "not_https", "suspicious_words", "suspicious_tld",
    "is_shortener", "has_punycode", "num_percent", "brand_lookalike",
    "path_length", "has_port",
]


def find_urls(text: str) -> list:
    text = text.strip()
    urls = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", text, flags=re.IGNORECASE)
    if not urls and " " not in text and "." in text:
        urls = [text]
    links = []
    for url in urls:
        links.append(url.rstrip(".,;:!?)"))
    return links


def parse_url(url: str):
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url, urlparse(url)


def domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def replace_numbers(s: str) -> str:
    return s.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"}))


def fake_brand(host: str) -> int:
    site = domain(host)
    for brand, sites in BRANDS.items():
        if site in sites:
            return 0
    name = replace_numbers(host.replace("-", ""))
    for brand, sites in BRANDS.items():
        if len(brand) < 3: 
            continue
        if brand in name:
            return 1
    return 0


def extract_features(url: str) -> list:
    full, url_parts = parse_url(url)
    host = (url_parts.hostname or "").lower()
    if url_parts.scheme.lower() not in ("http", "https") or not host or "." not in host or any(c.isspace() for c in host):
        raise ValueError("Некорректная ссылка")
    text = unquote(full.lower())
    tld = host.split(".")[-1] if "." in host else ""
    is_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))
    parts = host.split(".")

    return [
        len(url),
        host.count("."),
        host.count("-"),
        sum(c.isdigit() for c in host),
        max(len(parts) - 2, 0),
        int("@" in url),
        int(is_ip),
        int(url_parts.scheme != "https"),
        sum(w in text for w in BAD_WORDS),
        int(tld in BAD_ZONES),
        int(domain(host) in SHORT_LINKS),
        int("xn--" in host),
        url.count("%"),
        0 if is_ip else fake_brand(host),
        len(url_parts.path) + len(url_parts.query),
        int(url_parts.port is not None and url_parts.port not in (80, 443)),         
    ]


def explain(features: list) -> list:
    signs = dict(zip(FEATURE_NAMES, features))
    reasons = []
    if signs["has_ip"]:
        reasons.append("Вместо названия сайта в адресе стоит IP-адрес")
    if signs["brand_lookalike"]:
        reasons.append("Домен имитирует известный бренд, но не принадлежит ему")
    if signs["has_at"]:
        reasons.append("В адресе есть символ «@» — он может скрывать настоящий сайт")
    if signs["not_https"]:
        reasons.append("Соединение без шифрования (HTTP, а не HTTPS)")
    if signs["suspicious_words"] >= 1:
        reasons.append("В адресе есть слова, типичные для фишинга (login, verify, secure и т.п.)")
    if signs["suspicious_tld"]:
        reasons.append("Подозрительная доменная зона (.xyz, .top и подобные)")
    if signs["is_shortener"]:
        reasons.append("Сокращённая ссылка: нельзя увидеть, куда она ведёт")
    if signs["has_punycode"]:
        reasons.append("Домен записан в punycode — так маскируют похожие символы")
    if signs["num_subdomains"] >= 3:
        reasons.append("Слишком много поддоменов в адресе")
    if signs["num_hyphens"] >= 3:
        reasons.append("Много дефисов в домене")
    if signs["url_length"] > 75:
        reasons.append("Очень длинный адрес")
    if signs["has_port"]:
        reasons.append("Нестандартный порт в адресе")
    return reasons
