#!/usr/bin/env python3
"""ScopeLens: утилита пассивной атрибуции публичных IP.

По умолчанию используются открытые реестры и пассивные базы; прямых
подключений к проверяемому IP нет. Отдельный активный режим запускает DNS
и выборочные TLS/SNI-подключения к порту 443.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


USER_AGENT = "ScopeLens/0.3"
TIMEOUT = 8
RIPESTAT_BASE = "https://stat.ripe.net/data"
MNEMONIC_PDNS_BASE = "https://api.mnemonic.no/pdns/v3"
HISTORICAL_DNS_AGE_DAYS = 30
MNEMONIC_RECORD_LIMIT = 1000
BOOTSTRAP_URLS = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}

UI = {
    "ru": {
        "passive_notice": "ПАССИВНЫЙ РЕЖИМ | прямых подключений к цели нет",
        "disclosure": "IP отправляются в RDAP, RIPEstat, Censys, InternetDB и mnemonic PassiveDNS для пассивной атрибуции.",
        "target_prompt": "Введите IP-адрес, IPv4-диапазон последнего октета или путь к файлу со списком IP: ",
        "invalid_ip": "Пропущены некорректные IP-адреса или диапазоны: ",
        "no_valid_ip": "Не найдено корректных IP-адресов.",
        "input_error": "Ошибка ввода",
        "rdap": "Реестр",
        "bgp": "BGP",
        "not_found": "не найдено",
        "no_name": "имя не указано",
        "range_unknown": "диапазон неизвестен",
        "country_unknown": "страна неизвестна",
        "none_value": "нет",
        "target_label": "Цель",
        "organization_prompt": "Название тестируемой организации (обязательно; варианты через запятую): ",
        "country_prompt": "Страна тестирования (двухбуквенный код; Enter — Россия): ",
        "country_label": "Ожидаемая страна",
        "location_label": "Примерная геолокация IP",
        "probability_label": "Вероятность общего хостинга",
        "country_warning": "ВНИМАНИЕ: СТРАНА ОТЛИЧАЕТСЯ ОТ УКАЗАННОЙ",
        "org_match": "Организация найдена в данных",
        "org_missing": "Организация не найдена в просмотренных данных",
        "org_skipped": "Организация не указана",
        "country_match": "Страна совпала",
        "country_mismatch": "Страна в данных отличается",
        "country_missing": "Страна в источниках не определена",
        "no_location": "не определена",
        "unknown": "неизвестно",
        "verdict_label": "ВЕРДИКТ",
        "verdict_cdn": "ВЕРОЯТНО, ЭТО CDN",
        "verdict_hosting": "ВЕРОЯТНО, ЭТО ВИРТУАЛЬНЫЙ ХОСТИНГ",
        "verdict_no_signal": "ПРИЗНАКОВ МАССОВОГО ХОСТИНГА НЕ НАЙДЕНО",
        "verdict_org_match": "IP почти наверняка относится к указанной организации",
        "verdict_other_org": "ВЕРОЯТНО, УЗЕЛ НЕ ОТНОСИТСЯ К ТЕСТИРУЕМОЙ ОРГАНИЗАЦИИ",
        "verdict_unknown": "НЕДОСТАТОЧНО ДАННЫХ",
        "reason_label": "Почему",
        "domain_count_label": "Связанные домены",
        "examples_label": "Примеры",
        "domains_word": "доменов",
        "source_ok": "данные получены",
        "source_unavailable": "источник недоступен",
        "network_label": "Зарегистрированная сеть",
        "route_label": "Оператор сети",
        "keyword_matches": "Совпали ключевые слова",
        "not_assessed_note": "Ключевые слова не заданы.",
        "direct_note": "Название сети или домен совпали с ключевым словом.",
        "provider_note": "Совпали только данные оператора сети.",
        "none_note": "Совпадений с заданными словами нет.",
        "not_run": "Не запускалась.",
        "active_method": "dig, nslookup, host и TLS/SNI",
        "censys_required_error": "Не задан токен Censys. Установи CENSYS_PAT.",
        "active_note": "Проверяются DNS и TLS/SNI на 443; HTTP-запросы и сканирование портов не выполняются.",
        "lookup_failed": "ошибка запроса",
        "reports_saved": "Отчёты сохранены: {count} JSON-файлов",
        "reports_folder": "Папка",
        "censys_key_prompt": "Censys Personal Access Token (ввод скрыт): ",
        "limitation_registry": "Данные реестра описывают регистрацию/назначение адреса, но не обязательно текущего конечного пользователя.",
        "limitation_bgp": "Origin ASN показывает сеть, объявляющую маршрут, а не обязательно клиента, использующего IP.",
        "limitation_observations": "Censys и InternetDB показывают пассивные наблюдения; данные могут отсутствовать или устареть.",
        "limitation_no_match": "Отсутствие результата не доказывает, что организация не связана с IP.",
        "limitation_authorization": "Отчёт не подтверждает разрешение на тестирование.",
        "query_rdap": "Проверяю регистрационные данные…",
        "query_ripestat": "Определяю оператора сети и известные имена…",
        "query_asn": "Уточняю оператора сети AS{asn}…",
        "query_censys": "Запрашиваю индекс Censys…",
        "query_internetdb": "Запрашиваю InternetDB…",
        "query_mnemonic": "Запрашиваю историю DNS в mnemonic…",
        "historical_domains_label": "Исторические домены (mnemonic)",
        "host_progress": "Проверяю IP {current}/{total}: {ip}",
        "interrupted": "Остановлено пользователем. Уже сохранённые отчёты оставлены на диске.",
        "active_notice": "DNS-утилиты запрашивают настроенный резолвер; TLS/SNI устанавливает соединение с IP:443 для каждого указанного домена.",
        "active_host": "DNS для {ip}:",
        "active_ptr": "  PTR: {value}",
        "active_forward": "  {name} — A: {a}; AAAA: {aaaa}",
        "active_tool": "  {tool}:",
        "tool_unavailable": "утилита не установлена",
        "active_only_notice": "АКТИВНЫЙ РЕЖИМ | только DNS и TLS/SNI; пассивные источники отключены",
        "ptr_label": "Имена/домены",
        "summary_label": "Итог",
        "names_label": "имена",
        "sni_label": "Домены и имена на IP/443",
        "hosting_type": "Хостинг/CDN по пассивным признакам",
        "active_sni_result": "TLS/SNI {domain}: {result}",
        "ports_label": "порты",
        "cli_description": "ScopeLens: пассивная атрибуция IP и отдельный активный режим DNS/TLS.",
        "ip_help": "IP-адрес или IPv4-диапазон последнего октета в формате адрес-конечный октет; флаг можно повторить",
        "file_help": "Файл со списком IP, по одному адресу в строке",
        "internetdb_label": "InternetDB",
        "dns_mode_exclusive": "--active выполняет только активные DNS/TLS-проверки.",
        "field_names": {
            "RDAP name": "имя сети в RDAP",
            "RDAP entities and remarks": "организация и примечания RDAP",
            "RIPEstat PTR": "PTR в RIPEstat",
            "Censys hostnames": "имена хостов Censys",
            "InternetDB hostnames/domains": "имена и домены InternetDB",
        },
    }
}


def fetch_json(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = TIMEOUT,
) -> dict[str, Any]:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    request = Request(url, headers=request_headers)
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return json.loads(body)
    except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {"_error": f"{type(exc).__name__}: {exc}", "_url": url}


def fetch_text(url: str, headers: dict[str, str] | None = None) -> str:
    request_headers = {"User-Agent": USER_AGENT}
    if headers:
        request_headers.update(headers)
    request = Request(url, headers=request_headers)
    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            return response.read().decode("utf-8", errors="replace")
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc


_BOOTSTRAP_CACHE: dict[int, dict[str, Any]] = {}


def rdap_url_for(ip: ipaddress._BaseAddress) -> str:
    family = ip.version
    if family not in _BOOTSTRAP_CACHE:
        _BOOTSTRAP_CACHE[family] = fetch_json(BOOTSTRAP_URLS[family])
    bootstrap = _BOOTSTRAP_CACHE[family]
    if "_error" in bootstrap:
        raise RuntimeError(bootstrap["_error"])

    matches: list[tuple[int, str]] = []
    for prefixes, urls in bootstrap.get("services", []):
        if not urls:
            continue
        for prefix in prefixes:
            try:
                network = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue
            if ip in network:
                matches.append((network.prefixlen, urls[0]))
    if not matches:
        raise RuntimeError("No RDAP service found in the IANA bootstrap data")
    _, base_url = max(matches, key=lambda item: item[0])
    return f"{base_url.rstrip('/')}/ip/{quote(str(ip), safe=':')}"


def rdap_lookup(ip: ipaddress._BaseAddress) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        url = rdap_url_for(ip)
    except RuntimeError as exc:
        return {"_error": str(exc)}, {}
    raw = fetch_json(url)
    if "_error" in raw:
        return raw, {}

    remarks: list[str] = []
    for item in raw.get("remarks", []) or []:
        remarks.extend(str(x) for x in item.get("description", []) or [])

    entities: list[str] = []
    def walk_entities(items: list[dict[str, Any]]) -> None:
        for entity in items or []:
            vcard = entity.get("vcardArray", [])
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for field in vcard[1]:
                    if len(field) >= 4 and field[0] in ("fn", "org"):
                        value = field[3]
                        if isinstance(value, list):
                            value = " ".join(str(part) for part in value if part)
                        if value:
                            entities.append(str(value))
            walk_entities(entity.get("entities", []) or [])

    walk_entities(raw.get("entities", []) or [])
    cidrs = raw.get("cidr0_cidrs", []) or []
    cidr_text = [
        f"{item.get('v4prefix') or item.get('v6prefix')}/{item.get('length')}"
        for item in cidrs
    ]
    summary = {
        "name": raw.get("name"),
        "handle": raw.get("handle"),
        "range": (
            f"{raw.get('startAddress')} - {raw.get('endAddress')}"
            if raw.get("startAddress") or raw.get("endAddress")
            else None
        ),
        "cidrs": cidr_text,
        "country": raw.get("country"),
        "type": raw.get("type"),
        "status": raw.get("status"),
        "entities": sorted(set(entities)),
        "remarks": remarks,
        "rdap_url": url,
    }
    return raw, summary


def ripestat_lookup(endpoint: str, resource: str) -> dict[str, Any]:
    query = urlencode({"resource": resource})
    return fetch_json(f"{RIPESTAT_BASE}/{endpoint}/data.json?{query}")


_ASN_OVERVIEW_CACHE: dict[str, dict[str, Any]] = {}


def ripestat_as_overview(asn: str) -> dict[str, Any]:
    key = str(asn).removeprefix("AS")
    if key not in _ASN_OVERVIEW_CACHE:
        _ASN_OVERVIEW_CACHE[key] = ripestat_lookup("as-overview", f"AS{key}")
    return _ASN_OVERVIEW_CACHE[key]


def ripestat_summary(
    network_raw: dict[str, Any],
    ptr_raw: dict[str, Any],
    asn_overviews: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    network_data = network_raw.get("data", {}) if isinstance(network_raw, dict) else {}
    asn_items = network_data.get("asns", []) or []
    asn_overviews = asn_overviews or {}
    asns = []
    for item in asn_items:
        asn = item.get("asn") if isinstance(item, dict) else item
        overview = asn_overviews.get(str(asn), {})
        overview_data = overview.get("data", {}) if isinstance(overview, dict) else {}
        if isinstance(item, dict):
            asns.append({
                "asn": asn,
                "holder": item.get("holder") or item.get("name") or overview_data.get("holder"),
            })
        else:
            asns.append({"asn": asn, "holder": overview_data.get("holder")})
    ptr_data = ptr_raw.get("data", {}) if isinstance(ptr_raw, dict) else {}
    raw_ptrs = ptr_data.get("result")
    if isinstance(raw_ptrs, str):
        raw_ptrs = [raw_ptrs]
    if not isinstance(raw_ptrs, list):
        raw_ptrs = []
    ptrs = unique_names([value for value in raw_ptrs if isinstance(value, str)])
    return {
        "prefix": network_data.get("prefix"),
        "asns": asns,
        "ptr": ptrs[0] if len(ptrs) == 1 else None,
        "ptrs": ptrs,
        "ptr_error": ptr_data.get("error") or ptr_raw.get("_error"),
    }


def collect_censys(ip: str, token: str) -> dict[str, Any]:
    url = f"https://api.platform.censys.io/v3/global/asset/host/{quote(ip, safe=':')}"
    raw = fetch_json(
        url,
        {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.censys.api.v3.host.v1+json",
        },
        timeout=8,
    )
    if "_error" in raw:
        return {"raw": raw, "summary": {"error": raw["_error"], "url": url}}
    result = raw.get("result", raw)
    resource = result.get("resource", result) if isinstance(result, dict) else {}
    dns = resource.get("dns", {}) or {}
    services = resource.get("services", []) or []
    names = dns.get("names", []) or []
    if isinstance(names, str):
        names = [names]
    service_ports = sorted({service.get("port") for service in services if isinstance(service, dict) and service.get("port") is not None})
    network = resource.get("autonomous_system", {}) or {}
    whois = resource.get("whois", {}) or {}
    whois_network = whois.get("network", {}) or {}
    whois_org = whois.get("organization", {}) or {}
    location = resource.get("location", {}) or {}
    return {
        "raw": raw,
        "summary": {
            "found": True,
            "hostnames": names,
            "organization_names": [name for name in (whois_network.get("name"), whois_org.get("name")) if name],
            "service_count": len(services),
            "ports": service_ports,
            "asn": network.get("asn"),
            "as_name": network.get("name") or network.get("description"),
            "location": {
                "city": location.get("city"),
                "province": location.get("province"),
                "country": location.get("country"),
                "country_code": location.get("country_code"),
                "latitude": (location.get("coordinates") or {}).get("latitude"),
                "longitude": (location.get("coordinates") or {}).get("longitude"),
            },
            "url": url,
        },
    }

def collect_internetdb(ip: str) -> dict[str, Any]:
    """Always query passive Shodan InternetDB; it needs no API key."""
    url = f"https://internetdb.shodan.io/{quote(ip, safe=':')}"
    raw = fetch_json(url, timeout=8)
    if "_error" in raw:
        if "404" in raw["_error"]:
            raw = {"ip": ip, "ports": [], "hostnames": [], "_not_found": True}
        else:
            return {
                "raw": raw,
                "summary": {
                    "error": raw["_error"],
                    "data_source": "Shodan InternetDB",
                    "url": "https://internetdb.shodan.io/{ip}",
                },
            }
    names = raw.get("hostnames", []) or []
    return {
        "raw": raw,
        "summary": {
            "found": not raw.get("_not_found", False),
            "hostnames": names,
            "domains": names,
            "ports": raw.get("ports", []) or [],
            "cpes": raw.get("cpes", []) or [],
            "tags": raw.get("tags", []) or [],
            "vulnerabilities": raw.get("vulns", []) or [],
            "data_source": "Shodan InternetDB",
            "url": "https://internetdb.shodan.io/{ip}",
        },
    }

def unique_names(values: list[Any]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            continue
        name = value.strip().rstrip(".").lower()
        if not name or name in seen or " " in name or len(name) > 253:
            continue
        if not re.fullmatch(r"[a-z0-9._-]+", name):
            continue
        seen.add(name)
        result.append(name)
    return result


def collect_mnemonic_history(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, Any]:
    record_type = "a" if ip.version == 4 else "aaaa"
    params = urlencode({"rrType": record_type, "limit": MNEMONIC_RECORD_LIMIT})
    raw = fetch_json(f"{MNEMONIC_PDNS_BASE}/{quote(str(ip), safe=':')}?{params}")
    summary: dict[str, Any] = {
        "data_source": "mnemonic PassiveDNS",
        "minimum_age_days": HISTORICAL_DNS_AGE_DAYS,
        "domains": [],
        "records": [],
    }
    if not isinstance(raw, dict):
        summary["error"] = "Некорректный ответ API"
        return {"summary": summary}
    if raw.get("_error") or raw.get("responseCode") != 200 or not isinstance(raw.get("data"), list):
        summary["error"] = raw.get("_error") or f"Некорректный ответ API ({raw.get('responseCode')})"
        return {"summary": summary}

    latest_by_domain: dict[str, dict[str, Any]] = {}
    for record in raw["data"]:
        if not isinstance(record, dict) or str(record.get("rrtype", "")).lower() != record_type:
            continue
        answer = record.get("answer")
        try:
            if not isinstance(answer, str) or ipaddress.ip_address(answer) != ip:
                continue
        except ValueError:
            continue
        names = unique_names([record.get("query")])
        last_seen = record.get("lastSeenTimestamp")
        if not names or "." not in names[0] or type(last_seen) is not int or last_seen <= 0:
            continue
        name = names[0]
        previous = latest_by_domain.get(name)
        if previous is None or last_seen > previous["last_seen_timestamp_ms"]:
            latest_by_domain[name] = {
                "domain": name,
                "record_type": record_type.upper(),
                "last_seen_timestamp_ms": last_seen,
                "first_seen_timestamp_ms": record.get("firstSeenTimestamp"),
            }

    cutoff_ms = int(time.time() * 1000) - HISTORICAL_DNS_AGE_DAYS * 86_400_000
    history = [record for record in latest_by_domain.values() if record["last_seen_timestamp_ms"] <= cutoff_ms]
    count = raw.get("count")
    summary.update(
        domains=[record["domain"] for record in history],
        records=history,
        truncated=count > len(raw["data"]) if isinstance(count, int) else len(raw["data"]) == MNEMONIC_RECORD_LIMIT,
    )
    return {"summary": summary}


def source_hostnames(report: dict[str, Any]) -> list[str]:
    names: list[Any] = []
    ripe = report.get("ripestat", {}).get("summary", {})
    names.extend(ripe.get("ptrs", []) or [])
    ptr = ripe.get("ptr")
    if ptr:
        names.append(ptr)
    censys = report.get("censys", {}).get("summary", {})
    names.extend(censys.get("hostnames", []) or [])
    internetdb = report.get("internetdb", {}).get("summary", {})
    names.extend(internetdb.get("hostnames", []) or [])
    names.extend(internetdb.get("tls_443_domains", []) or [])
    return unique_names(names)



RUSSIAN_TRANSLITERATION = str.maketrans(dict(zip(
    "абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
    (
        "a", "b", "v", "g", "d", "e", "yo", "zh", "z", "i", "y", "k", "l", "m", "n", "o",
        "p", "r", "s", "t", "u", "f", "kh", "ts", "ch", "sh", "shch", "", "y", "", "e", "yu", "ya",
    ),
    strict=True,
)))


def organization_name_matches(term: str, value: str) -> bool:
    term_words = re.findall(r"[^\W_]+", term.casefold())
    value_words = re.findall(r"[^\W_]+", value.casefold())
    if not term_words or not value_words:
        return False

    def transliterate(words: list[str]) -> list[str]:
        return [word.translate(RUSSIAN_TRANSLITERATION) if re.fullmatch(r"[а-яё]+", word) else word for word in words]

    def matches(expected: list[str], observed: list[str]) -> bool:
        width = len(expected)
        compact_term = "".join(expected)
        return bool(compact_term) and (
            compact_term in observed
            or any(observed[index:index + width] == expected for index in range(len(observed) - width + 1))
        )

    return (
        matches(term_words, value_words)
        or matches(transliterate(term_words), value_words)
        or matches(term_words, transliterate(value_words))
    )


def keyword_assessment(report: dict[str, Any], keywords: list[str], lang: str) -> dict[str, Any]:
    ui = UI["ru"]
    if not keywords:
        return {"label": "NOT_ASSESSED", "matches": [], "note": ui["not_assessed_note"]}

    rdap = report.get("rdap", {}).get("summary", {})
    ripe = report.get("ripestat", {}).get("summary", {})
    censys = report.get("censys", {}).get("summary", {})
    internetdb = report.get("internetdb", {}).get("summary", {})
    strong_fields = {
        "RDAP name": str(rdap.get("name") or ""),
        "RDAP entities and remarks": " ".join(rdap.get("entities", []) + rdap.get("remarks", [])),
        "RIPEstat PTR": " ".join(ripe.get("ptrs", []) or []) + " " + str(ripe.get("ptr") or ""),
        "Censys hostnames": " ".join(censys.get("hostnames", []) or []),
        "InternetDB hostnames/domains": " ".join((internetdb.get("hostnames", []) or []) + (internetdb.get("domains", []) or [])),
    }
    weak_fields = {
        "RIPEstat ASN holders": " ".join(str(item.get("holder") or "") for item in ripe.get("asns", [])),
        "Censys ASN name": str(censys.get("as_name") or ""),
        "InternetDB tags": " ".join(internetdb.get("tags", []) or []),
    }
    matches: list[dict[str, str]] = []
    for keyword in keywords:
        if not keyword.strip():
            continue
        for field_name, value in strong_fields.items():
            if organization_name_matches(keyword, value):
                matches.append({"keyword": keyword, "field": field_name, "strength": "direct-text-match"})
        for field_name, value in weak_fields.items():
            if organization_name_matches(keyword, value):
                matches.append({"keyword": keyword, "field": field_name, "strength": "network-provider-match"})
    if any(item["strength"] == "direct-text-match" for item in matches):
        label, note = "DIRECT_MATCH_REVIEW", ui["direct_note"]
    elif matches:
        label, note = "PROVIDER_MATCH_ONLY", ui["provider_note"]
    else:
        label, note = "NO_KEYWORD_MATCH", ui["none_note"]
    return {"label": label, "matches": matches, "note": note}

@lru_cache(maxsize=1)
def load_public_suffix_library() -> ctypes.CDLL | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        library = ctypes.CDLL("libpsl.so.5")
    except OSError:
        return None
    library.psl_builtin.argtypes = []
    library.psl_builtin.restype = ctypes.c_void_p
    library.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    library.psl_registrable_domain.restype = ctypes.c_char_p
    return library


def registrable_domains(names: list[str]) -> set[str]:
    library = load_public_suffix_library()
    context = library.psl_builtin() if library else None
    result: set[str] = set()
    for name in names:
        if "." not in name:
            continue
        if library and context:
            domain = library.psl_registrable_domain(context, name.encode("ascii"))
            if domain:
                result.add(domain.decode("ascii"))
        else:
            result.add(".".join(name.split(".")[-2:]))
    return result


def hosting_classification(report: dict[str, Any], org_terms: list[str], expected_country: str, lang: str) -> dict[str, Any]:
    """Explain a conservative, heuristic shared-hosting estimate from passive evidence."""
    cdn_names = ("cloudflare", "akamai", "fastly", "cloudfront", "bunnycdn", "bunny.net", "imperva", "gcore", "cdn77", "stackpath", "limelight", "edgecast")
    rdap = report.get("rdap", {}).get("summary", {})
    ripe = report.get("ripestat", {}).get("summary", {})
    censys = report.get("censys", {}).get("summary", {})
    internetdb = report.get("internetdb", {}).get("summary", {})
    ui = UI["ru"]
    provider_values = [rdap.get("name") or "", censys.get("as_name") or ""]
    provider_values.extend(item.get("holder") or "" for item in ripe.get("asns", []))
    provider_values.extend(censys.get("organization_names", []) or [])
    provider_text = " ".join(str(value) for value in provider_values).casefold()
    cdn_matches = [name for name in cdn_names if name in provider_text]
    domains = unique_names((censys.get("hostnames", []) or []) + (internetdb.get("hostnames", []) or []) + (ripe.get("ptrs", []) or []))
    registrable = registrable_domains(domains)

    unrelated_domains = [
        domain for domain in domains
        if org_terms and not any(organization_name_matches(term, domain) for term in org_terms)
    ]
    matching_domains = [
        domain for domain in domains
        if any(organization_name_matches(term, domain) for term in org_terms)
    ]
    matching_registrable = registrable_domains(matching_domains)
    unrelated_registrable = registrable_domains(unrelated_domains) - matching_registrable

    text_fields = [
        str(rdap.get("name") or ""),
        " ".join(rdap.get("entities", []) + rdap.get("remarks", [])),
        provider_text,
        " ".join(internetdb.get("tags", []) or []),
    ]
    matched_terms = [
        term for term in org_terms
        if any(organization_name_matches(term, value) for value in text_fields)
        or any(organization_name_matches(term, domain) for domain in domains)
    ]
    matched_domain_terms = [
        term for term in org_terms
        if any(organization_name_matches(term, domain) for domain in domains)
    ]
    matched_network_terms = [
        term for term in org_terms
        if any(organization_name_matches(term, value) for value in text_fields[:3])
    ]
    organization_match = bool(matched_domain_terms or matched_network_terms)
    if not org_terms:
        org_status = "not_provided"
        org_text = ui["org_skipped"]
    elif matched_terms:
        org_status = "matched"
        org_text = f"{ui['org_match']}: {', '.join(matched_terms)}"
    else:
        org_status = "not_found"
        org_text = ui["org_missing"]

    location = censys.get("location", {}) or {}
    observed_country = (location.get("country_code") or rdap.get("country") or "").upper()
    if observed_country and observed_country == expected_country:
        country_status, country_text = "matched", ui["country_match"]
    elif observed_country:
        country_status = "mismatch"
        country_text = f"{ui['country_mismatch']} ({observed_country})"
    else:
        country_status, country_text = "not_found", ui["country_missing"]

    historical_domains = report.get("mnemonic", {}).get("summary", {}).get("domains", [])
    unrelated_historical_domains = [
        domain for domain in historical_domains
        if org_terms and not any(organization_name_matches(term, domain) for term in org_terms)
    ]
    all_registrable = registrable | registrable_domains(historical_domains)
    historical_matching_domains = [
        domain for domain in historical_domains
        if any(organization_name_matches(term, domain) for term in org_terms)
    ]
    extra_historical_registrable = (
        registrable_domains(unrelated_historical_domains)
        - registrable_domains(historical_matching_domains)
        - registrable
    )
    score: int | None = None
    if len(unrelated_registrable) >= 2:
        score = 100
    elif len(all_registrable) >= 2 and extra_historical_registrable:
        score = 90 if len(extra_historical_registrable) >= 2 else 80

    if cdn_matches:
        verdict = "LIKELY_CDN"
    elif score is not None:
        verdict = "LIKELY_SHARED_HOSTING"
    elif len(registrable) == 1 and org_terms and not matched_terms:
        verdict = "LIKELY_UNRELATED_ORGANIZATION"
    elif censys.get("error"):
        verdict = "INCONCLUSIVE"
    else:
        verdict = "NO_HOSTING_SIGNAL"

    if censys.get("error") and verdict == "INCONCLUSIVE":
        reason = "Censys не вернул данные; вывод о числе виртуальных хостов ненадёжен."
    else:
        breadth = f"Найдено {len(domains)} имён примерно из {len(registrable)} доменных зон."
        reason = f"{breadth} {org_text}. {ui['country_label']}: {country_text}."
        if cdn_matches:
            reason += f" Сеть принадлежит известному CDN-провайдеру: {', '.join(cdn_matches)}."
        elif verdict == "LIKELY_UNRELATED_ORGANIZATION":
            current_domain = next(iter(registrable))
            reason = f"Все найденные имена относятся к одному домену ({current_domain}). {org_text}. {ui['country_label']}: {country_text}."
        elif verdict == "NO_HOSTING_SIGNAL":
            reason += " Данных, указывающих на массовый хостинг, не найдено."
        elif score == 100:
            reason += f" Найдено самостоятельных доменов без ключевых слов организации: {len(unrelated_registrable)}. Это указывает на размещение нескольких независимых сайтов на одном IP."
        if score in (80, 90):
            reason += (
                f" История DNS добавила самостоятельных доменов без ключевых слов организации: "
                f"{len(extra_historical_registrable)}. IP мог обслуживать разные сайты в разное время."
            )
    return {
        "verdict": verdict, "probability_percent": score, "confidence_basis": reason,
        "linked_domain_count": len(domains), "registrable_domain_count_approx": len(registrable),
        "unrelated_domain_count": len(unrelated_domains),
        "unrelated_domains": unrelated_domains,
        "unrelated_registrable_domain_count": len(unrelated_registrable),
        "unrelated_historical_domains": unrelated_historical_domains,
        "cdn_provider_matches": cdn_matches, "linked_domains": domains,
        "organization_check": {
            "status": org_status,
            "terms": org_terms,
            "matched_terms": matched_terms,
            "matched_domain_terms": matched_domain_terms,
            "matched_network_terms": matched_network_terms,
            "organization_match": organization_match,
        },
        "country_check": {"expected": expected_country, "observed": observed_country or None, "status": country_status},
        "censys_available": not bool(censys.get("error")),
        "note": "Эвристическая оценка по числу связанных имён; общий IP может быть хостингом или CDN.",
    }


def enrich_ip(
    ip_text: str,
    org_terms: list[str],
    expected_country: str,
    censys_token: str,
    lang: str,
) -> dict[str, Any]:
    ui = UI["ru"]
    ip = ipaddress.ip_address(ip_text)
    print(f"  {ui['query_rdap']}", flush=True)
    rdap_raw, rdap_summary = rdap_lookup(ip)
    print(f"  {ui['query_ripestat']}", flush=True)
    network_raw = ripestat_lookup("network-info", ip_text)
    network_data = network_raw.get("data", {}) if isinstance(network_raw, dict) else {}
    asn_overviews: dict[str, dict[str, Any]] = {}
    for asn in network_data.get("asns", []) or []:
        asn_value = asn.get("asn") if isinstance(asn, dict) else asn
        if asn_value is not None:
            asn_value = str(asn_value).removeprefix("AS")
            if asn_value not in _ASN_OVERVIEW_CACHE:
                print(f"  {ui['query_asn'].format(asn=asn_value)}", flush=True)
            asn_overviews[asn_value] = ripestat_as_overview(asn_value)
    ptr_raw = ripestat_lookup("reverse-dns-ip", ip_text)

    report: dict[str, Any] = {
        "input_ip": ip_text,
        "queried_at_utc": datetime.now(timezone.utc).isoformat(),
        "rdap": {"summary": rdap_summary, "raw": rdap_raw},
        "ripestat": {
            "summary": ripestat_summary(network_raw, ptr_raw, asn_overviews),
            "raw_network_info": network_raw,
            "raw_as_overviews": asn_overviews,
            "raw_reverse_dns_ip": ptr_raw,
        },
        "optional_sources": {},
        "active_dns": {"ran": False, "note": ui["not_run"]},
        "limitations": [
            ui["limitation_registry"],
            ui["limitation_bgp"],
            ui["limitation_observations"],
            ui["limitation_no_match"],
            ui["limitation_authorization"],
        ],
        "report_language": lang,
    }
    print(f"  {ui['query_censys']}", flush=True)
    report["censys"] = collect_censys(ip_text, censys_token)
    report["optional_sources"]["censys"] = "queried"
    print(f"  {ui['query_internetdb']}", flush=True)
    report["internetdb"] = collect_internetdb(ip_text)
    report["optional_sources"]["internetdb"] = "queried_automatically"
    print(f"  {ui['query_mnemonic']}", flush=True)
    report["mnemonic"] = collect_mnemonic_history(ip)
    report["optional_sources"]["mnemonic"] = "queried_automatically"
    report["organization_assessment"] = keyword_assessment(report, org_terms, lang)
    report["passive_hostnames"] = source_hostnames(report)
    report["hosting_assessment"] = hosting_classification(report, org_terms, expected_country, lang)
    return report


def run_dns_tool(tool: str, query_name: str, record_type: str, reverse: bool = False) -> list[str]:
    executable = shutil.which(tool)
    if not executable:
        return []
    kind = "PTR" if reverse else record_type
    if tool == "dig":
        command = [executable, "+time=2", "+tries=1"]
        if kind in {"SOA", "NS"}:
            command += ["+noall", "+answer"]
            if kind == "SOA":
                command.append("+authority")
        else:
            command.append("+short")
        command += ["-x", query_name] if reverse else [kind, query_name]
    elif tool == "host":
        command = [executable, "-W", "2", "-R", "1", "-t", kind, query_name]
    else:
        command = [executable, f"-type={kind}", query_name]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []

    results: list[str] = []
    after_name = False
    for line in completed.stdout.splitlines():
        stripped = line.strip()
        if tool == "dig":
            if kind in {"SOA", "NS"}:
                fields = stripped.split(maxsplit=4)
                if len(fields) == 5 and fields[3] == kind and fields[1].isdigit():
                    # Preserve the SOA owner so NS can be queried at the zone apex.
                    results.append(f"{fields[0]} {fields[4]}" if kind == "SOA" else fields[4].rstrip("."))
                continue
            value = stripped.rstrip(".")
            if kind != "PTR":
                try:
                    address = ipaddress.ip_address(value)
                    if address.version == (4 if kind == "A" else 6):
                        results.append(str(address))
                except ValueError:
                    continue
            elif re.fullmatch(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*\.?", value):
                results.append(value.rstrip("."))
            continue

        if tool == "host":
            if kind == "PTR":
                match = re.search(r"domain name pointer\s+(\S+)", stripped, re.IGNORECASE)
                if match:
                    results.append(match.group(1).rstrip("."))
            else:
                match = re.search(r"has (?:IPv6 )?address\s+(\S+)", stripped, re.IGNORECASE)
                if match:
                    try:
                        address = ipaddress.ip_address(match.group(1))
                        if address.version == (4 if kind == "A" else 6):
                            results.append(str(address))
                    except ValueError:
                        pass
            continue
        if kind == "PTR":
            match = re.search(r"(?:name\s*=|^Name:\s*)(\S+)", stripped, re.IGNORECASE)
            if match:
                results.append(match.group(1).rstrip("."))
        elif re.match(r"^Name:\s*", stripped, re.IGNORECASE):
            after_name = True
        elif after_name and re.match(r"^Address(?:es)?:\s*", stripped, re.IGNORECASE):
            value = stripped.split(":", 1)[1].strip().split("#", 1)[0]
            try:
                address = ipaddress.ip_address(value)
                if address.version == (4 if kind == "A" else 6):
                    results.append(str(address))
            except ValueError:
                pass
    return list(dict.fromkeys(results))


def tls_certificate_fingerprint(ip_text: str, server_name: str | None) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip_text, 443), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=server_name) as tls:
            certificate = tls.getpeercert(binary_form=True)
    if not certificate:
        raise ssl.SSLError("server returned no certificate")
    return hashlib.sha256(certificate).hexdigest()


def emphasized(text: str, color: int = 96) -> str:
    if sys.stdout.isatty():
        return f"\033[1;{color}m{text}\033[0m"
    return text


def print_labeled(label: str, value: str, indent: str = "  ", *, highlight: bool = False) -> None:
    line = emphasized(f"{label}: {value}", color=93) if highlight else f"{emphasized(label)}: {value}"
    print(f"{indent}{line}")


def sni_result_text(result: dict[str, Any]) -> str:
    if result.get("handshake") != "успешно":
        error = result.get("error")
        return "Не удалось установить TLS-соединение с этим именем" + (f" ({error})" if error else "")
    difference = result.get("certificate_differs_from_no_sni")
    if difference is True:
        return "Для этого домена сервер показал отдельный сертификат. Значит, один IP обслуживает разные сайты по имени домена."
    if difference is False:
        return "Сертификат такой же, как без домена. Это не доказывает, что сервер не использует SNI."
    return "Соединение с доменом установлено, но сравнить сертификат с ответом без домена не удалось."

def active_dns_checks(reports: list[dict[str, Any]], lang: str) -> None:
    ui = UI["ru"]
    print(ui["active_notice"])
    tools = ("dig", "nslookup", "host")
    installed = {tool: shutil.which(tool) is not None for tool in tools}
    for report in reports:
        ip_text = report["input_ip"]
        print(f"\n{emphasized('DNS для')} {ip_text}:", flush=True)
        ptr_by_tool = {
            tool: run_dns_tool(tool, ip_text, "PTR", reverse=True) if installed[tool] else []
            for tool in tools
        }
        names = unique_names(
            report.get("passive_hostnames", [])
            + [name for answers in ptr_by_tool.values() for name in answers]
        )
        dns_results: dict[str, dict[str, Any]] = {}
        for tool in tools:
            print_labeled(tool, "")
            if not installed[tool]:
                print(f"    {ui['tool_unavailable']}")
                dns_results[tool] = {"available": False, "ptr_answers": [], "forward_answers_by_hostname": {}}
                continue
            print_labeled("PTR", ", ".join(ptr_by_tool[tool]) or ui["not_found"], indent="    ")
            forward: dict[str, dict[str, list[str]]] = {}
            for name in names:
                forward[name] = {
                    "A": run_dns_tool(tool, name, "A"),
                    "AAAA": run_dns_tool(tool, name, "AAAA"),
                }
                print(
                    f"    {emphasized(name)} — IPv4: {', '.join(forward[name]['A']) or ui['not_found']}; "
                    f"IPv6: {', '.join(forward[name]['AAAA']) or ui['not_found']}"
                )
                if tool == "dig":
                    soa = run_dns_tool(tool, name, "SOA")
                    zone = soa[0].split(maxsplit=1)[0] if soa else name
                    ns = run_dns_tool(tool, zone, "NS")
                    forward[name].update(SOA=soa, NS=ns)
                    print_labeled("SOA", ", ".join(soa) or ui["not_found"], indent="      ")
                    print_labeled(f"NS ({zone})", ", ".join(ns) or ui["not_found"], indent="      ")
                time.sleep(0.1)
            dns_results[tool] = {
                "available": True,
                "ptr_answers": ptr_by_tool[tool],
                "forward_answers_by_hostname": forward,
            }
        sni_results: dict[str, Any] = {"ran": bool(names), "baseline_fingerprint_sha256": None, "by_domain": {}}
        if names:
            try:
                baseline = tls_certificate_fingerprint(ip_text, None)
                sni_results["baseline_fingerprint_sha256"] = baseline
            except (OSError, ssl.SSLError, TimeoutError) as exc:
                baseline = None
                sni_results["baseline_error"] = f"{type(exc).__name__}: {exc}"
            for domain in names:
                try:
                    fingerprint = tls_certificate_fingerprint(ip_text, domain)
                    sni_results["by_domain"][domain] = {
                        "handshake": "успешно",
                        "certificate_fingerprint_sha256": fingerprint,
                        "certificate_differs_from_no_sni": (fingerprint != baseline) if baseline else None,
                        "interpretation": "разный сертификат указывает на выбор сертификата по SNI; одинаковый сертификат не доказывает отсутствие SNI",
                    }
                except (OSError, ssl.SSLError, TimeoutError) as exc:
                    sni_results["by_domain"][domain] = {"handshake": "ошибка", "error": f"{type(exc).__name__}: {exc}"}
        report["active_sni"] = sni_results
        for domain, result in sni_results["by_domain"].items():
            print_labeled(f"TLS/SNI {domain}", sni_result_text(result))
        report["active_dns"] = {
            "ran": True,
            "method": ui["active_method"],
            "results_by_tool": dns_results,
        }


def parse_keywords(text: str) -> list[str]:
    keywords: list[str] = []
    seen: set[str] = set()
    for item in re.split(r"[,;\n]", text):
        value = item.strip()
        key = value.casefold()
        if value and key not in seen:
            seen.add(key)
            keywords.append(value)
    return keywords


def load_targets(args: argparse.Namespace, lang: str) -> list[str]:
    ui = UI["ru"]
    if args.ip:
        raw_lines = args.ip
    elif args.file:
        raw_lines = Path(args.file).read_text(encoding="utf-8-sig").splitlines()
    else:
        entered = input(ui["target_prompt"]).strip()
        candidate = Path(entered.strip('"'))
        if candidate.is_file():
            raw_lines = candidate.read_text(encoding="utf-8-sig").splitlines()
        else:
            raw_lines = [entered]

    targets: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for line in raw_lines:
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        range_match = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3})-(\d{1,3})", value)
        if range_match:
            try:
                start_ip = ipaddress.IPv4Address(range_match.group(1))
                end_octet = int(range_match.group(2))
            except ipaddress.AddressValueError:
                invalid.append(value)
                continue
            start_octet = int(str(start_ip).rsplit(".", 1)[1])
            if end_octet > 255 or end_octet < start_octet:
                invalid.append(value)
                continue
            expanded = [str(ipaddress.IPv4Address(int(start_ip) + offset)) for offset in range(end_octet - start_octet + 1)]
        else:
            try:
                expanded = [str(ipaddress.ip_address(value))]
            except ValueError:
                invalid.append(value)
                continue
        for normalized in expanded:
            if normalized not in seen:
                seen.add(normalized)
                targets.append(normalized)
    if invalid:
        print(ui["invalid_ip"] + ", ".join(invalid), file=sys.stderr)
    if not targets:
        raise ValueError(ui["no_valid_ip"])
    return targets


def print_summary(report: dict[str, Any], lang: str) -> None:
    ui = UI["ru"]
    ip_text = report.get("input_ip", "?")
    rdap = report.get("rdap", {}).get("summary", {})
    ripe = report.get("ripestat", {}).get("summary", {})
    censys = report.get("censys", {}).get("summary", {})
    internetdb = report.get("internetdb", {}).get("summary", {})
    hosting = report.get("hosting_assessment", {})
    verdict = hosting.get("verdict", "INCONCLUSIVE")
    verdict_text = {
        "LIKELY_CDN": ui["verdict_cdn"],
        "LIKELY_SHARED_HOSTING": ui["verdict_hosting"],
        "NO_HOSTING_SIGNAL": ui["verdict_no_signal"],
        "LIKELY_UNRELATED_ORGANIZATION": ui["verdict_other_org"],
        "INCONCLUSIVE": ui["verdict_unknown"],
    }.get(verdict, ui["verdict_unknown"])
    country_check = hosting.get("country_check", {})
    organization = hosting.get("organization_check", {})
    if verdict == "NO_HOSTING_SIGNAL" and organization.get("organization_match"):
        verdict_text = ui["verdict_org_match"]

    print()
    print_labeled(ui["target_label"], ip_text)
    print_labeled(ui["verdict_label"], verdict_text, highlight=True)
    probability = hosting.get("probability_percent")
    if probability is not None:
        print_labeled(ui["probability_label"], f"{probability}%", highlight=True)
    if country_check.get("status") == "mismatch":
        print_labeled(ui["country_warning"], f"{country_check.get('observed')} ≠ {country_check.get('expected')}")
    if hosting:
        print_labeled(ui["reason_label"], str(hosting.get("confidence_basis", "")))
        print_labeled(ui["domain_count_label"], str(hosting.get("linked_domain_count", 0)))
        domains = hosting.get("linked_domains", [])
        if domains:
            shown = domains[:6]
            suffix = f" … (+{len(domains) - len(shown)})" if len(domains) > len(shown) else ""
            print_labeled(ui["examples_label"], ", ".join(shown) + suffix)
    mnemonic = report.get("mnemonic", {}).get("summary", {})
    historical_domains = mnemonic.get("domains", [])
    if not mnemonic:
        history_text = ui["not_run"]
    elif mnemonic.get("error"):
        history_text = f"{ui['source_unavailable']} ({mnemonic['error']})"
    elif historical_domains:
        examples = ", ".join(historical_domains[:6])
        history_text = f"найдено {len(historical_domains)} — {examples}"
        if len(historical_domains) > 6:
            history_text += " …"
    else:
        history_text = ui["not_found"]
    if mnemonic.get("truncated"):
        history_text += " (выборка ограничена)"
    print_labeled(ui["historical_domains_label"], history_text)
    location = censys.get("location", {}) or {}
    parts = [location.get("city"), location.get("province"), location.get("country")]
    place = ", ".join(part for part in parts if part) or ui["no_location"]
    print_labeled(ui["location_label"], place)
    if country_check:
        print_labeled(ui["country_label"], f"{country_check.get('expected')} (по данным: {country_check.get('observed') or ui['no_location']})")

    if censys.get("error"):
        print_labeled("Censys", f"{ui['source_unavailable']} ({censys['error']})")
    else:
        print_labeled("Censys", f"{ui['source_ok']} ({len(censys.get('hostnames', []) or [])} {ui['domains_word']})")
    if internetdb.get("error"):
        print_labeled("InternetDB", f"{ui['source_unavailable']} ({internetdb['error']})")
    else:
        ports = internetdb.get("ports", []) or []
        port_text = ", ".join(map(str, ports)) if ports else ui["not_found"]
        print_labeled("InternetDB", f"{ui['source_ok']}; {ui['ports_label']}: {port_text}")
    if rdap.get("name"):
        print_labeled(ui["network_label"], str(rdap["name"]))
    asns = ripe.get("asns", []) or []
    if asns:
        route = ", ".join(f"{item.get('holder') or ''} (код сети {item.get('asn')})".strip() for item in asns)
        print_labeled(ui["route_label"], route)
    matches = organization.get("matched_terms", [])
    if matches:
        print_labeled(ui["keyword_matches"], ", ".join(matches))


def get_required_censys_token(lang: str) -> str | None:
    token = os.environ.get("CENSYS_PAT", "").strip()
    if not token and sys.stdin.isatty():
        token = getpass.getpass(UI["ru"]["censys_key_prompt"]).strip()
    if not token:
        print(UI["ru"]["censys_required_error"], file=sys.stderr)
        return None
    return token

def save_report(report: dict[str, Any], run_dir: Path) -> Path:
    filename = report["input_ip"].replace(":", "_") + ".json"
    path = run_dir / filename
    content = json.dumps(report, ensure_ascii=False, indent=2)
    # JSON sources may contain escaped lone surrogates, which UTF-8 cannot encode.
    content = re.sub(r"[\ud800-\udfff]", "\ufffd", content)
    path.write_text(content, encoding="utf-8")
    return path


def print_banner() -> None:
    color = sys.stdout.isatty()
    cyan = "\033[96m" if color else ""
    accent = "\033[95m" if color else ""
    reset = "\033[0m" if color else ""
    print(f"{cyan}╔══════════════════════════════════════╗{reset}")
    print(f"{cyan}║              SCOPELENS               ║{reset}")
    print(f"{cyan}║   Пассивная атрибуция IP | DNS / SNI ║{reset}")
    print(f"{cyan}╚══════════════════════════════════════╝{reset}")
    print(f"{accent}                  by TartRebile{reset}")
    print()


def normalize_country(value: str) -> str:
    aliases = {"russia": "RU", "россия": "RU", "russian federation": "RU", "united states": "US", "usa": "US", "uk": "GB", "united kingdom": "GB"}
    normalized = aliases.get(value.strip().casefold(), value.strip().upper())
    if not re.fullmatch(r"[A-Z]{2}", normalized):
        raise ValueError("Страна должна быть ISO alpha-2 кодом, например RU или US.")
    return normalized


def prompt_passive_context(default_country: str, lang: str) -> tuple[list[str], str]:
    ui = UI["ru"]
    while True:
        try:
            organization = input(ui["organization_prompt"]).strip()
        except EOFError as exc:
            raise ValueError("Название организации обязательно для пассивной атрибуции.") from exc
        org_terms = parse_keywords(organization)
        if org_terms:
            break
        print("Для пассивной атрибуции необходимо указать название организации.", file=sys.stderr)

    try:
        entered_country = input(ui["country_prompt"]).strip()
    except EOFError:
        entered_country = ""
    return org_terms, normalize_country(entered_country) if entered_country else "RU"



def main() -> int:
    ui = UI["ru"]
    parser = argparse.ArgumentParser(description=ui["cli_description"])
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ip", action="append", help=ui["ip_help"] + "; можно повторить для нескольких адресов")
    source.add_argument("--file", help=ui["file_help"])
    parser.add_argument("--active", action="store_true", help="Выполнить активные DNS- и TLS/SNI-проверки")
    args = parser.parse_args()

    print()
    print_banner()
    if args.active:
        org_terms, expected_country = [], "RU"
        censys_token = None
    else:
        try:
            org_terms, expected_country = prompt_passive_context("RU", "ru")
        except ValueError as exc:
            print(f"{ui['input_error']}: {exc}", file=sys.stderr)
            return 2
        censys_token = get_required_censys_token("ru")
        print()
        if not censys_token:
            return 2

    try:
        targets = load_targets(args, "ru")
    except (OSError, ValueError) as exc:
        print(f"{ui['input_error']}: {exc}", file=sys.stderr)
        return 2

    run_dir = Path("scopelens_reports") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir.mkdir(parents=True, exist_ok=True)
    reports: list[dict[str, Any]] = []
    interrupted = False

    if args.active:
        print(ui["active_only_notice"])
        reports = [
            {
                "input_ip": ip_text,
                "queried_at_utc": datetime.now(timezone.utc).isoformat(),
                "passive_hostnames": [],
                "active_dns": {"ran": False, "note": ui["not_run"]},
                "report_language": "ru",
            }
            for ip_text in targets
        ]
        try:
            active_dns_checks(reports, "ru")
        except KeyboardInterrupt:
            print(f"\n{ui['interrupted']}")
            interrupted = True
    else:
        print(ui["passive_notice"])
        print(ui["disclosure"])
        print()
        for index, ip_text in enumerate(targets):
            if index:
                print()
            print(ui["host_progress"].format(current=index + 1, total=len(targets), ip=ip_text), flush=True)
            try:
                report = enrich_ip(ip_text, org_terms, expected_country, censys_token, "ru")
            except KeyboardInterrupt:
                print(f"\n{ui['interrupted']}")
                interrupted = True
                break
            except Exception as exc:
                report = {
                    "input_ip": ip_text,
                    "queried_at_utc": datetime.now(timezone.utc).isoformat(),
                    "error": f"{type(exc).__name__}: {exc}",
                    "hosting_assessment": {"verdict": "INCONCLUSIVE", "confidence_basis": str(exc), "linked_domain_count": 0, "linked_domains": []},
                    "active_dns": {"ran": False, "note": ui["not_run"]},
                    "report_language": "ru",
                }
            reports.append(report)
            print_summary(report, "ru")
            save_report(report, run_dir)
            time.sleep(0.35)

    for report in reports:
        save_report(report, run_dir)
    if reports:
        print(f"\n{ui['reports_saved'].format(count=len(reports))}")
        print(f"{ui['reports_folder']}: {run_dir}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
