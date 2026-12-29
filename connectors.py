"""Consultas em fontes públicas. Cada função devolve itens {type, value, url?}."""
import asyncio
import ipaddress
import re
from urllib.parse import quote, quote_plus

import httpx

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})$")
DOMAIN_RE = re.compile(r"^(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,}$")
GITHUB_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
RECORD_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16, "PTR": 12}


def detect_kind(q: str) -> str:
    try:
        ipaddress.ip_address(q)
        return "ip"
    except ValueError:
        pass
    if EMAIL_RE.match(q):
        return "email"
    if DOMAIN_RE.match(q):
        return "domínio"
    if " " not in q and GITHUB_RE.match(q.lstrip("@")):
        return "usuário"
    return "nome"


async def dns_lookup(client: httpx.AsyncClient, name: str, rtype: str) -> list:
    resp = await client.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": rtype},
        headers={"Accept": "application/dns-json"},
    )
    resp.raise_for_status()
    return [
        {"type": rtype, "value": a["data"]}
        for a in resp.json().get("Answer", [])
        if a.get("type") == RECORD_TYPES[rtype]
    ]


async def github_user(client: httpx.AsyncClient, username: str) -> list:
    resp = await client.get(f"https://api.github.com/users/{quote(username)}")
    if resp.status_code == 404:
        return []
    resp.raise_for_status()
    data = resp.json()
    name = data.get("name") or data["login"]
    return [{"type": "github", "value": f"{name} (@{data['login']})", "url": data["html_url"]}]


def manual_links(q: str, kind: str) -> list:
    """Buscas para abrir no navegador (buscadores bloqueiam raspagem por servidor)."""
    exact = quote_plus(f'"{q}"')
    links = [
        ("Google", f"https://www.google.com/search?q={exact}"),
        ("DuckDuckGo", f"https://duckduckgo.com/?q={exact}"),
    ]
    if kind == "nome":
        links.append(("LinkedIn via Google", f"https://www.google.com/search?q={exact}+site%3Alinkedin.com"))
    if kind == "usuário":
        user = quote(q.lstrip("@"))
        links += [
            ("Instagram (verificar)", f"https://www.instagram.com/{user}/"),
            ("X (verificar)", f"https://x.com/{user}"),
        ]
    if kind == "domínio":
        links.append(("Certificados (crt.sh)", f"https://crt.sh/?q={quote(q)}"))
    return [{"type": "link", "value": label, "url": url} for label, url in links]


async def run_search(q: str) -> dict:
    kind = detect_kind(q)
    results, errors = [], []

    async with httpx.AsyncClient(timeout=8, headers={"User-Agent": "osint-mobile"}) as client:
        tasks = {}
        if kind in ("domínio", "email"):
            domain = q.split("@")[-1]
            types = ["MX", "TXT"] if kind == "email" else ["A", "AAAA", "MX", "NS", "TXT"]
            tasks = {f"DNS {t}": dns_lookup(client, domain, t) for t in types}
        elif kind == "ip":
            tasks["DNS reverso"] = dns_lookup(client, ipaddress.ip_address(q).reverse_pointer, "PTR")
        elif kind == "usuário":
            tasks["GitHub"] = github_user(client, q.lstrip("@"))

        answers = await asyncio.gather(*tasks.values(), return_exceptions=True)

    for label, answer in zip(tasks, answers):
        if isinstance(answer, Exception):
            errors.append(f"{label}: falha ({type(answer).__name__})")
        else:
            results += answer

    return {"query": q, "kind": kind, "results": results, "links": manual_links(q, kind), "errors": errors}
