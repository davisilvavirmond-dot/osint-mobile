import httpx
import re
import socket
import dns.resolver
import hashlib
import json
from typing import List, Dict, Any, Optional
from urllib.parse import quote_plus

# Regex Patterns for extraction
PATTERNS = {
    'email': re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
    'phone_br': re.compile(r'(?:(?:\+?55)?[- ]?)?(?:\(?\d{2}\)?[- ]?)?(\d{4,5})[- ]?(\d{4})'),
    'cpf': re.compile(r'\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b'),
    'url': re.compile(r'https?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+')
}

class BaseConnector:
    async def execute(self, query: str, context: dict) -> List[Dict]:
        raise NotImplementedError

class DnsConnector(BaseConnector):
    """Resolve DNS records using DoH or local resolver."""
    async def execute(self, query: str, context: dict) -> List[Dict]:
        results = []
        try:
            # Try DoH (Cloudflare)
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"https://cloudflare-dns.com/dns-query", params={"type": "A", "name": query})
                if resp.status_code == 200:
                    data = resp.json()
                    for answer in data.get('Answer', []):
                        if answer.get('type') == 1: # A Record
                            results.append({"type": "ip", "value": answer.get('data'), "confidence": 0.9})
        except Exception as e:
            pass # Fallback to local socket
        
        # Local fallback
        try:
            ips = socket.getaddrinfo(query, None)
            for ip in ips:
                ip_addr = ip[4][0]
                if not any(r['value'] == ip_addr for r in results):
                    results.append({"type": "ip", "value": ip_addr, "confidence": 0.7})
        except:
            pass
            
        return results

class WebSearchConnector(BaseConnector):
    """Basic web search scraping using html.parser."""
    async def execute(self, query: str, context: dict) -> List[Dict]:
        results = []
        url = f"https://www.google.com/search?q={quote_plus(query)}&num=10"
        headers = {'User-Agent': 'Mozilla/5.0 (Linux; Android 10; SM-G960F) AppleWebKit/537.36'}
        
        try:
            async with httpx.AsyncClient(headers=headers, timeout=10) as client:
                resp = await client.get(url)
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(resp.text, 'html.parser')
                
                for item in soup.find_all('div', class_='g'):
                    a_tag = item.find('a', href=True)
                    title = item.find('h3')
                    snippet_div = item.find('div', class_='IsZvec')
                    
                    if a_tag and title:
                        link = a_tag['href']
                        if link.startswith('http'):
                            results.append({
                                "title": title.text,
                                "snippet": snippet_div.text if snippet_div else "",
                                "url": link,
                                "type": "link"
                            })
        except Exception as e:
            print(f"[WebSearch Error] {e}")
            
        return results

class UsernameCheckerConnector(BaseConnector):
    """Checks username existence on major platforms."""
    PLATFORMS = ['twitter', 'instagram', 'github', 'linkedin']
    
    async def execute(self, query: str, context: dict) -> List[Dict]:
        results = []
        urls = {
            'twitter': f"https://twitter.com/{query}",
            'instagram': f"https://instagram.com/{query}",
            'github': f"https://github.com/{query}",
            'linkedin': f"https://linkedin.com/in/{query}"
        }
        
        async with httpx.AsyncClient(timeout=5) as client:
            for platform, url in urls.items():
                try:
                    resp = await client.head(url, follow_redirects=True)
                    # If 200 OK and not a login redirect page
                    if resp.status_code == 200 and 'login' not in url.lower():
                        results.append({"platform": platform, "username": query, "url": url, "exists": True})
                except:
                    pass
        return results

class DataExtractorConnector(BaseConnector):
    """Extracts entities from text/html."""
    async def execute(self, query: str, context: dict) -> List[Dict]:
        text = context.get('raw_text', query)
        found = []
        
        emails = PATTERNS['email'].findall(text)
        for e in emails:
            found.append({"type": "email", "value": e, "confidence": 0.8})
            
        phones = PATTERNS['phone_br'].findall(text)
        for area, num in phones:
            full = f"+55 {area} {num}"
            found.append({"type": "phone", "value": full, "confidence": 0.6})
            
        urls_found = PATTERNS['url'].findall(text)
        for u in urls_found:
            found.append({"type": "url", "value": u, "confidence": 0.9})
            
        return found
