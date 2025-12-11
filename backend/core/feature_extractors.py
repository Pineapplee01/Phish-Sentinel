import re
from typing import List, Dict
from pathlib import Path
from backend.schemas import ParsedEmail, UrlInfo, EmailMeta

def extract_urls_from_text(text: str) -> List[UrlInfo]:
    url_pattern = re.compile(r'(https?://[\w\.-/?&=%#]+)')
    urls = []
    for match in url_pattern.finditer(text):
        url = match.group(1)
        domain = re.sub(r'^https?://', '', url).split('/')[0]
        urls.append(UrlInfo(url=url, anchor_text="", domain=domain))
    return urls

def extract_features_from_txt(file_path: str) -> ParsedEmail:
    with open(file_path, encoding='utf-8') as f:
        text = f.read()
    lines = text.splitlines()
    subject = lines[0] if lines else ""
    body = "\n".join(lines[1:]) if len(lines) > 1 else ""
    urls = extract_urls_from_text(text)
    meta = EmailMeta(file_type="txt", content_type="text/plain", num_urls=len(urls), num_parts=1)
    return ParsedEmail(
        subject=subject,
        body_text=body,
        full_text=text,
        urls=urls,
        headers={},
        meta=meta
    )

def extract_features_from_html(file_path: str) -> ParsedEmail:
    from bs4 import BeautifulSoup
    with open(file_path, encoding='utf-8') as f:
        html = f.read()
    soup = BeautifulSoup(html, 'html.parser')
    text = soup.get_text(separator='\n')
    # subject: 尝试从<title>标签获取，否则为空
    title_tag = soup.find('title')
    subject = title_tag.get_text().strip() if title_tag else ""
    body = text
    urls = []
    for a in soup.find_all('a', href=True):
        href = a['href']
        anchor = a.get_text().strip()
        domain = re.sub(r'^https?://', '', href).split('/')[0]
        urls.append(UrlInfo(url=href, anchor_text=anchor, domain=domain))
    meta = EmailMeta(file_type="html", content_type="text/html", num_urls=len(urls), num_parts=1)
    return ParsedEmail(
        subject=subject,
        body_text=body,
        full_text=html,
        urls=urls,
        headers={},
        meta=meta
    )