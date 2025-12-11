
"""
Phishing Sentinel - Email Parser v1.0
"""

from backend.schemas import ParsedEmail, UrlInfo, EmailMeta
from backend.core.feature_extractors import extract_features_from_txt, extract_features_from_html
import re
import email
from email import policy
from email.parser import BytesParser
from typing import Dict, List, Any
from urllib.parse import urlparse
from bs4 import BeautifulSoup

def parse_email(file_bytes, filename) -> ParsedEmail:
    filename_lower = filename.lower()
    if filename_lower.endswith(".eml"):
        return _parse_eml(file_bytes)
    elif filename_lower.endswith((".html", ".htm")):
        # 直接从字节数据解析HTML
        return _parse_html_bytes(file_bytes)
    else:
        # 直接从字节数据解析文本
        return _parse_txt_bytes(file_bytes)


def _parse_eml(file_bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)
    subject = str(msg.get("Subject", ""))
    from_addr = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    to_addr = str(msg.get("To", ""))
    date = str(msg.get("Date", ""))
    body_text = ""
    html_body = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            payload = part.get_payload(decode=True)
            if payload:
                decoded = _decode(payload)
                if ct == "text/plain":
                    body_text += decoded
                elif ct == "text/html":
                    html_body += decoded
    else:
        ct = msg.get_content_type()
        payload = msg.get_payload(decode=True)
        if payload:
            decoded = _decode(payload)
            if ct == "text/html":
                html_body = decoded
            else:
                body_text = decoded
    if not body_text and html_body:
        body_text = _html_to_text(html_body)
    # 合并所有文本用于url提取
    full_text = f"{subject} {body_text}".strip()
    urls = []
    urls.extend(_extract_urls(body_text))
    if html_body:
        urls.extend(_extract_urls_html(html_body))
    urls = _dedup_urls(urls)
    url_objs = [UrlInfo(**u) for u in urls]
    meta = EmailMeta(file_type="eml", content_type="message/rfc822", num_urls=len(url_objs), num_parts=sum(1 for _ in msg.walk()) if msg.is_multipart() else 1)
    headers = {"from": from_addr, "reply_to": reply_to, "to": to_addr, "date": date}
    return ParsedEmail(
        subject=subject,
        body_text=body_text,
        full_text=full_text,
        urls=url_objs,
        headers=headers,
        meta=meta
    )


def _decode(data):
    for enc in ["utf-8", "gbk", "gb2312", "latin-1"]:
        try:
            return data.decode(enc)
        except:
            pass
    return data.decode("utf-8", errors="replace")


def _html_to_text(html):
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "head", "meta", "link"]):
        tag.decompose()
    return soup.get_text(separator=" ", strip=True)


def _extract_urls(text):
    pattern = re.compile(r"https?://[\w\-\./?%&=+#~:,;@\(\)\[\]]+", re.IGNORECASE)
    urls = []
    for m in pattern.finditer(text):
        url = m.group(0).rstrip(".,)\"'")
        try:
            domain = urlparse(url).netloc.lower()
        except:
            domain = ""
        urls.append({"url": url, "anchor_text": "", "domain": domain})
    return urls


def _extract_urls_html(html):
    soup = BeautifulSoup(html, "html.parser")
    urls = []
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if href.startswith(("http://", "https://")):
            anchor = a.get_text(strip=True)
            try:
                domain = urlparse(href).netloc.lower()
            except:
                domain = ""
            urls.append({"url": href, "anchor_text": anchor, "domain": domain})
    return urls


def _dedup_urls(urls):
    seen = set()
    unique = []
    for u in urls:
        url_str = u.get("url", "")
        if url_str and url_str not in seen:
            seen.add(url_str)
            unique.append(u)
    return unique


def _parse_txt_bytes(file_bytes) -> ParsedEmail:
    """直接从字节数据解析纯文本文件"""
    try:
        # 尝试多种编码解码文本
        text_content = _decode(file_bytes)
        
        # 提取第一行作为subject（如果看起来像主题行）
        lines = text_content.split('\n')
        subject = ""
        body_text = text_content
        
        # 如果第一行包含"Subject:"，提取主题
        if lines and ('subject:' in lines[0].lower() or 'subject' in lines[0].lower()):
            subject_line = lines[0]
            if ':' in subject_line:
                subject = subject_line.split(':', 1)[1].strip()
                body_text = '\n'.join(lines[1:]).strip()
        
        # 构建完整文本
        full_text = f"{subject} {body_text}".strip()
        
        # 提取URLs
        urls = _extract_urls(body_text)
        url_objs = [UrlInfo(**u) for u in urls]
        
        # 构建元数据
        meta = EmailMeta(
            file_type="txt", 
            content_type="text/plain", 
            num_urls=len(url_objs), 
            num_parts=1
        )
        
        return ParsedEmail(
            subject=subject,
            body_text=body_text,
            full_text=full_text,
            urls=url_objs,
            headers={"from": "", "reply_to": ""},
            meta=meta
        )
    except Exception as e:
        # 如果解析失败，返回基本结构
        return ParsedEmail(
            subject="",
            body_text=f"解析失败: {str(e)}",
            full_text=f"解析失败: {str(e)}",
            urls=[],
            headers={"from": "", "reply_to": ""},
            meta=EmailMeta(file_type="txt", content_type="text/plain", num_urls=0, num_parts=1)
        )


def _parse_html_bytes(file_bytes) -> ParsedEmail:
    """直接从字节数据解析HTML文件"""
    try:
        # 解码HTML内容
        html_content = _decode(file_bytes)
        
        # 使用BeautifulSoup解析HTML
        soup = BeautifulSoup(html_content, "html.parser")
        
        # 提取标题（优先级：title标签 > h1标签）
        subject = ""
        title_tag = soup.find("title")
        if title_tag:
            subject = title_tag.get_text(strip=True)
        else:
            h1_tag = soup.find("h1")
            if h1_tag:
                subject = h1_tag.get_text(strip=True)
        
        # 提取纯文本内容
        body_text = _html_to_text(html_content)
        full_text = f"{subject} {body_text}".strip()
        
        # 提取URLs
        urls = _extract_urls_html(html_content)
        url_objs = [UrlInfo(**u) for u in urls]
        
        # 构建元数据
        meta = EmailMeta(
            file_type="html", 
            content_type="text/html", 
            num_urls=len(url_objs), 
            num_parts=1
        )
        
        return ParsedEmail(
            subject=subject,
            body_text=body_text,
            full_text=full_text,
            urls=url_objs,
            headers={"from": "", "reply_to": ""},
            meta=meta
        )
    except Exception as e:
        # 如果解析失败，返回基本结构
        return ParsedEmail(
            subject="",
            body_text=f"HTML解析失败: {str(e)}",
            full_text=f"HTML解析失败: {str(e)}",
            urls=[],
            headers={"from": "", "reply_to": ""},
            meta=EmailMeta(file_type="html", content_type="text/html", num_urls=0, num_parts=1)
        )
