console.log("Phishing Sentinel content script injected");

const SUBJECT_SELECTORS = [
    "#subject",
    "[class*='subject']",
    "[id*='Subject']",
    "header h1",
    ".mail-title",
    ".mailDetail-subject",
    ".readmail__subject",
    ".mail-detail-header h2",
    "article h1"
];

const BODY_SELECTORS = [
    "#mailContentContainer",
    "#mailContent",
    "[id*='mailContent']",
    ".mail-detail-body",
    ".readmail__content",
    ".mailDetail-content",
    ".mail-detail",
    ".qm_message_body",
    "article",
    "main"
];

let lastSignature = "";
let pendingTimer = null;

function pickElement(root, selectors) {
    for (const selector of selectors) {
        try {
            const el = root.querySelector(selector);
            if (el) return el;
        } catch (err) {
            // ignore invalid selectors on this DOM
        }
    }
    return null;
}

function extractMailFromRoot(root, originLabel) {
    if (!root) return null;

    const titleElem = pickElement(root, SUBJECT_SELECTORS);
    const bodyElem = pickElement(root, BODY_SELECTORS);

    const title = titleElem ? (titleElem.innerText || titleElem.textContent || "").trim() : "";
    const body = bodyElem ? (bodyElem.innerText || bodyElem.textContent || "").trim() : "";

    if (title || body) {
        console.log(`📧 抓取到邮件内容（来源: ${originLabel}）`, { titlePreview: title.slice(0, 40), bodyPreview: body.slice(0, 60) });
        return { title, body };
    }
    return null;
}

function sendForAnalysis(payload) {
    const signature = `${payload.title}|${payload.body}`;
    if (signature === lastSignature) {
        return;
    }
    lastSignature = signature;

    chrome.runtime.sendMessage({
        action: "analyzeMail",
        data: payload
    }, response => {
        if (chrome.runtime.lastError) {
            console.warn("向后台发送分析请求失败:", chrome.runtime.lastError.message);
            return;
        }
        console.log("✅ LLM 分析响应:", response);
    });
}

function scanForMail(reason = "manual") {
    const candidates = [];

    const currentDocResult = extractMailFromRoot(document, `document/${reason}`);
    if (currentDocResult) {
        candidates.push(currentDocResult);
    }

    const iframes = Array.from(document.querySelectorAll("iframe"));
    console.log(`检测到 ${iframes.length} 个 iframe (${reason})`);

    iframes.forEach((iframe, index) => {
        try {
            const doc = iframe.contentDocument || iframe.contentWindow?.document;
            const result = extractMailFromRoot(doc, `iframe#${iframe.id || index}`);
            if (result) {
                candidates.push(result);
            }
        } catch (err) {
            console.warn("无法访问 iframe 内容:", err);
        }
    });

    candidates.forEach(sendForAnalysis);
}

function scheduleScan(reason) {
    if (pendingTimer) {
        clearTimeout(pendingTimer);
    }
    pendingTimer = setTimeout(() => {
        pendingTimer = null;
        scanForMail(reason);
    }, 300);
}

const observer = new MutationObserver(() => scheduleScan("mutation"));
observer.observe(document.documentElement || document.body, { childList: true, subtree: true });

window.addEventListener("hashchange", () => scheduleScan("hashchange"));
window.addEventListener("load", () => scheduleScan("load"));

setInterval(() => scheduleScan("poll"), 3000);

// 首次注入立即扫描
scheduleScan("init");
