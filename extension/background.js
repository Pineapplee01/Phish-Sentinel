chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "analyzeMail") {
        fetch("http://localhost:5000/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(request.data)
        })
        .then(response => response.json())
        .then(data => {
            console.log("LLM 分析结果:", data);

            // 回传结果给 content_script
            sendResponse({ success: true, result: data });
        })
        .catch(err => {
            console.error("LLM 分析出错:", err);
            sendResponse({ success: false, error: err.message });
        });

        // 表示异步 sendResponse
        return true;
    }
});
