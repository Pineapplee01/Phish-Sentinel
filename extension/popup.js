document.getElementById("checkMail").addEventListener("click", () => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        chrome.scripting.executeScript({
            target: { tabId: tabs[0].id },
            func: () => {
                alert("Mail content will be sent to LLM server!");
            }
        });
    });
    document.getElementById("status").innerText = "Status: Analyzing...";
});
