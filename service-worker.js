// Background service worker da SiemTool

// Enable native side panel toggle on action click (supported in Chrome 116+)
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true })
  .catch((err) => console.error("Failed to set panel behavior:", err));

// Register context menu on install
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "siemtool-translate",
      title: "Traduzir \"%s\" no SiemTool",
      contexts: ["selection"]
    }, () => void chrome.runtime.lastError);
  });
});

// Handle context menu selection actions
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "siemtool-translate" && info.selectionText) {
    // Open side panel immediately to preserve user gesture
    chrome.sidePanel.open({ windowId: tab && tab.windowId })
      .catch((err) => console.error("Failed to open side panel from context menu:", err));
      
    // Store selection text and update badge asynchronously
    chrome.storage.session.set({ lastSelection: info.selectionText });
    chrome.action.setBadgeText({ text: "NEW" });
    chrome.action.setBadgeBackgroundColor({ color: "#00f2fe" });
  }
});
