document.addEventListener('DOMContentLoaded', async () => {
  const statusEl = document.getElementById('status');
  const resultBox = document.getElementById('result-box');
  const detailsSection = document.getElementById('details-section');
  
  const domainNameEl = document.getElementById('domain-name');
  const riskScoreEl = document.getElementById('risk-score');
  const severityLabelEl = document.getElementById('severity-label');
  
  const maliciousStatusEl = document.getElementById('malicious-status');
  const runIdEl = document.getElementById('run-id');
  const explanationListEl = document.getElementById('explanation-list');

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    
    if (!tab || !tab.url) {
      statusEl.textContent = "Unable to read tab URL.";
      return;
    }

    const url = new URL(tab.url);
    const domain = url.hostname;
    statusEl.textContent = `Analyzing ${domain}...`;

    const response = await fetch('http://127.0.0.1:5000/api/v2/lookup/domain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ value: domain })
    });

    if (!response.ok) {
      throw new Error(`API returned status: ${response.status}`);
    }

    const data = await response.json();

    // Hide loading status, show UI
    statusEl.style.display = 'none';
    resultBox.style.display = 'block';
    detailsSection.style.display = 'block';
    
    // 1. Populate Main Score Box
    domainNameEl.textContent = data.value;
    riskScoreEl.textContent = `${(data.risk * 100).toFixed(1)}%`;
    severityLabelEl.textContent = `Severity: ${data.severity.toUpperCase()}`;
    resultBox.className = data.severity; 

    // 2. Populate Details Section
    runIdEl.textContent = data.run_id || "N/A";
    
    if (data.malicious) {
      maliciousStatusEl.textContent = "MALICIOUS";
      maliciousStatusEl.className = "status-malicious";
    } else {
      maliciousStatusEl.textContent = "BENIGN";
      maliciousStatusEl.className = "status-benign";
    }

    // 3. Format the Explanation Dictionary
    explanationListEl.innerHTML = ""; // clear old entries
    if (data.explanation && Object.keys(data.explanation).length > 0) {
      for (const [key, value] of Object.entries(data.explanation)) {
        const li = document.createElement('li');
        const cleanKey = key.replace(/_/g, ' '); 
        
        // CHECK IF IT IS AN OBJECT OR ARRAY
        if (typeof value === 'object' && value !== null) {
            // Pretty-print objects/arrays using JSON.stringify
            const prettyJson = JSON.stringify(value, null, 2);
            li.innerHTML = `<strong style="color: var(--text);">${cleanKey}:</strong><pre class="json-format">${prettyJson}</pre>`;
        } else {
            // Standard formatting for normal numbers/strings
            li.innerHTML = `<strong style="color: var(--text);">${cleanKey}:</strong> ${value}`;
        }
        
        explanationListEl.appendChild(li);
      }
    } else {
      const li = document.createElement('li');
      li.textContent = "No specific heuristics triggered.";
      explanationListEl.appendChild(li);
    }

  } catch (error) {
    statusEl.textContent = `Error connecting to v2 API: ${error.message}`;
    statusEl.style.color = "red";
  }
});