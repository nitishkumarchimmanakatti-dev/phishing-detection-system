document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('scan-form');
    const urlInput = document.getElementById('url-input');
    const btnText = document.querySelector('.btn-text');
    const spinner = document.querySelector('.spinner');
    
    const resultContainer = document.getElementById('result-container');
    const threatScoreText = document.getElementById('threat-score');
    const meterFill = document.getElementById('meter-fill');
    const resultMessage = document.getElementById('result-message');
    const iconContainer = document.getElementById('result-icon-container');
    const analysisList = document.getElementById('analysis-list');
    
    const historyContainer = document.getElementById('history-container');
    const historyList = document.getElementById('history-list');

    // Load History
    let history = JSON.parse(localStorage.getItem('phishguard_history')) || [];
    renderHistory();

    // Create badge
    const resultHeader = document.querySelector('.result-header');
    const existingBadge = document.querySelector('.badge');
    const resultBadge = existingBadge || document.createElement('span');
    if (!existingBadge) {
        resultBadge.className = 'badge';
        resultHeader.insertBefore(resultBadge, iconContainer);
    }

    const safeIcon = `<svg class="icon-safe" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>`;
    const warningIcon = `<svg class="icon-warning" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>`;
    const dangerIcon = `<svg class="icon-danger" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`;
    
    const checkIcon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="color: var(--safe-color)"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
    const warnIcon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="color: var(--warning-color)"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`;
    const alertIcon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="color: var(--danger-color)"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>`;

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        let url = urlInput.value.trim();
        if (!url) return;
        
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            url = 'http://' + url;
            urlInput.value = url;
        }

        // Reset UI
        btnText.classList.add('hidden');
        spinner.classList.remove('hidden');
        resultContainer.classList.remove('hidden');
        meterFill.style.width = '15%';
        meterFill.style.backgroundColor = 'var(--accent-blue)';
        threatScoreText.textContent = 'Scanning...';
        resultBadge.className = 'badge hidden';
        resultMessage.innerHTML = 'Connecting to neural threat intelligence engine...';
        iconContainer.innerHTML = '';
        analysisList.innerHTML = `
            <li class="analysis-step active">
                <div class="step-icon"><div class="step-spinner"></div></div>
                <div class="step-content">
                    <div class="step-title">Analyzing Security Vectors</div>
                    <div class="step-detail">Extracting URL lexical tokens, checking domain authority, verifying SSL certificate, and querying Random Forest model...</div>
                </div>
            </li>
        `;
        
        try {
            // Real API Call
            const response = await fetch('/api/predict', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });

            if (!response.ok) {
                const errData = await response.json().catch(() => ({}));
                throw new Error(errData.detail || 'Analysis service failed');
            }

            const data = await response.json();
            const prob = data.phishing_probability !== undefined ? data.phishing_probability : 0.0;
            const percentage = Math.round(prob * 100);
            const riskLevel = data.risk_level || (prob >= 0.55 ? 'Dangerous' : (prob >= 0.35 ? 'Suspicious' : 'Safe'));
            const isMalicious = riskLevel === 'Dangerous';
            const isSuspicious = riskLevel === 'Suspicious';

            // Threat score & meter
            threatScoreText.textContent = `${percentage}%`;
            meterFill.style.width = `${Math.max(percentage, 3)}%`;

            // Badge & Result Header
            if (isMalicious) {
                meterFill.style.backgroundColor = 'var(--danger-color)';
                resultBadge.textContent = 'Malicious';
                resultBadge.className = 'badge danger';
                iconContainer.innerHTML = dangerIcon;
                resultMessage.innerHTML = `<strong>Warning: Critical Threat Detected.</strong> This URL demonstrates high-confidence indicators of a phishing or social engineering attack. Do not enter credentials, download files, or input payment information.`;
            } else if (isSuspicious) {
                meterFill.style.backgroundColor = 'var(--warning-color)';
                resultBadge.textContent = 'Suspicious';
                resultBadge.className = 'badge warning';
                iconContainer.innerHTML = warningIcon;
                resultMessage.innerHTML = `<strong>Caution: Suspicious Signals Detected.</strong> This URL contains unusual lexical or domain patterns. Verify the sender's identity before interacting with this site.`;
            } else {
                meterFill.style.backgroundColor = 'var(--safe-color)';
                resultBadge.textContent = 'Safe';
                resultBadge.className = 'badge safe';
                iconContainer.innerHTML = safeIcon;
                const org = (data.domain_info && data.domain_info.organization) ? ` (${data.domain_info.organization})` : '';
                resultMessage.innerHTML = `<strong>Verified Safe.</strong> This URL belongs to an authentic, trusted destination${org} with no malicious obfuscation or impersonation detected.`;
            }

            // Populate Real Detailed Checks
            analysisList.innerHTML = '';
            if (data.checks && Array.isArray(data.checks) && data.checks.length > 0) {
                data.checks.forEach(check => {
                    const li = document.createElement('li');
                    li.className = 'analysis-step active';
                    
                    let iconHtml = checkIcon;
                    if (check.status === 'failed') iconHtml = alertIcon;
                    else if (check.status === 'warning') iconHtml = warnIcon;
                    
                    li.innerHTML = `
                        <div class="step-icon">${iconHtml}</div>
                        <div class="step-content">
                            <div class="step-title">${check.name}</div>
                            <div class="step-detail">${check.detail}</div>
                        </div>
                    `;
                    analysisList.appendChild(li);
                });
            }

            // Save to history
            saveToHistory(url, isMalicious ? 'Malicious' : (isSuspicious ? 'Suspicious' : 'Safe'));

        } catch (error) {
            console.error('Analysis error:', error);
            alert("Analysis error: " + error.message + "\nEnsure the backend server is running.");
            resultContainer.classList.add('hidden');
        } finally {
            btnText.classList.remove('hidden');
            spinner.classList.add('hidden');
        }
    });

    function saveToHistory(url, status) {
        const item = {
            url,
            status,
            date: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        };
        history.unshift(item);
        if (history.length > 5) history.pop();
        
        localStorage.setItem('phishguard_history', JSON.stringify(history));
        renderHistory();
    }

    function renderHistory() {
        if (history.length === 0) {
            historyContainer.classList.add('hidden');
            return;
        }
        
        historyContainer.classList.remove('hidden');
        historyList.innerHTML = '';
        
        history.forEach(item => {
            const div = document.createElement('div');
            const statusClass = item.status.toLowerCase();
            div.className = `history-item ${statusClass}`;
            
            div.innerHTML = `
                <div class="history-url" title="${item.url}">${item.url}</div>
                <div style="display: flex; gap: 1rem; align-items: center;">
                    <span class="history-date">${item.date}</span>
                    <span class="badge ${statusClass}" style="font-size: 0.7rem; padding: 0.1rem 0.5rem;">${item.status}</span>
                </div>
            `;
            historyList.appendChild(div);
        });
    }
});
