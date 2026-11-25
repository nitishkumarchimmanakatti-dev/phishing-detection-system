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

    const safeIcon = `<svg class="icon-safe" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>`;
    const dangerIcon = `<svg class="icon-danger" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`;
    const checkIcon = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="color: var(--safe-color)"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
    const alertIcon = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="color: var(--danger-color)"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>`;

    const analysisStepsText = [
        "Resolving Domain Identity...",
        "Checking SSL Certificate Validity...",
        "Analyzing URL Lexical Features...",
        "Querying Machine Learning Model..."
    ];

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
        resultContainer.classList.add('hidden');
        meterFill.style.width = '0%';
        analysisList.innerHTML = '';
        
        try {
            // Initiate API call
            const apiCall = fetch('/api/predict', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });

            // Simulate UI Analysis Steps
            resultContainer.classList.remove('hidden');
            meterFill.style.width = '10%';
            threatScoreText.textContent = 'Analyzing...';
            resultBadge.className = 'badge hidden';
            resultMessage.innerHTML = 'Running deep neural network analysis...';
            iconContainer.innerHTML = '';

            for (let i = 0; i < analysisStepsText.length; i++) {
                const li = document.createElement('li');
                li.className = 'analysis-step';
                li.innerHTML = `
                    <div class="step-icon"><div class="step-spinner"></div></div>
                    <span>${analysisStepsText[i]}</span>
                `;
                analysisList.appendChild(li);
                
                // trigger reflow for transition
                setTimeout(() => li.classList.add('active'), 50);
                
                // wait a bit for effect
                await new Promise(r => setTimeout(r, 600));
                
                // finish step
                const iconDiv = li.querySelector('.step-icon');
                iconDiv.innerHTML = checkIcon; // Default to check, ML step might change
            }

            // Wait for real API response
            const response = await apiCall;
            if (!response.ok) throw new Error('Analysis failed');
            const data = await response.json();
            
            const prob = data.phishing_probability;
            const percentage = Math.round(prob * 100);
            const isMalicious = data.prediction === 'Phishing' || prob > 0.5;

            // Update ML Step Icon based on result
            const lastStepIcon = analysisList.lastChild.querySelector('.step-icon');
            lastStepIcon.innerHTML = isMalicious ? alertIcon : checkIcon;
            
            // Final UI Update State
            threatScoreText.textContent = `${percentage}%`;
            meterFill.style.width = `${percentage}%`;
            
            if (isMalicious) {
                meterFill.style.backgroundColor = 'var(--danger-color)';
                resultBadge.textContent = 'Malicious';
                resultBadge.className = 'badge danger';
                resultMessage.innerHTML = `<strong>Warning:</strong> High probability of phishing detected. The characteristics of this URL strongly match known malicious patterns. Do not proceed or enter any personal information.`;
                iconContainer.innerHTML = dangerIcon;
            } else {
                meterFill.style.backgroundColor = 'var(--safe-color)';
                resultBadge.textContent = 'Safe';
                resultBadge.className = 'badge safe';
                resultMessage.innerHTML = `This URL appears safe based on our analysis. However, always exercise standard caution when browsing.`;
                iconContainer.innerHTML = safeIcon;
            }

            // Save to history
            saveToHistory(url, isMalicious ? 'Malicious' : 'Safe');

        } catch (error) {
            console.error(error);
            alert("An error occurred during analysis. Ensure the backend is running.");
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
        // Keep last 5 scans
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
            div.className = `history-item ${item.status === 'Malicious' ? 'malicious' : 'safe'}`;
            
            div.innerHTML = `
                <div class="history-url" title="${item.url}">${item.url}</div>
                <div style="display: flex; gap: 1rem; align-items: center;">
                    <span class="history-date">${item.date}</span>
                    <span class="badge ${item.status === 'Malicious' ? 'danger' : 'safe'}" style="font-size: 0.7rem; padding: 0.1rem 0.5rem;">${item.status}</span>
                </div>
            `;
            historyList.appendChild(div);
        });
    }
});
