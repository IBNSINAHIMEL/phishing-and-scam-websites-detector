document.addEventListener('DOMContentLoaded', function() {
    const urlInput = document.getElementById('urlInput');
    const scanBtn = document.getElementById('scanBtn');
    const loading = document.getElementById('loading');
    const result = document.getElementById('result');

    scanBtn.addEventListener('click', scanUrl);
    urlInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            scanUrl();
        }
    });

    function scanUrl() {
        const url = urlInput.value.trim();
        
        if (!url) {
            alert('Please enter a URL to scan');
            return;
        }

        // Show loading, hide result
        loading.classList.remove('hidden');
        result.classList.add('hidden');
        scanBtn.disabled = true;

        fetch('/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ url: url })
        })
        .then(response => response.json())
        .then(data => {
            loading.classList.add('hidden');
            scanBtn.disabled = false;

            if (data.error) {
                showResult('error', 'Error', data.error);
                return;
            }

            // Handle trusted subdomains specially
            if (data.trusted_subdomain) {
                showTrustedSubdomainResult(data);
            } else {
                showNormalResult(data);
            }
        })
        .catch(error => {
            loading.classList.add('hidden');
            scanBtn.disabled = false;
            showResult('error', 'Error', 'Error scanning URL: ' + error.message);
        });
    }

    function showNormalResult(data) {
        const status = data.is_phishing ? 'phishing' : 'safe';
        const statusText = data.is_phishing ? '🚨 PHISHING WEBSITE DETECTED' : '✅ SAFE WEBSITE';
        const message = data.is_phishing 
            ? `This website appears to be phishing.`
            : `This website appears to be safe.`;
        const confidence = `Confidence: ${data.confidence} (${(data.probability * 100).toFixed(1)}%)`;

        showResult(status, statusText, message, confidence);
    }

    function showTrustedSubdomainResult(data) {
        const status = data.is_phishing ? 'warning' : 'safe';
        const statusText = data.is_phishing ? '⚠️ CAUTION ADVISED' : '✅ TRUSTED PLATFORM';
        
        let message = `This website uses ${data.subdomain_provider} service. `;
        message += data.is_phishing 
            ? `While the platform is trusted, this specific site shows suspicious characteristics.`
            : `The platform is trusted.`;
        
        const confidence = `Confidence: ${data.confidence} (${(data.probability * 100).toFixed(1)}%)`;

        showResult(status, statusText, message, confidence);
    }

    function showResult(type, title, message, confidence = '') {
        result.className = 'result ' + type;
        result.innerHTML = `
            <div class="result-title">${title}</div>
            <div class="result-message">${message}</div>
            ${confidence ? `<div class="confidence">${confidence}</div>` : ''}
        `;
        result.classList.remove('hidden');
        
        // Smooth scroll to result
        result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    // Focus on input when page loads
    urlInput.focus();
});