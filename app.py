from flask import Flask, render_template, request, jsonify
import re
import urllib.parse
from datetime import datetime

app = Flask(__name__)

# =============================================
# FRAUD DETECTION LOGIC
# =============================================

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'update', 'secure', 'account', 'banking',
    'paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix', 'support',
    'helpdesk', 'free', 'winner', 'prize', 'claim', 'urgent', 'suspended',
    'confirm', 'wallet', 'crypto', 'bitcoin', 'reward', 'lucky', 'selected'
]

TRUSTED_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'microsoft.com',
    'apple.com', 'github.com', 'wikipedia.org', 'stackoverflow.com',
    'twitter.com', 'instagram.com', 'linkedin.com', 'netflix.com', 'reddit.com'
]

SUSPICIOUS_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.click',
                   '.link', '.online', '.site', '.win', '.loan', '.work']

IP_PATTERN = re.compile(r'https?://(\d{1,3}\.){3}\d{1,3}')
LONG_SUBDOMAIN_PATTERN = re.compile(r'([a-z0-9-]+\.){4,}')


def analyze_url(url):
    result = {
        'url': url,
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'risk_score': 0,
        'risk_level': '',
        'flags': [],
        'details': []
    }

    # Fix URL
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        full_url_lower = url.lower()
        path = parsed.path.lower()

        # 1. HTTP vs HTTPS
        if parsed.scheme == 'http':
            result['risk_score'] += 20
            result['flags'].append('⚠️ HTTP वापरतो (HTTPS नाही) — Secure नाही')
            result['details'].append('No SSL/HTTPS encryption detected')

        # 2. IP Address as domain
        if IP_PATTERN.match(url):
            result['risk_score'] += 35
            result['flags'].append('🚨 Domain ऐवजी IP Address वापरला आहे')
            result['details'].append('Direct IP address usage is a strong phishing indicator')

        # 3. Suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                result['risk_score'] += 25
                result['flags'].append(f'🚨 Suspicious TLD: {tld}')
                result['details'].append(f'Free/suspicious domain extension {tld} commonly used in fraud')
                break

        # 4. Trusted brand name in suspicious domain
        for trusted in TRUSTED_DOMAINS:
            brand = trusted.split('.')[0]
            if brand in domain and not domain.endswith(trusted):
                result['risk_score'] += 40
                result['flags'].append(f'🚨 "{brand}" brand name चोरलेला आहे domain मध्ये!')
                result['details'].append(f'Fake impersonation of {trusted} detected')
                break

        # 5. Suspicious keywords in URL
        found_keywords = []
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in full_url_lower:
                found_keywords.append(kw)
        if found_keywords:
            score_add = min(len(found_keywords) * 8, 30)
            result['risk_score'] += score_add
            result['flags'].append(f'⚠️ Suspicious keywords: {", ".join(found_keywords[:4])}')
            result['details'].append('Phishing keywords detected in URL')

        # 6. Very long URL
        if len(url) > 100:
            result['risk_score'] += 10
            result['flags'].append(f'⚠️ URL खूप लांब आहे ({len(url)} characters)')
            result['details'].append('Excessively long URLs are used to hide true destination')

        # 7. Multiple subdomains
        if LONG_SUBDOMAIN_PATTERN.search(domain):
            result['risk_score'] += 20
            result['flags'].append('⚠️ खूप जास्त subdomains आहेत')
            result['details'].append('Multiple subdomains used to confuse users')

        # 8. @ symbol in URL
        if '@' in url:
            result['risk_score'] += 30
            result['flags'].append('🚨 @ symbol URL मध्ये आहे — redirect trick!')
            result['details'].append('@ in URL redirects to attacker domain')

        # 9. URL shortener
        shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'short.link', 'ow.ly']
        for s in shorteners:
            if s in domain:
                result['risk_score'] += 15
                result['flags'].append(f'⚠️ URL Shortener वापरला: {s}')
                result['details'].append('URL shorteners hide the real destination')
                break

        # 10. Double HTTP
        if 'http' in path:
            result['risk_score'] += 25
            result['flags'].append('🚨 URL मध्ये आणखी एक URL आहे (redirect scam)')
            result['details'].append('Embedded URLs are a common phishing trick')

        # Cap score
        result['risk_score'] = min(result['risk_score'], 100)

        # Determine risk level
        score = result['risk_score']
        if score >= 70:
            result['risk_level'] = 'DANGER'
            result['verdict'] = '🔴 हा link FRAUD आहे! उघडू नका!'
            result['color'] = '#ff2d2d'
        elif score >= 40:
            result['risk_level'] = 'WARNING'
            result['verdict'] = '🟡 हा link Suspicious आहे. सावध राहा!'
            result['color'] = '#ffaa00'
        else:
            result['risk_level'] = 'SAFE'
            result['verdict'] = '🟢 हा link Safe दिसतो.'
            result['color'] = '#00cc66'

        if not result['flags']:
            result['flags'].append('✅ कोणतेही suspicious signs आढळले नाहीत')

    except Exception as e:
        result['risk_score'] = 0
        result['risk_level'] = 'ERROR'
        result['verdict'] = '❌ Invalid URL — तपासा'
        result['flags'] = ['Invalid URL format']
        result['color'] = '#888888'

    return result


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    url = data.get('url', '').strip()
    if not url:
        return jsonify({'error': 'URL द्या'}), 400
    result = analyze_url(url)
    return jsonify(result)


@app.route('/bulk', methods=['POST'])
def bulk_analyze():
    data = request.get_json()
    urls = data.get('urls', [])
    results = [analyze_url(u.strip()) for u in urls if u.strip()]
    return jsonify(results)


if __name__ == '__main__':
    print("🚀 Fraud Link Detector चालू आहे...")
    print("👉 Browser मध्ये उघडा: http://localhost:5000")
    app.run(debug=True, port=5000)
