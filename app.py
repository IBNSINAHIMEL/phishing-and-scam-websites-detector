from flask import Flask, render_template, request, jsonify
import pickle
import os
import pandas as pd
import tldextract
import re

app = Flask(__name__)

# List of trusted subdomain providers
TRUSTED_SUBDOMAIN_PROVIDERS = {
    'blogspot.com': 'Google Blogger',
    'wordpress.com': 'WordPress',
    'github.io': 'GitHub Pages',
    'netlify.app': 'Netlify',
    'herokuapp.com': 'Heroku',
    'webflow.io': 'Webflow',
    'wixsite.com': 'Wix',
    'tumblr.com': 'Tumblr',
    'medium.com': 'Medium',
    'weebly.com': 'Weebly'
}

# Simple feature extractor for real-time URL scanning
def extract_basic_url_features(url):
    """Extract basic features from URL for real-time prediction"""
    features = {}
    
    # Basic URL features
    features['url_len'] = len(url)
    features['length_url'] = len(url)
    features['ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0
    features['nb_dots'] = url.count('.')
    features['nb_hyphens'] = url.count('-')
    features['nb_at'] = url.count('@')
    features['nb_qm'] = url.count('?')
    features['nb_and'] = url.count('&')
    features['nb_eq'] = url.count('=')
    features['nb_slash'] = url.count('/')
    features['nb_www'] = 1 if 'www.' in url else 0
    features['nb_com'] = 1 if '.com' in url else 0
    
    # Domain features
    try:
        te = tldextract.extract(url)
        features['length_hostname'] = len(te.domain) + len(te.suffix)
        features['nb_subdomains'] = len(te.subdomain.split('.')) if te.subdomain else 0
        features['shortening_service'] = 1 if any(short in url for short in ['bit.ly', 'goo.gl', 'tinyurl', 't.co']) else 0
        
        # Check if it's a trusted subdomain provider
        full_domain = f"{te.domain}.{te.suffix}"
        features['trusted_subdomain'] = 1 if full_domain in TRUSTED_SUBDOMAIN_PROVIDERS else 0
        features['subdomain_provider'] = TRUSTED_SUBDOMAIN_PROVIDERS.get(full_domain, '')
        
    except:
        features['length_hostname'] = 0
        features['nb_subdomains'] = 0
        features['shortening_service'] = 0
        features['trusted_subdomain'] = 0
        features['subdomain_provider'] = ''
    
    # Set default values for other features
    default_features = {
        'nb_underscore': 0, 'nb_tilde': 0, 'nb_percent': 0, 'nb_star': 0,
        'nb_colon': 0, 'nb_comma': 0, 'nb_semicolumn': 0, 'nb_dollar': 0,
        'nb_space': 0, 'nb_dslash': 0, 'http_in_path': 0, 'https_token': 0,
        'ratio_digits_url': 0, 'ratio_digits_host': 0, 'punycode': 0, 'port': 0,
        'tld_in_path': 0, 'tld_in_subdomain': 0, 'abnormal_subdomain': 0,
        'prefix_suffix': 0, 'random_domain': 0, 'path_extension': 0,
        'nb_redirection': 0, 'nb_external_redirection': 0, 'length_words_raw': 0,
        'char_repeat': 0, 'shortest_words_raw': 0, 'shortest_word_host': 0,
        'shortest_word_path': 0, 'longest_words_raw': 0, 'longest_word_host': 0,
        'longest_word_path': 0, 'avg_words_raw': 0, 'avg_word_host': 0,
        'avg_word_path': 0, 'phish_hints': 0, 'domain_in_brand': 0,
        'brand_in_subdomain': 0, 'brand_in_path': 0, 'suspectous_tld': 0,
        'statistical_report': 0, 'nb_hyperlinks': 0, 'ratio_inthyperlinks': 0,
        'ratio_exthyperlinks': 0, 'ratio_nullhyperlinks': 0, 'nb_extcss': 0,
        'ratio_intRedirection': 0, 'ratio_extRedirection': 0, 'ratio_interrors': 0,
        'ratio_exterrors': 0, 'login_form': 0, 'external_favicon': 0,
        'links_in_tags': 0, 'submit_email': 0, 'ratio_intMedia': 0,
        'ratio_extMedia': 0, 'sfh': 0, 'iframe': 0, 'popup_window': 0,
        'safe_anchor': 0, 'onmouseover': 0, 'right_clic': 0, 'empty_title': 0,
        'domain_in_title': 0, 'domain_with_copyright': 0, 'whois_registered_domain': 0,
        'domain_registration_length': 0, 'domain_age': 0, 'web_traffic': 0,
        'dns_record': 0, 'google_index': 0, 'page_rank': 0
    }
    
    features.update(default_features)
    return features

def is_trusted_subdomain(url):
    """Check if URL uses a trusted subdomain provider"""
    try:
        te = tldextract.extract(url)
        full_domain = f"{te.domain}.{te.suffix}"
        return full_domain in TRUSTED_SUBDOMAIN_PROVIDERS, TRUSTED_SUBDOMAIN_PROVIDERS.get(full_domain)
    except:
        return False, None

# Load trained model
MODEL_PATH = 'models/phishing_model.pkl'
model_loaded = False
detector = None
feature_names = []

if os.path.exists(MODEL_PATH):
    try:
        with open(MODEL_PATH, 'rb') as f:
            data = pickle.load(f)
        detector = data['model']
        feature_names = data['feature_names']
        model_loaded = True
        print("✓ Model loaded successfully")
        print(f"✓ Using {len(feature_names)} features")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
else:
    print("❌ Model file not found. Please train the model first.")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan_url():
    if not model_loaded:
        return jsonify({
            'error': 'Model not loaded. Please train the model first.'
        }), 500
    
    data = request.get_json()
    url = data.get('url', '').strip()
    
    if not url:
        return jsonify({'error': 'URL is required'}), 400
    
    try:
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Check if it's a trusted subdomain first
        is_trusted, provider = is_trusted_subdomain(url)
        
        if is_trusted:
            # For trusted subdomains, we'll still run the model but with special messaging
            features = extract_basic_url_features(url)
            feature_vector = []
            for feature_name in feature_names:
                feature_vector.append(features.get(feature_name, 0))
            
            prediction = detector.predict([feature_vector])[0]
            probability = detector.predict_proba([feature_vector])[0][1]
            
            result = {
                'url': url,
                'is_phishing': bool(prediction),
                'probability': float(probability),
                'confidence': 'High' if probability > 0.8 else 'Medium' if probability > 0.6 else 'Low',
                'trusted_subdomain': True,
                'subdomain_provider': provider,
                'special_message': f"This website uses {provider} subdomain service. While the platform is trusted, individual sites may vary."
            }
        else:
            # Normal detection for other URLs
            features = extract_basic_url_features(url)
            feature_vector = []
            for feature_name in feature_names:
                feature_vector.append(features.get(feature_name, 0))
            
            prediction = detector.predict([feature_vector])[0]
            probability = detector.predict_proba([feature_vector])[0][1]
            
            result = {
                'url': url,
                'is_phishing': bool(prediction),
                'probability': float(probability),
                'confidence': 'High' if probability > 0.8 else 'Medium' if probability > 0.6 else 'Low',
                'trusted_subdomain': False,
                'subdomain_provider': None,
                'special_message': None
            }
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': f'Error processing URL: {str(e)}'}), 500

@app.route('/api/scan', methods=['GET'])
def api_scan():
    """API endpoint for external use"""
    url = request.args.get('url', '').strip()
    
    if not url:
        return jsonify({'error': 'URL parameter is required'}), 400
    
    if not model_loaded:
        return jsonify({'error': 'Service unavailable'}), 503
    
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Check if trusted subdomain
        is_trusted, provider = is_trusted_subdomain(url)
        
        features = extract_basic_url_features(url)
        feature_vector = []
        for feature_name in feature_names:
            feature_vector.append(features.get(feature_name, 0))
        
        prediction = detector.predict([feature_vector])[0]
        probability = detector.predict_proba([feature_vector])[0][1]
        
        response = {
            'url': url,
            'phishing': bool(prediction),
            'confidence': 'High' if probability > 0.8 else 'Medium' if probability > 0.6 else 'Low',
            'probability': float(probability),
            'safe': not bool(prediction)
        }
        
        if is_trusted:
            response['trusted_platform'] = provider
            response['note'] = f'Uses trusted {provider} service'
        
        return jsonify(response)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)