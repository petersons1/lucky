from flask import Flask, request, redirect, send_file, jsonify
import requests
import random
import base64
import os
import re

app = Flask(__name__)
API_KEY = 'AIzaSyDyOPmvplb1WtijK21xb4ApvRZwCxtsA18'
LINKS_FILE_PATH = 'links.txt'
RAW_HTML_FILE_PATH = 'templates/raw.html'
INDEX_HTML_FILE_PATH = 'index.html'
REDIRECT_URLS_FILE_PATH = 'redirecturls.txt'
def check_url_safety(api_key, url):
    api_url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    payload = {
        "client": {
            "clientId": "yourcompanyname",
            "clientVersion": "1.5.2"
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }
    params = {'key': api_key}
    
    try:
        response = requests.post(api_url, json=payload, params=params)
        response.raise_for_status()
        result = response.json()
        return "matches" not in result
    except requests.exceptions.RequestException as e:
        print(f"Error checking URL safety: {e}")
        return False

def get_links(file_path):
    with open(file_path, 'r') as file:
        
        return [line.strip() for line in file.readlines() if line.strip().startswith('https://')]

def update_html_with_av_pv_and_link(raw_html_file, index_html_file, iav, ipv, safe_link):
    if not safe_link.startswith('http://') and not safe_link.startswith('https://'):
        safe_link = 'https://' + safe_link 

    safe_link_base64 = base64.b64encode(safe_link.encode()).decode()

    with open(raw_html_file, 'r') as raw_file:
        raw_html = raw_file.read()
    
    updated_html = raw_html.replace("[[av]]", iav).replace("[[pv]]", ipv).replace("[[link]]", safe_link_base64)
    
    with open(index_html_file, 'w') as index_file:
        index_file.write(updated_html)

def get_blocked_ips(file_path):
    with open(file_path, 'r') as file:
        return [line.strip() for line in file.readlines()]

def get_random_redirect_url(file_path):
    with open(file_path, 'r') as file:
        urls = [line.strip() for line in file.readlines()]
    return random.choice(urls) if urls else None

def is_valid_email(email):
    email_regex = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'
    return re.match(email_regex, email) is not None

bannedIP = [
    r"^66\.102\..*", r"^38\.100\..*", r"^107\.170\..*", r"^149\.20\..*", r"^38\.105\..*",
    r"^74\.125\..*", r"^66\.150\.14\..*", r"^54\.176\..*", r"^184\.173\..*", r"^66\.249\..*",
    r"^128\.242\..*", r"^72\.14\.192\..*", r"^208\.65\.144\..*", r"^209\.85\.128\..*",
    r"^216\.239\.32\..*", r"^207\.126\.144\..*", r"^173\.194\..*", r"^64\.233\.160\..*",
    r"^194\.52\.68\..*", r"^194\.72\.238\..*", r"^62\.116\.207\..*", r"^212\.50\.193\..*",
    r"^69\.65\..*", r"^50\.7\..*", r"^131\.212\..*", r"^46\.116\..*", r"^62\.90\..*",
    r"^89\.138\..*", r"^82\.166\..*", r"^85\.64\..*", r"^93\.172\..*", r"^109\.186\..*",
    r"^194\.90\..*", r"^212\.29\.192\..*", r"^212\.235\..*", r"^217\.132\..*", r"^50\.97\..*",
    r"^209\.85\..*", r"^66\.205\.64\..*", r"^204\.14\.48\..*", r"^64\.27\.2\..*", r"^67\.15\..*",
    r"^202\.108\.252\..*", r"^193\.47\.80\..*", r"^64\.62\.136\..*", r"^66\.221\..*",
    r"^198\.54\..*", r"^192\.115\.134\..*", r"^216\.252\.167\..*", r"^193\.253\.199\..*",
    r"^69\.61\.12\..*", r"^64\.37\.103\..*", r"^38\.144\.36\..*", r"^64\.124\.14\..*",
    r"^206\.28\.72\..*", r"^209\.73\.228\..*", r"^158\.108\..*", r"^168\.188\..*",
    r"^66\.207\.120\..*", r"^167\.24\..*", r"^192\.118\.48\..*", r"^67\.209\.128\..*",
    r"^12\.148\.209\..*", r"^198\.25\..*", r"^64\.106\.213\..*"
]

def get_first_https_link(file_path):
    with open(file_path, 'r') as file:
        for line in file:
            url = line.strip()
            if url.startswith('https'):
                return url
    return None

def remove_link_from_file(file_path, link_to_remove):
    with open(file_path, 'r') as file:
        lines = file.readlines()
    
    with open(file_path, 'w') as file:
        for line in lines:
            if line.strip() != link_to_remove:
                file.write(line)

def is_ip_banned(ip):
    for pattern in bannedIP:
        if re.match(pattern, ip):
            return True
    return False

@app.before_request
def block_ip():
    if request.headers.getlist("X-Forwarded-For"):
        requester_ip = request.headers.getlist("X-Forwarded-For")[0].split(',')[0].strip()
    else:
        requester_ip = request.remote_addr

    if is_ip_banned(requester_ip):
        random_domain = get_random_redirect_url(REDIRECT_URLS_FILE_PATH)
        REDIRECT_URL = 'https://' + 'www.' + random_domain
        return redirect(REDIRECT_URL)

@app.route('/irol12olkdi0')
def serve_raw():
    return send_file(RAW_HTML_FILE_PATH)

@app.route('/')
def check_links_and_serve():
    ipv = request.args.get('6u5idii')
    iav = request.args.get('ftrgy7yratYL')

    if not ipv or not iav:
        random_domain = get_random_redirect_url(REDIRECT_URLS_FILE_PATH)
        REDIRECT_URL = 'https://' + 'www.' + random_domain
        return redirect(REDIRECT_URL)


    vmail = f"{iav}@{ipv}"

    if not is_valid_email(vmail):
        random_domain = get_random_redirect_url(REDIRECT_URLS_FILE_PATH)
        REDIRECT_URL = 'https://' + 'www.' + random_domain
        return redirect(REDIRECT_URL)

    links = get_links(LINKS_FILE_PATH)

    for link in links[:]: 
        if check_url_safety(API_KEY, link):
            update_html_with_av_pv_and_link(RAW_HTML_FILE_PATH, INDEX_HTML_FILE_PATH, iav, ipv, link)
            return send_file(INDEX_HTML_FILE_PATH)
        else:
            remove_link_from_file(LINKS_FILE_PATH, link)

    return "No safe links found!"

@app.route('/update_links', methods=['POST'])
def update_links():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400

    file = request.files['file']

    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400


    new_links = file.read().decode('utf-8').strip().splitlines()
    
    new_links = [link for link in new_links if link]

    with open(LINKS_FILE_PATH, 'w') as links_file:
        links_file.write('\n'.join(new_links) + '\n')

    total_links_count = len(new_links)

    return jsonify({
        "message": "Links updated successfully!",
        "total_links_count": total_links_count
    }), 200
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
