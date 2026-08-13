"""
CyberShield AI - Advanced Cybersecurity Platform
FastAPI Backend with MongoDB, Groq AI, and comprehensive threat analysis.
"""

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware
import os, re, socket, ssl, datetime, time, io, json, traceback, uuid
from urllib.parse import urlparse, unquote
import requests as http_requests
from dotenv import load_dotenv
from pymongo import MongoClient, DESCENDING
import dns.resolver
import whois
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.colors import HexColor, Color
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=True)

# ═══════════════════════════════════════════════════════════════
# APP INITIALIZATION
# ═══════════════════════════════════════════════════════════════

app = FastAPI(title="CyberShield AI", version="2.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")

# MongoDB with in-memory fallback
USE_DB = False
url_scans_store, email_scans_store, chat_history_store = [], [], []

try:
    mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=3000)
    mongo_client.server_info()
    db = mongo_client["cybershield_ai"]
    url_scans_col = db["url_scans"]
    email_scans_col = db["email_scans"]
    chat_history_col = db["chat_history"]
    USE_DB = True
    print("[OK] MongoDB connected successfully")
except Exception as e:
    print(f"[WARN] MongoDB unavailable - using in-memory fallback: {e}")

# ═══════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════

SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'secure', 'account', 'update', 'confirm', 'banking',
    'password', 'credential', 'signin', 'billing', 'paypal', 'authenticate',
    'wallet', 'suspend', 'unauthorized', 'expire', 'renew', 'validate',
    'alert', 'urgent', 'immediate', 'click-here', 'reset-password'
]

SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'adf.ly', 'bl.ink', 'lnkd.in', 'db.tt', 'qr.ae', 'rebrand.ly', 'rb.gy',
    'cutt.ly', 'shorturl.at', 'tiny.cc', 'v.gd', 'clck.ru'
]

RISKY_TLDS = [
    '.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc',
    '.buzz', '.surf', '.rest', '.cam', '.icu', '.monster', '.click',
    '.work', '.date', '.racing', '.download', '.stream', '.bid', '.loan',
    '.win', '.review', '.trade', '.party', '.science', '.cricket'
]

TARGET_BRANDS = [
    'google', 'facebook', 'apple', 'microsoft', 'amazon', 'netflix', 'paypal',
    'instagram', 'twitter', 'linkedin', 'whatsapp', 'youtube', 'yahoo',
    'dropbox', 'adobe', 'chase', 'wellsfargo', 'bankofamerica', 'citibank',
    'coinbase', 'binance', 'steam', 'spotify', 'snapchat', 'discord'
]

DISPOSABLE_DOMAINS = [
    'guerrillamail.com', 'tempmail.com', 'throwaway.email', 'temp-mail.org',
    'fakeinbox.com', 'sharklasers.com', 'mailinator.com', 'trashmail.com',
    'yopmail.com', 'dispostable.com', 'maildrop.cc', 'getairmail.com',
    '10minutemail.com', 'mohmal.com', 'burnermail.io', 'tmpmail.net'
]

SUSPICIOUS_EMAIL_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.top', '.buzz', '.click']

# ═══════════════════════════════════════════════════════════════
# URL ANALYSIS HELPERS
# ═══════════════════════════════════════════════════════════════

def check_dns(domain):
    try:
        dns.resolver.resolve(domain, 'A')
        return True
    except:
        return False

def check_mx(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        return True, [str(r.exchange).rstrip('.') for r in answers]
    except:
        return False, []

def get_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            age = (datetime.datetime.now() - creation).days
            return age, creation.strftime('%Y-%m-%d')
        return None, "Unknown"
    except:
        return None, "Unknown"

def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            return True
    except:
        return False

def check_redirects(url):
    try:
        resp = http_requests.get(url, allow_redirects=True, timeout=8,
                                  headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
        chain = [r.url for r in resp.history] + [resp.url]
        return chain
    except:
        return [url]

def is_ip_based(hostname):
    return bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname))

def has_homograph(domain):
    try:
        domain.encode('ascii')
        return False
    except UnicodeEncodeError:
        return True

# ═══════════════════════════════════════════════════════════════
# CORE URL ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════════

def analyze_url(url: str) -> dict:
    findings = []
    risk_score = 0

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""
    scheme = parsed.scheme

    # 1. DNS Resolution
    dns_resolves = check_dns(domain)
    if not dns_resolves:
        findings.append("⚠️ Domain does not resolve (DNS failure)")
        risk_score += 30

    # 2. WHOIS Domain Age
    domain_age_days, creation_date = get_domain_age(domain)
    if domain_age_days is not None:
        if domain_age_days < 7:
            findings.append(f"🚨 Domain is extremely new ({domain_age_days} days old)")
            risk_score += 30
        elif domain_age_days < 30:
            findings.append(f"⚠️ Domain is very new ({domain_age_days} days old)")
            risk_score += 25
        elif domain_age_days < 90:
            findings.append(f"⚡ Domain is relatively new ({domain_age_days} days old)")
            risk_score += 10
    else:
        findings.append("ℹ️ Domain age could not be determined")
        domain_age_days = -1

    # 3. HTTPS / SSL
    ssl_valid = False
    if scheme == 'http':
        findings.append("⚠️ Connection is not encrypted (HTTP only)")
        risk_score += 15
    else:
        ssl_valid = check_ssl(domain)
        if not ssl_valid:
            findings.append("🚨 SSL certificate is invalid or expired")
            risk_score += 15
        else:
            findings.append("✅ Valid SSL certificate detected")

    # 4. Suspicious Keywords
    url_lower = url.lower()
    found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    if found_kw:
        findings.append(f"⚠️ Suspicious keywords: {', '.join(found_kw)}")
        risk_score += min(len(found_kw) * 10, 30)

    # 5. IP-based URL
    if is_ip_based(domain):
        findings.append("🚨 URL uses raw IP address instead of domain")
        risk_score += 25

    # 6. Shortened URL
    if any(s in domain for s in SHORTENERS):
        findings.append("⚠️ Shortened URL detected (potential redirect)")
        risk_score += 15

    # 7. Risky TLD
    if any(domain.endswith(tld) for tld in RISKY_TLDS):
        findings.append("⚠️ Domain uses a high-risk TLD")
        risk_score += 15

    # 8. Homograph Attack
    if has_homograph(domain):
        findings.append("🚨 Possible homograph/IDN attack detected")
        risk_score += 20

    # 9. Excessive Subdomains
    sub_count = domain.count('.') - 1
    if sub_count >= 3:
        findings.append(f"⚠️ Excessive subdomains ({sub_count + 1} levels)")
        risk_score += 15
    elif sub_count == 2:
        findings.append(f"⚡ Multiple subdomains ({sub_count + 1} levels)")
        risk_score += 5

    # 10. URL Length
    if len(url) > 200:
        findings.append("⚠️ Unusually long URL")
        risk_score += 10
    elif len(url) > 100:
        findings.append("⚡ URL is moderately long")
        risk_score += 5

    # 11. Special Characters
    specials = sum(1 for c in url if c in '@!#$%^&*()+={}[]|\\<>')
    if specials > 3:
        findings.append(f"⚠️ Unusual special characters ({specials} found)")
        risk_score += 10

    # 12. Brand Impersonation
    for brand in TARGET_BRANDS:
        if brand in domain and not domain.endswith(f'{brand}.com') and not domain.endswith(f'{brand}.org'):
            findings.append(f"🚨 Possible brand impersonation: {brand}")
            risk_score += 20
            break

    # 13. Redirect Chain
    redirect_chain = check_redirects(url)
    if len(redirect_chain) > 2:
        findings.append(f"⚠️ Multiple redirects ({len(redirect_chain)} hops)")
        risk_score += 10

    # Cap score
    risk_score = min(risk_score, 100)

    # Verdict
    if risk_score <= 20: verdict = "Safe"
    elif risk_score <= 40: verdict = "Low Risk"
    elif risk_score <= 60: verdict = "Suspicious"
    elif risk_score <= 80: verdict = "High Risk"
    else: verdict = "Malicious / Phishing"

    # Confidence
    confidence = min(95, 70 + (len(findings) * 3))

    # Recommendation
    recs = {
        "Safe": "This URL appears safe. Standard security practices still recommended.",
        "Low Risk": "Exercise caution. Verify the source before entering personal information.",
        "Suspicious": "This URL shows suspicious traits. Avoid entering sensitive data and verify through official channels.",
        "High Risk": "HIGH RISK: Multiple malicious indicators found. Do not visit or interact with this URL.",
        "Malicious / Phishing": "CRITICAL: Very likely phishing or malicious. Do not visit. Report to authorities immediately."
    }

    if not findings:
        findings.append("✅ No significant threats detected")

    return {
        "url": url, "domain": domain, "verdict": verdict,
        "risk_score": risk_score, "confidence": confidence,
        "domain_age_days": domain_age_days if domain_age_days != -1 else None,
        "creation_date": creation_date, "dns_resolves": dns_resolves,
        "ssl_valid": ssl_valid, "is_https": scheme == 'https',
        "findings": findings, "recommendation": recs.get(verdict, ""),
        "redirect_chain": redirect_chain,
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

# ═══════════════════════════════════════════════════════════════
# EMAIL ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════════

def analyze_email(email: str) -> dict:
    findings = []
    risk_score = 0

    # Syntax
    email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if not re.match(email_regex, email):
        return {"email": email, "valid_syntax": False, "status": "Invalid",
                "findings": ["❌ Invalid email syntax"], "recommendation": "Check the email format.",
                "timestamp": datetime.datetime.utcnow().isoformat()}

    domain = email.split('@')[1].lower()

    # Domain DNS
    domain_exists = check_dns(domain)
    if not domain_exists:
        findings.append("🚨 Email domain does not resolve")
        risk_score += 40

    # MX Records
    mx_exists, mx_records = check_mx(domain)
    if not mx_exists:
        findings.append("⚠️ No MX records found — domain may not accept email")
        risk_score += 30
    else:
        findings.append(f"✅ MX records found: {', '.join(mx_records[:3])}")

    # Disposable
    if domain in DISPOSABLE_DOMAINS:
        findings.append("🚨 Disposable/temporary email provider detected")
        risk_score += 35

    # Suspicious TLD
    if any(domain.endswith(tld) for tld in SUSPICIOUS_EMAIL_TLDS):
        findings.append("⚠️ Domain uses a suspicious TLD")
        risk_score += 15

    # Domain age
    age_days, _ = get_domain_age(domain)
    if age_days is not None and age_days < 30:
        findings.append(f"⚠️ Email domain is very new ({age_days} days)")
        risk_score += 20

    risk_score = min(risk_score, 100)
    status = "Trusted" if risk_score <= 30 else "Suspicious"

    if not findings:
        findings.append("✅ No issues detected")

    rec = "This email appears legitimate." if status == "Trusted" else \
          "Exercise caution with this email address. Verify the sender through official channels."

    return {
        "email": email, "domain": domain, "valid_syntax": True,
        "domain_exists": domain_exists, "mx_exists": mx_exists,
        "status": status, "risk_score": risk_score,
        "findings": findings, "recommendation": rec,
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

# ═══════════════════════════════════════════════════════════════
# PDF REPORT GENERATOR
# ═══════════════════════════════════════════════════════════════

def generate_pdf_report(scan_data: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, topMargin=40, bottomMargin=40,
                            leftMargin=50, rightMargin=50)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle('Title2', parent=styles['Title'], fontSize=22,
                                  textColor=HexColor('#00d4ff'), spaceAfter=6)
    subtitle_style = ParagraphStyle('Sub', parent=styles['Normal'], fontSize=10,
                                     textColor=HexColor('#888888'), alignment=TA_CENTER, spaceAfter=20)
    heading_style = ParagraphStyle('H2', parent=styles['Heading2'], fontSize=14,
                                    textColor=HexColor('#00d4ff'), spaceBefore=16, spaceAfter=8)
    body_style = ParagraphStyle('Body', parent=styles['Normal'], fontSize=11,
                                 textColor=HexColor('#333333'), spaceAfter=4)
    verdict_style = ParagraphStyle('Verdict', parent=styles['Normal'], fontSize=16,
                                    textColor=HexColor('#ff4444') if scan_data.get('risk_score', 0) > 60
                                    else HexColor('#00cc66'), alignment=TA_CENTER, spaceBefore=10, spaceAfter=10)
    footer_style = ParagraphStyle('Footer', parent=styles['Normal'], fontSize=8,
                                   textColor=HexColor('#aaaaaa'), alignment=TA_CENTER)

    elements = []
    elements.append(Paragraph("🛡️ CyberShield AI — Threat Analysis Report", title_style))
    elements.append(Paragraph(f"Generated on {datetime.datetime.now().strftime('%B %d, %Y at %I:%M %p')}", subtitle_style))
    elements.append(HRFlowable(width="100%", thickness=2, color=HexColor('#00d4ff')))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(f"Verdict: {scan_data.get('verdict', 'N/A')}", verdict_style))
    elements.append(Spacer(1, 8))

    elements.append(Paragraph("Scan Details", heading_style))
    details = [
        ["URL", scan_data.get('url', 'N/A')],
        ["Domain", scan_data.get('domain', 'N/A')],
        ["Risk Score", f"{scan_data.get('risk_score', 0)}%"],
        ["Confidence", f"{scan_data.get('confidence', 0)}%"],
        ["Domain Age", f"{scan_data.get('domain_age_days', 'Unknown')} days" if scan_data.get('domain_age_days') else "Unknown"],
        ["DNS Resolves", "Yes ✅" if scan_data.get('dns_resolves') else "No ❌"],
        ["SSL Valid", "Yes ✅" if scan_data.get('ssl_valid') else "No ❌"],
    ]
    t = Table(details, colWidths=[1.8 * inch, 4.5 * inch])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), HexColor('#f0f8ff')),
        ('TEXTCOLOR', (0, 0), (0, -1), HexColor('#00446b')),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#cccccc')),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(t)
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Findings", heading_style))
    for f in scan_data.get('findings', []):
        elements.append(Paragraph(f"• {f}", body_style))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("Recommendation", heading_style))
    elements.append(Paragraph(scan_data.get('recommendation', 'N/A'), body_style))
    elements.append(Spacer(1, 30))

    elements.append(HRFlowable(width="100%", thickness=1, color=HexColor('#cccccc')))
    elements.append(Spacer(1, 8))
    elements.append(Paragraph("This report is generated by CyberShield AI for informational purposes only.", footer_style))
    elements.append(Paragraph("It does not constitute professional cybersecurity advice.", footer_style))

    doc.build(elements)
    return buf.getvalue()

# ═══════════════════════════════════════════════════════════════
# GROQ AI CHAT
# ═══════════════════════════════════════════════════════════════

SYSTEM_PROMPT = """You are CyberShield AI Assistant, an expert cybersecurity advisor. You help users:
- Understand phishing attacks and how to recognize them
- Learn best practices for online safety
- Analyze suspicious scenarios
- Get actionable cybersecurity advice
Keep responses concise, professional, and helpful. Use bullet points where appropriate.
If asked something unrelated to cybersecurity, politely redirect the conversation."""

def chat_with_groq(message: str, history: list = None) -> str:
    if not GROQ_API_KEY or GROQ_API_KEY == "your_groq_api_key":
        return "⚠️ Groq API key not configured. Please set GROQ_API_KEY in your .env file."
    try:
        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        if history:
            for h in history[-6:]:
                messages.append({"role": h.get("role", "user"), "content": h.get("content", "")})
        messages.append({"role": "user", "content": message})

        resp = http_requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"},
            json={"model": "llama-3.3-70b-versatile", "messages": messages,
                  "temperature": 0.7, "max_tokens": 1024},
            timeout=30
        )
        if resp.status_code == 200:
            return resp.json()["choices"][0]["message"]["content"]
        return f"⚠️ API Error ({resp.status_code}): {resp.text[:200]}"
    except Exception as e:
        return f"⚠️ Connection error: {str(e)}"

# ═══════════════════════════════════════════════════════════════
# DATABASE HELPERS
# ═══════════════════════════════════════════════════════════════

def save_url_scan(data):
    record = {k: v for k, v in data.items() if k != 'redirect_chain'}
    record['bookmarked'] = False
    record['scan_id'] = str(uuid.uuid4())
    if USE_DB:
        url_scans_col.insert_one(record.copy())
    else:
        url_scans_store.append(record)

def save_email_scan(data):
    if USE_DB:
        email_scans_col.insert_one(data.copy())
    else:
        email_scans_store.append(data)

def save_chat(role, content):
    record = {"role": role, "content": content, "timestamp": datetime.datetime.utcnow().isoformat()}
    if USE_DB:
        chat_history_col.insert_one(record.copy())
    else:
        chat_history_store.append(record)

# ═══════════════════════════════════════════════════════════════
# API ROUTES
# ═══════════════════════════════════════════════════════════════

# --- Page Routes ---
@app.get("/", response_class=HTMLResponse)
async def serve_index():
    with open("app/index.html", encoding="utf-8") as f:
        return HTMLResponse(f.read())

@app.get("/url-scan", response_class=HTMLResponse)
async def serve_url_scan():
    with open("app/url-scan.html", encoding="utf-8") as f:
        return HTMLResponse(f.read())

@app.get("/email-scan", response_class=HTMLResponse)
async def serve_email_scan():
    with open("app/email-scan.html", encoding="utf-8") as f:
        return HTMLResponse(f.read())

@app.get("/training", response_class=HTMLResponse)
async def serve_training():
    with open("app/training.html", encoding="utf-8") as f:
        return HTMLResponse(f.read())

@app.get("/chatbot", response_class=HTMLResponse)
async def serve_chatbot():
    with open("app/chatbot.html", encoding="utf-8") as f:
        return HTMLResponse(f.read())

# --- URL Scanner ---
@app.post("/scan-url")
async def scan_url_endpoint(request: Request):
    try:
        data = await request.json()
        url = data.get("url", "").strip()
        if not url:
            return JSONResponse({"error": "URL is required"}, status_code=400)
        result = analyze_url(url)
        save_url_scan(result)
        return JSONResponse(result)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- URL History ---
@app.get("/history/url")
async def url_history():
    try:
        if USE_DB:
            scans = list(url_scans_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(200))
        else:
            scans = list(reversed(url_scans_store[-200:]))
        return JSONResponse(scans)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

@app.get("/history/url/stats")
async def url_history_stats():
    try:
        if USE_DB:
            total = url_scans_col.count_documents({})
            high_risk = url_scans_col.count_documents({"risk_score": {"$gt": 60}})
            pipeline = [{"$group": {"_id": None, "avg": {"$avg": "$risk_score"}}}]
            avg_result = list(url_scans_col.aggregate(pipeline))
            avg_score = round(avg_result[0]["avg"], 1) if avg_result else 0
        else:
            total = len(url_scans_store)
            high_risk = sum(1 for s in url_scans_store if s.get("risk_score", 0) > 60)
            avg_score = round(sum(s.get("risk_score", 0) for s in url_scans_store) / total, 1) if total else 0
        return JSONResponse({"total": total, "high_risk": high_risk, "avg_score": avg_score})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

@app.delete("/history/url/{scan_id}")
async def delete_single_url_history(scan_id: str):
    try:
        if USE_DB:
            url_scans_col.delete_one({"scan_id": scan_id})
        else:
            global url_scans_store
            url_scans_store = [s for s in url_scans_store if s.get("scan_id") != scan_id]
        return JSONResponse({"message": "Entry deleted"})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

@app.post("/history/url/{scan_id}/bookmark")
async def toggle_bookmark(scan_id: str):
    try:
        if USE_DB:
            entry = url_scans_col.find_one({"scan_id": scan_id})
            if entry:
                new_val = not entry.get("bookmarked", False)
                url_scans_col.update_one({"scan_id": scan_id}, {"$set": {"bookmarked": new_val}})
                return JSONResponse({"bookmarked": new_val})
        else:
            for s in url_scans_store:
                if s.get("scan_id") == scan_id:
                    s["bookmarked"] = not s.get("bookmarked", False)
                    return JSONResponse({"bookmarked": s["bookmarked"]})
        return JSONResponse({"error": "Not found"}, status_code=404)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

@app.delete("/history/url")
async def clear_url_history():
    try:
        if USE_DB:
            url_scans_col.delete_many({})
        else:
            url_scans_store.clear()
        return JSONResponse({"message": "URL history cleared"})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- PDF Report ---
@app.post("/report/url")
async def generate_url_report(request: Request):
    try:
        data = await request.json()
        pdf_bytes = generate_pdf_report(data)
        return Response(content=pdf_bytes, media_type="application/pdf",
                        headers={"Content-Disposition": "attachment; filename=CyberShield_Report.pdf"})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Email Scanner ---
@app.post("/scan-email")
async def scan_email_endpoint(request: Request):
    try:
        data = await request.json()
        email = data.get("email", "").strip()
        if not email:
            return JSONResponse({"error": "Email is required"}, status_code=400)
        result = analyze_email(email)
        save_email_scan(result)
        return JSONResponse(result)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Chat ---
@app.post("/chat")
async def chat_endpoint(request: Request):
    try:
        data = await request.json()
        message = data.get("message", "").strip()
        if not message:
            return JSONResponse({"error": "Message is required"}, status_code=400)

        # Get history for context
        history = []
        if USE_DB:
            history = list(chat_history_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(10))
            history.reverse()
        else:
            history = chat_history_store[-10:]

        save_chat("user", message)
        reply = chat_with_groq(message, history)
        save_chat("assistant", reply)

        return JSONResponse({"reply": reply, "timestamp": datetime.datetime.utcnow().isoformat()})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

@app.get("/history/chat")
async def chat_history():
    try:
        if USE_DB:
            msgs = list(chat_history_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(50))
            msgs.reverse()
        else:
            msgs = chat_history_store[-50:]
        return JSONResponse(msgs)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Analytics ---
@app.get("/history/url/analytics")
async def url_analytics():
    try:
        if USE_DB:
            scans = list(url_scans_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(500))
        else:
            scans = list(reversed(url_scans_store[-500:]))

        total = len(scans)
        safe = sum(1 for s in scans if s.get("risk_score", 0) <= 20)
        suspicious = sum(1 for s in scans if 20 < s.get("risk_score", 0) <= 60)
        dangerous = sum(1 for s in scans if 60 < s.get("risk_score", 0) <= 80)
        critical = sum(1 for s in scans if s.get("risk_score", 0) > 80)
        avg_score = round(sum(s.get("risk_score", 0) for s in scans) / total, 1) if total else 0
        last_scan = scans[0].get("timestamp") if scans else None

        # Risk trend (last 20 scans)
        trend_scans = scans[:20]
        trend_scans.reverse()
        risk_trend = []
        for s in trend_scans:
            ts = s.get("timestamp", "")
            label = ""
            try:
                dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
                label = dt.strftime("%H:%M")
            except:
                pass
            risk_trend.append({"score": s.get("risk_score", 0), "label": label})

        # Top TLDs
        tld_counts = {}
        for s in scans:
            d = s.get("domain", "")
            tld = "." + d.split(".")[-1] if "." in d else ""
            if tld and s.get("risk_score", 0) > 40:
                tld_counts[tld] = tld_counts.get(tld, 0) + 1
        top_risky_tld = max(tld_counts, key=tld_counts.get) if tld_counts else None

        # Daily volume (last 7 days)
        daily = {}
        for s in scans:
            try:
                dt = datetime.datetime.fromisoformat(s.get("timestamp", "").replace("Z", "+00:00"))
                day = dt.strftime("%m/%d")
                daily[day] = daily.get(day, 0) + 1
            except:
                pass
        daily_volume = [{"day": k, "count": v} for k, v in list(daily.items())[-7:]]

        return JSONResponse({
            "total": total, "safe": safe, "suspicious": suspicious,
            "dangerous": dangerous, "critical": critical,
            "avg_score": avg_score, "last_scan": last_scan,
            "risk_trend": risk_trend, "top_risky_tld": top_risky_tld,
            "daily_volume": daily_volume
        })
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Analyst Notes ---
@app.patch("/history/url/{scan_id}/notes")
async def update_notes(scan_id: str, request: Request):
    try:
        data = await request.json()
        notes = data.get("notes", "")
        if USE_DB:
            url_scans_col.update_one({"scan_id": scan_id}, {"$set": {"notes": notes}})
        else:
            for s in url_scans_store:
                if s.get("scan_id") == scan_id:
                    s["notes"] = notes
                    break
        return JSONResponse({"message": "Notes saved"})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Export CSV ---
@app.get("/history/url/export/csv")
async def export_csv():
    try:
        if USE_DB:
            scans = list(url_scans_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING))
        else:
            scans = list(reversed(url_scans_store))
        header = "timestamp,url,domain,risk_score,verdict,confidence,dns_resolves,ssl_valid,is_https\n"
        rows = ""
        for s in scans:
            rows += f'"{s.get("timestamp","")}","{s.get("url","")}","{s.get("domain","")}",{s.get("risk_score",0)},"{s.get("verdict","")}",{s.get("confidence",0)},{s.get("dns_resolves","")},{s.get("ssl_valid","")},{s.get("is_https","")}\n'
        return Response(content=header + rows, media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=cybershield_scan_history.csv"})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Export JSON ---
@app.get("/history/url/export/json")
async def export_json():
    try:
        if USE_DB:
            scans = list(url_scans_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING))
        else:
            scans = list(reversed(url_scans_store))
        return Response(content=json.dumps(scans, indent=2, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=cybershield_scan_history.json"})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

# --- Static Files (must be last) ---
app.mount("/app", StaticFiles(directory="app"), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
