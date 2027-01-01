import os
import re
from urllib.parse import urlparse
from dotenv import load_dotenv
from google import genai

load_dotenv()

client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

SUSPICIOUS_KEYWORDS = [
    "urgent", "verify", "suspended", "password", "bank", "login",
    "click here", "account", "winner", "prize", "limited time", "update"
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".ru", ".tk", ".ml", ".ga", ".click", ".zip"]


def analyze_url_features(url: str) -> dict:
    """Extract lexical security indicators from a URL."""
    score = 0
    flags = []

    parsed = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url)
    hostname = parsed.hostname or ""

    if len(url) > 75:
        score += 20
        flags.append("Unusually long URL (>75 chars)")
    if parsed.scheme != "https":
        score += 15
        flags.append("Missing HTTPS encryption")
    if "@" in url:
        score += 25
        flags.append("Contains '@' symbol (potential redirect trick)")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        score += 30
        flags.append("Uses raw IP address instead of a domain name")
    if hostname.count(".") >= 3:
        score += 15
        flags.append("Too many subdomains")
    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 25
        flags.append("Uses a high-risk/suspicious TLD")
    if "-" in hostname:
        score += 10
        flags.append("Hyphenated domain name (common in typosquatting)")

    return {"score": min(score, 100), "flags": flags}


def analyze_text_features(text: str) -> dict:
    """Extract phishing indicators from email/message text."""
    score = 0
    flags = []
    lower_text = text.lower()

    matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_text]
    if matched:
        score += min(len(matched) * 12, 60)
        flags.append(f"Urgency/phishing keywords found: {', '.join(matched[:6])}")

    urls = re.findall(r"https?://[^\s]+", text)
    if urls:
        for u in urls[:3]:
            u_res = analyze_url_features(u)
            if u_res["flags"]:
                score += min(u_res["score"] // 2, 30)
                flags.extend([f"Embedded URL ({u}): {f}" for f in u_res["flags"][:2]])

    return {"score": min(score, 100), "flags": flags}


def get_ai_explanation(content: str, input_type: str, score: int, flags: list) -> str:
    """Use Gemini API to generate a clear, structured security explanation."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key == "your_api_key_here":
        return "Add your GEMINI_API_KEY in .env to enable AI-powered threat explanations."

    prompt = f"""
You are a cybersecurity SOC analyst. Analyze the following {input_type} for phishing or malicious intent.

Input:
{content}

Automated Heuristic Risk Score: {score}/100
Detected Flags: {', '.join(flags) if flags else 'None'}

Provide a concise response with:
1. **Verdict:** (Safe / Suspicious / High Risk Phishing)
2. **Why:** (2-3 brief bullet points)
3. **Recommended Action:** (1 clear sentence)
"""
    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
        )
        return response.text
    except Exception as e:
        return f"AI analysis unavailable: {e}"



def analyze_input(content: str, input_type: str = "url") -> dict:
    if input_type == "url":
        result = analyze_url_features(content)
    else:
        result = analyze_text_features(content)

    score = result["score"]
    flags = result["flags"]

    if score >= 60:
        level = "HIGH RISK"
    elif score >= 30:
        level = "SUSPICIOUS"
    else:
        level = "SAFE"

    ai_summary = get_ai_explanation(content, input_type, score, flags)

    return {
        "score": score,
        "level": level,
        "flags": flags,
        "ai_explanation": ai_summary,
    }
