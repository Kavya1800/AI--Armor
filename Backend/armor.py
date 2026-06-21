import os
from dotenv import load_dotenv

load_dotenv()

try:
    from armoriq_sdk import ArmorIQClient
    client = ArmorIQClient(api_key=os.getenv("ARMORIQ_API_KEY"))
    ARMORIQ_AVAILABLE = True
except Exception:
    ARMORIQ_AVAILABLE = False
    client = None

def armor_scan(filename: str, vuln_count: int, user_email: str = "dev@shieldscan.local"):
    if not ARMORIQ_AVAILABLE:
        return {"status": "SDK_NOT_AVAILABLE"}
    try:
        plan = client.capture_plan(
            llm="gemini-1.5-flash",
            prompt=f"Scan {filename} for security vulnerabilities",
            plan={"goal": f"Security scan of {filename}", "steps": [{"action": "scan_code"}]}
        )
        token = client.get_intent_token(plan, validity_seconds=300)
        result = client.invoke(
            mcp="shieldscan-mcp", action="scan_code", intent_token=token,
            params={"filename": filename, "vuln_count": vuln_count}, user_email=user_email
        )
        return result
    except Exception:
        return {"status": "FALLBACK"}

def armor_fix(vuln_type: str, line: int, user_email: str = "dev@shieldscan.local"):
    if not ARMORIQ_AVAILABLE:
        return {"status": "SDK_NOT_AVAILABLE"}
    try:
        plan = client.capture_plan(
            llm="gemini-1.5-flash",
            prompt=f"Generate fix for {vuln_type}",
            plan={"goal": f"Fix {vuln_type}"}
        )
        token = client.get_intent_token(plan, validity_seconds=300)
        return client.invoke(
            mcp="shieldscan-mcp", action="generate_fix", intent_token=token,
            params={"vuln_type": vuln_type, "line": line}, user_email=user_email
        )
    except Exception:
        return {"status": "FALLBACK"}