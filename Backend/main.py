from fastapi import FastAPI, UploadFile, File, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

from scanner import scan_code
from explainer import explain_vulnerability
from armor import armor_scan, armor_fix
from report import generate_pdf
from db import (
    verify_user,
    create_user,
    log_scan,
    get_user_audit_logs
)

# =====================================================
# APP
# =====================================================

app = FastAPI(title="ShieldScan")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =====================================================
# AUTH
# =====================================================

security = HTTPBasic()

class RegisterRequest(BaseModel):
    username: str
    password: str


def get_current_user(
    credentials: HTTPBasicCredentials = Depends(security)
):
    user_id = verify_user(
        credentials.username,
        credentials.password
    )

    if not user_id:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    return user_id


# Create demo user once
create_user("demo", "demo123")

# =====================================================
# REGISTER
# =====================================================

@app.post("/register")
def register(user: RegisterRequest):

    success = create_user(
        user.username,
        user.password
    )

    if not success:
        raise HTTPException(
            status_code=400,
            detail="Username already exists"
        )

    return {
        "success": True,
        "message": "User created successfully"
    }


# =====================================================
# SCAN
# =====================================================

@app.post("/scan")
async def scan(
    file: UploadFile = File(...),
    user_id: int = Depends(get_current_user)
):

    content = await file.read()

    source = content.decode(
        "utf-8",
        errors="ignore"
    )

    filename = file.filename or "uploaded_file.py"

    vulnerabilities = scan_code(
        source,
        filename
    )

    try:
        armor_scan(
            filename,
            len(vulnerabilities)
        )

        policy_status = "ENFORCED"

    except Exception:
        policy_status = "LOGGED"

    processed_results = []

    for vuln in vulnerabilities:

        try:
            armor_fix(
                vuln.type,
                vuln.line
            )
        except Exception:
            pass

        explanation = explain_vulnerability(vuln)

        processed_results.append({
            **vuln.__dict__,
            **explanation
        })

    log_scan(
        user_id,
        filename,
        len(vulnerabilities),
        policy_status
    )

    risk_level = "LOW"

    if any(
        v.severity == "CRITICAL"
        for v in vulnerabilities
    ):
        risk_level = "CRITICAL"

    elif len(vulnerabilities) > 0:
        risk_level = "HIGH"

    return {
        "filename": filename,
        "risk_level": risk_level,
        "vuln_count": len(vulnerabilities),
        "policy_status": policy_status,
        "vulnerabilities": processed_results
    }


# =====================================================
# AUDIT LOG
# =====================================================

@app.get("/audit-log")
def audit_log(
    user_id: int = Depends(get_current_user)
):
    return get_user_audit_logs(user_id)


# =====================================================
# REPORT
# =====================================================

@app.post("/report")
async def report(
    file: UploadFile = File(...),
    user_id: int = Depends(get_current_user)
):

    content = await file.read()

    source = content.decode(
        "utf-8",
        errors="ignore"
    )

    filename = file.filename or "uploaded_file.py"

    vulnerabilities = scan_code(
        source,
        filename
    )

    processed_results = []

    for vuln in vulnerabilities:

        explanation = explain_vulnerability(vuln)

        processed_results.append({
            **vuln.__dict__,
            **explanation
        })

    pdf_path = generate_pdf(
        filename,
        processed_results
    )

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=f"{filename}_report.pdf"
    )


# =====================================================
# HEALTH CHECK
# =====================================================

@app.get("/")
def root():
    return {
        "status": "running",
        "service": "ShieldScan API"
    }