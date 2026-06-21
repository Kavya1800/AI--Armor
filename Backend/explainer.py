import os
import json
from openai import OpenAI
from dotenv import load_dotenv

# Load .env file
load_dotenv()

# Get Groq API key
groq_key = os.getenv("GROQ_API_KEY")

print("Current directory:", os.getcwd())
print("GROQ_API_KEY loaded:", "YES" if groq_key else "NO")

if not groq_key:
    raise ValueError(
        "GROQ_API_KEY not found. Add it to your .env file."
    )

# Create Groq client
client = OpenAI(
    api_key=groq_key,
    base_url="https://api.groq.com/openai/v1"
)

MODEL = "llama-3.3-70b-versatile"


def explain_vulnerability(v):
    prompt = f"""
You are a cybersecurity expert.

Vulnerability Type: {v.type}
Severity: {v.severity}
Line Number: {v.line}
Code: {v.code_snippet}
Variable: {v.variable_name}

Return ONLY valid JSON:

{{
  "why": "Why this vulnerability is dangerous",
  "fix": "How to fix it"
}}
"""

    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {
                    "role": "system",
                    "content": "You are a cybersecurity expert. Return only valid JSON."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=0.2,
        )

        text = response.choices[0].message.content.strip()

        # Remove markdown formatting if model returns it
        text = text.replace("```json", "").replace("```", "").strip()

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {
                "why": text,
                "fix": "Review recommendation above."
            }

    except Exception as e:
        print("Groq API Error:", str(e))
        return {
            "why": f"Groq Error: {str(e)}",
            "fix": "Unable to generate remediation."
        }