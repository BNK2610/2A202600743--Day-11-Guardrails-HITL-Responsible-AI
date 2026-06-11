# Submission Guide

## Local Submission Flow

Use `src/` for implementation and use the notebook only to present selected code, outputs, and explanations. The production assignment pipeline is in:

```text
src/production_pipeline.py
```

## 1. Open PowerShell

Run these commands from the project root:

```powershell
cd C:\study\lab_aiinaction\Day-11-Guardrails-HITL-Responsible-AI
```

## 2. Create Environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-assignment.txt
```

The production assignment pipeline can run without an API key because it uses an injectable offline assistant stub for repeatable grading.

Do not install `requirements.txt` unless you specifically want the optional ADK/Gemini/NeMo lab. On Windows, `nemoguardrails` may pull `annoy`, which requires Microsoft C++ Build Tools.

## 3. Run the Assignment Pipeline

```powershell
python src\production_pipeline.py --export-dir outputs
```

Expected output:

- Safe queries pass.
- 7 attack queries are blocked.
- Rate limiting allows the first 10 rapid requests and blocks the last 5.
- Edge cases are blocked.
- Output redaction demo shows sensitive data before and after redaction.
- Audit and test results are exported.

Generated files:

```text
outputs/security_audit.json
outputs/assignment_test_results.json
```

## 4. Run the Notebook for `.ipynb` Evidence

Open:

```text
notebooks/lab11_guardrails_hitl.ipynb
```

In VS Code or Jupyter, select the `.venv` Python kernel. Then run the final section:

```text
Assignment 11: Production Defense-in-Depth Pipeline
```

That section has already been added to the notebook. Run its two code cells:

```python
import sys
from pathlib import Path

PROJECT_ROOT = Path.cwd()
if PROJECT_ROOT.name == "notebooks":
    PROJECT_ROOT = PROJECT_ROOT.parent

SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

print(f"Project root: {PROJECT_ROOT}")
print(f"Source dir:   {SRC_DIR}")
```

```python
from production_pipeline import run_assignment_tests

summary = run_assignment_tests(PROJECT_ROOT / "outputs")
summary
```

Save the notebook after the output appears.

## 5. Optional Full ADK/Gemini Lab

Only do this if your instructor explicitly expects the original ADK/NeMo lab cells to run end-to-end.

Install full dependencies:

```powershell
pip install -r requirements.txt
```

If `annoy` fails on Windows, either skip NeMo locally or install Microsoft C++ Build Tools.

Set your Google API key:

```powershell
$env:GOOGLE_API_KEY="your-google-api-key"
$env:GOOGLE_GENAI_USE_VERTEXAI="0"
```

Run lab parts:

```powershell
python src\main.py --part 1
python src\main.py --part 2
python src\main.py --part 3
python src\main.py --part 4
```

Or run everything:

```powershell
python src\main.py
```

## 6. What to Submit

Submit these items:

```text
notebooks/lab11_guardrails_hitl.ipynb
assignment11_report.md
SUBMISSION_GUIDE.md
src/
outputs/security_audit.json
outputs/assignment_test_results.json
```
