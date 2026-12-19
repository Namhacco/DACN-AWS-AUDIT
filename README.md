

\# AWS Security Audit System



\## 1. Introduction



AWS Security Audit System is a network security

configuration auditing tool developed using Python,

Boto3 and Ollama AI.



The system detects publicly accessible Security Group

rules, classifies findings, generates AI recommendations

and validates recommendations using predefined rules.



\## 2. Technologies



\- Python

\- AWS CLI

\- Boto3

\- Ollama

\- Qwen2.5:3b

\- JSON

\- HTML

\- CSS

\- PowerShell



\## 3. Main Features



\- AWS VPC and Security Group inventory

\- Network security configuration auditing

\- TEST and LIVE audit modes

\- Risk classification

\- Structured AI analysis

\- Rule-based AI validation

\- HTML security reports

\- Audit history

\- Historical comparison

\- Security dashboard

\- Automated system testing

\- Detection accuracy evaluation

\- Performance benchmarking

\- Experiment reporting



\## 4. System Requirements



\- Windows 10 or Windows 11

\- Python 3

\- AWS CLI v2

\- Ollama

\- Internet connection for LIVE mode

\- AWS read-only credentials for LIVE mode



\## 5. Installation



Open PowerShell in the project directory.



Create a Python virtual environment:



&#x20;   python -m venv .venv



Install dependencies:



&#x20;   .\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt



Install Ollama separately and download the AI model:



&#x20;   ollama pull qwen2.5:3b



Check the installed model:



&#x20;   ollama list



\## 6. AWS Configuration



Configure AWS credentials locally:



&#x20;   aws configure



Recommended project region:



&#x20;   ap-southeast-2



Use authorized read-only AWS credentials.



Never include AWS credentials in the source code

or distributed project files.



TEST mode does not require AWS credentials.



\## 7. Running the System



Start Ollama before running AI analysis.



Start the main program:



&#x20;   .\\.venv\\Scripts\\python.exe main.py



Alternatively, double-click:



&#x20;   start\_audit.bat



\## 8. Audit Modes



\### TEST Mode



Uses synthetic Security Group configurations

to evaluate detection and AI analysis.



\### LIVE Mode



Retrieves real AWS network configurations

using Boto3 and AWS APIs.



The audit is designed to read configurations,

not automatically modify AWS resources.



\## 9. Automated Testing



Run unit tests:



&#x20;   .\\.venv\\Scripts\\python.exe test\_audit\_engine.py



Evaluate detection accuracy:



&#x20;   .\\.venv\\Scripts\\python.exe evaluate\_audit\_accuracy.py



Run full system testing:



&#x20;   .\\.venv\\Scripts\\python.exe test\_full\_system.py



\## 10. Experiment Report



After generating the required TEST, LIVE and

testing result files, run:



&#x20;   .\\.venv\\Scripts\\python.exe generate\_experiment\_report.py



Open:



&#x20;   results\\experiments\\experiment\_report.html



\## 11. Experimental Results



Recorded on November 30, 2026:



\- Precision: 100%

\- Recall: 100%

\- F1-score: 100%

\- True Positive: 12

\- False Positive: 0

\- False Negative: 0

\- System tests: 12/12 PASS

\- Benchmark Security Groups: 100

\- Successful benchmark runs: 5/5

\- Average benchmark time: 0.078023 seconds

\- Throughput: 1281.67 Security Groups/second

\- TEST pipeline time: 55.3606 seconds

\- LIVE pipeline time: 22.4918 seconds

\- LIVE VPCs: 2

\- LIVE Security Groups: 4

\- LIVE findings: 0



These results describe the recorded experiments

and are not universal performance guarantees.



\## 12. Security Limitations



\- The system audits selected Security Group rules.

\- Findings do not prove actual Internet reachability.

\- Synthetic accuracy does not guarantee real-world accuracy.

\- AI validation does not guarantee semantic correctness.

\- Zero findings do not prove complete AWS security.

\- Manual security review is still required.



\## 13. Security and Privacy



\- Never distribute AWS Access Keys.

\- Never distribute AWS Secret Access Keys.

\- Use least-privilege IAM permissions.

\- Remove sensitive AWS inventory before sharing.

\- Do not distribute local credential files.



\## 14. Project Version



Version: 1.0.0



Project type: Academic Security Audit System



