# FlareStrike

Authorized PoC pipeline: **Origin IP → Fingerprint → Detect → Match → Operator Gate → RC Assist → Evidence → Report**.

## Requirements
- Kali Linux (or equivalent with `masscan`, `nmap`, `nuclei`, `searchsploit`, `msfconsole`, Python 3.10+)
- `pip install -r requirements.txt`

## Usage
```bash
python3 flarestrike.py --target 10.10.10.42 --confirm-scope