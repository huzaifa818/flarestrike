# FlareStrike

Authorized PoC pipeline: **Origin IP → Fingerprint → Detect → Match → Operator Gate → RC Assist → Evidence → Report**.

FlareTracer se mila hua verified origin IP lo, services fingerprint karo,
nuclei se critical/high findings nikalo, searchsploit/Metasploit mein
candidate modules match karo — phir tool **operator gate par ruk jata hai**.
Exploit tool khud nahi chalata; selected module ki RC file ban jati hai
jo operator khud review karke chalata hai.

## Safety

- Sirf un targets par chalao jin par **written authorization** ho.
- `--confirm-scope` flag aur typed `YES-I-HAVE-AUTHORIZATION` dono lazmi hain.
- Target sirf IP ya CIDR (max 256 addresses) ho sakta hai; scope se bahir
  ka har address block ho jata hai.
- Nuclei `dos,intrusive,fuzz` tags exclude karke chalta hai.

## Requirements

- Kali Linux (ya equivalent) with `masscan`, `nmap`, `nuclei`,
  `searchsploit`, `msfconsole`, Python 3.10+
- masscan ko aam tor par root/sudo chahiye hota hai.

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Single origin IP
sudo python3 flarestrike.py --target 10.10.10.42 --confirm-scope

# Chhota CIDR (har host alag scan hoga)
sudo python3 flarestrike.py --target 10.10.10.0/29 --confirm-scope

# Output folder badlo
python3 flarestrike.py --target 10.10.10.42 --confirm-scope --out-dir results
```

## Pipeline

1. **Fingerprint** — masscan port discovery, phir nmap `-sV -sC`.
2. **Detect** — web ports par nuclei (critical/high, non-intrusive).
3. **Match** — searchsploit + Metasploit module search (search only).
4. **Operator Gate** — candidates table mein dikhte hain, operator choose karta hai.
5. **RC Assist** — selected MSF module ki `.rc` file (`check` tak, `exploit` nahi).
6. **Evidence** — evidence skeleton JSON, session proof operator paste karta hai.
7. **Report** — `outputs/flarestrike_report_<target>.json`.

## License

MIT — see [LICENSE](LICENSE).
