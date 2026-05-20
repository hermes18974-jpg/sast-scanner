# SAST Scanner Wrapper

## Skills Demonstrated
- Security auditing (Bandit + Semgrep)
- JSON aggregation / normalization
- CLI tool design
- SARIF-ready output structure

## Run
```bash
pip install -r requirements.txt
python3 main.py /path/to/repo
```

## Output
JSON with:
- `total` findings count
- `by_severity` histogram
- Normalized `findings` list (tool, file, line, severity, rule_id, message)
