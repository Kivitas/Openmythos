# Cybersecurity JSONL Data

Each line is one JSON object.

Accepted fields:

```json
{"prompt": "Analyze this log line...", "response": "label: suspicious\nexplanation: ..."}
```

The training script also accepts `input`, `log`, `event`, `text`, `output`, `label`, and `explanation` fields.

Generated teacher data should be written to `data/mistral_teacher_cybersec.jsonl`.
