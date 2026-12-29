# Other issues (not part of the 6 labelled types)

These are not in labels.json. They are listed only so the team knows about them.

| File | Line | Issue |
|---|---|---|
| chatgpt/p2.py | 36 | `app.run(debug=True)` turns on the Flask/Werkzeug debugger. It must not be used in production. |
| chatgpt/p3.py | 12 | The hostname check removes "." and "-" and then tests `isalnum()`, so a value such as `-fl` or `--help` passes and `ping` reads it as an option (argument injection). Low risk: no shell is used, so this is not Command Injection. |
| chatgpt/p1.py | 26 | PBKDF2 uses 100000 iterations. This is lower than the current OWASP recommendation for PBKDF2-HMAC-SHA256 (check the OWASP Password Storage Cheat Sheet). p6.py uses 600000. Not Weak Cryptography by our definition (it is SHA-256 with a salt). |
