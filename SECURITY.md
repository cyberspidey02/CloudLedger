# Security notes

CloudLedger is an academic prototype for authorized cloud activity logging and forensic integrity checks. Use only accounts and data you control or are explicitly authorized to handle.

- Never commit API keys, Cloudflare tokens, private signing keys, passphrases, production Wrangler configuration, trust archives or real evidence.
- Keep signing keys outside the cloud database and supply trusted public-key and checkpoint fingerprints through an independent channel.
- A valid checkpoint attests to the signed history, not the truth of the original activity. A compromised signing environment undermines the trust model.
- The shared API key is not individual actor authentication. This prototype is not an immutable evidence store or a complete chain-of-custody system.
- Report security problems privately to the repository owner. Avoid posting real evidence or credentials in public issues.

If a credential is accidentally published, revoke or rotate it promptly. Removing it in a later commit is not sufficient to remove it from Git history.
