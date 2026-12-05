
### 7. How do I generate EU-compliant robots.txt and W3C /.well-known/tdmrep.json files automatically?
Because web crawlers check domain-level files while social/CDN reposts strip metadata, SuiteMark gives you both layers from one CLI:
- **Opt-Out (--do-not-train):** Run c2pa-mark export-web-tdm --out-dir ./public to generate /.well-known/tdmrep.json (tdm-reservation: 1) and robots.txt rules for major AI crawlers (GPTBot, ClaudeBot, CCBot, Google-Extended, Bytespider, Applebot-Extended, Meta-ExternalAgent, Amazonbot).
- **Affirmative License Policy:** Run c2pa-mark export-web-tdm --out-dir ./public --allow-training --policy-url https://example.com to publish tdm-reservation: 0 linked to your signed dataset-licensing-summary.schema.json.
