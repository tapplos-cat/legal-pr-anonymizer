# legal-pr-anonymizer (v1.3.1)

> **If your anonymized legal case briefing can still be reverse-engineered by an AI in two minutes, it is not anonymized—and if an AI pads it with unsolicited generic commentary, it is not faithful either.**

An open-source, zero-dependency **Agent Skill** (structured according to the standard `SKILL.md` layout for **WorkBuddy**, **OpenClaw**, **Claude Code**, and **Codex**) and deterministic Node.js CLI scanner built to protect **law firm PR articles, deal announcements, and arbitration victory posts** against AI-assisted party re-identification.

---

## Dual-Mode Support (v1.3.1)

- **Mode A — Completely Raw Draft (`examples/raw-draft.md`)**: Handles un-anonymized internal closing notes or draft PR articles containing real company/limited-partnership/branch/bank-branch names, natural-person role names (legal representatives, actual controllers, contacts), case numbers, stock codes, phone/email PII, and named project parks—delivering one-pass explicit + anti-reidentification anonymization while preserving handling lawyers and the law firm.  
  > **Pre-processing data-safety notice**: For confidential raw drafts, run the offline local scanner (`node scripts/scan.mjs`) first and invoke the Agent only inside a compliant, trusted environment (or after replacing explicit client names locally).
- **Mode B — Surface-Anonymized Draft (`examples/surface-anonymized.md`)**: Audits articles already scrubbed manually or by generic AI tools, surfacing residual quasi-identifiers and cross-sentence combination fingerprints before applying faithful, minimal-edit anonymization.

---

## The Problem

Traditional anonymization only masks explicit names (e.g., replacing company names with `"a technology manufacturer"` or `"an investment fund"`). Yet modern LLMs and public corporate/court databases can still re-identify both parties by cross-referencing **quasi-identifiers**:

- **Multi-point timeline chains** (e.g., investment signing month + repurchase trigger month + arbitration filing year, including distinct dates within the same month)
- **Proprietary corporate terminology & deal structures** (e.g., distinctive multi-tier internal governance/approval labels or bespoke transaction structures such as dual-layer SPVs)
- **Specific arbitration institution + public judicial linkage** (e.g., named arbitration center + asset preservation or set-aside filings, which leave searchable court rulings)
- **Exact amounts and percentages** (e.g., precise claim amounts combined with exact equity/royalty percentages)
- **Publicly searchable handling lawyers** — lawyers' names and the law firm's name **must stay intact** for PR value, which makes residual body clues even riskier when cross-referenced against public case histories.

---

## Key Capabilities

- **Pre-Locked Span-Level Whitelist (`--keep-lawyers`, `--keep-firms`)**: Locks whitelisted lawyer and law firm spans (including branch offices and firm names containing conjunctions such as `"和"`/`"与"`) before prose trimming, while non-whitelisted entities and non-lawyer role names in the same sentence are still accurately flagged and cross-amplification risk is explicitly evaluated.
- **Deterministic Fingerprint Scanner (`scripts/scan.mjs`)**: Pure Node.js (>= 18) standard library, zero third-party runtime dependencies, zero network calls, read-only on inputs. Uses exclusive file creation (`wx`) by default and physical file identity checks (`realpath` + case-insensitive normalization + `dev/ino`) to guarantee inputs and comparison files can never be overwritten. Also applies span-level context filtering to reduce false positives on law firm honor/award titles and lawyer/partner biographical arbitration roles (e.g., arbitrator or committee co-chair) while prioritizing alerts in explicit representation or case-forum contexts (paired with Agent semantic review as noted in the disclaimer).
- **Dual-Mode Red-Team / Blue-Team Adversarial Workflow (`SKILL.md`)**:
  1. Mode A / Mode B detection + static baseline scan across 6 categories (18 generalized cross-industry rules) and 6 cross-sentence combinations;
  2. Offline red-team re-identification simulation + Agent semantic backstop for suffix-less company abbreviations and complex person references (never sends unpublished drafts to external search);
  3. **Faithful minimal-edit blue-team rewrite by default** across 3 anonymization levels (**Light / Balanced / Strict**)—preserving original structure, pacing, and tone without unsolicited new sections or generic compliance checklists (optional expansion is strictly opt-in only, and fabricating facts is always prohibited);
  4. Re-scan verification + independent offline red-team re-audit (100% whitelist retention + verbatim signature block + 100% high-risk combination reduction on examples, reporting N/A when baseline is 0);
  5. Strict separation between the internal audit report (`examples/redteam-audit-report.md`) and publish-ready copy (`examples/rewritten.md`, `examples/rewritten-strict.md`).

---

## Quick Start

Requires **Node.js >= 18**. No `npm install` needed.

> **Compatibility note**: The repository structure follows the standard `SKILL.md` Agent Skill specification and the Node.js scanner/test suite has been verified locally on Node.js 18+. GUI import steps in third-party clients (such as WorkBuddy) have not been executed inside a live client instance in this repo's automated tests—follow your client's current import instructions.

```bash
# Mode A: Scan a completely raw draft vs. L2 rewritten copy
node scripts/scan.mjs \
  --input examples/raw-draft.md \
  --compare examples/rewritten.md \
  --keep-lawyers "陈晓峰,陈小峰" \
  --keep-firms "上海市甲乙丙丁律师事务所"

# Mode B: Scan a surface-anonymized draft vs. L2 rewritten copy
node scripts/scan.mjs \
  --input examples/surface-anonymized.md \
  --compare examples/rewritten.md \
  --keep-lawyers "陈晓峰,陈小峰" \
  --keep-firms "上海市甲乙丙丁律师事务所"

# Run full test suite (scanner + 15-file privacy/cleanliness gate)
npm test
```

---

## Disclaimer

This tool substantially reduces the likelihood of AI-assisted re-identification from public text, but static regexes do **not** replace Agent semantic review for suffix-less entity abbreviations, do **not** scan image pixels/EXIF metadata, a zero static hit count does **not** guarantee absolute anonymity, and no rewrite tier replaces internal compliance review or written client disclosure consent.
