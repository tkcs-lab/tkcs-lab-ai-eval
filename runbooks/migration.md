> Historical initial import only. For ongoing development use [offline.md](offline.md).

# Operator runbook: initial repository import

1. Download public-review and PRIVATE archives plus separate checksums. Verify both before extraction. Store PRIVATE outside any Git checkout, in access-controlled storage; archive is not encrypted.
2. Extract the public-review ZIP into a fresh local staging directory outside private storage. Run `sha256sum -c SHA256SUMS` and `bash scripts/test-offline.sh`.
3. Give Codex the **public-review staging directory only**, the bootstrap prompt, and access to the target empty repository. Do not attach private archives to a public issue or PR. If it needs raw evidence, request a separately approved private review.
4. Codex must inspect all files for disclosure, licensing, third-party schemas, sensitive strings and provenance. Run secret scan locally with a trusted scanner; pattern scanning in preparation is not proof of safe disclosure. Resolve rights/licensing before publication. Review the initial branch locally; **no push/PR/issue/release until explicit operator approval**.
5. An empty repo may need a first commit directly on main after operator approval. Do not fabricate PR-based initialization if main does not exist. Use TLD conventions only after verifying them. Subsequent work uses PRs and offline CI. Do not create a release tag v7.14.
6. After approved import, compare Git tree and source manifest, check offline CI, verify protected private archive hashes, document differences. Obtain separate approval for M1.
