# Seven Kingdoms Portal handover

## 2026-12-25 snapshot (OCD-840)

- **Code-backed.** The OCI-DEMO `ObservabilityOverview` binding uses this
  repository. The project includes labs and a portal. Use the README and test
  sources to identify the synthetic lab boundary.
- **Locally verified and provider verified (GitHub metadata).** Local and
  upstream `main` agree at `71c58df91555b39001b899423173f1dfa7f620ba`.
  No open PRs appeared in the snapshot.
- **Provider verified (GitHub workflow metadata).** The latest listed main run
  was `49558097669` at older head
  `23cc591a14405ada596d1c41c243aab9e899cb5f`. OKE passed its workflow job.
  The VM job failed at `Setup SSH`. The VM binding and current live acceptance
  remain unverified.

## NASA 60-second cold start

1. Run `git status --short --branch` and `git rev-parse HEAD origin/main`.
2. Run `gh-axi pr list --repo adibirzu/seven-kingdoms-portal --state open`
   and `gh-axi run view 49558097669 --repo adibirzu/seven-kingdoms-portal`.
3. Read `README.md` and `.github/workflows/deploy.yml`. Ask the VM owner to
   verify the deployment identity and target bindings before any approved retry.
