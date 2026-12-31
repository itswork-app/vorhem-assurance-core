# Contribution and review workflow

Status: foundation-stage workflow; not a product release.

All new changes use focused pull requests, an immutable head revision, actual verification evidence, and deliberate maintainer acceptance. Main is protected. Existing foundation commits predate DCO enforcement.

## DCO sign-off

The CNCF [DCO-2 GitHub App](https://github.com/apps/dco-2) is installed for this public repository only. Contributors who have read and can truthfully attest to the [Developer Certificate of Origin](https://developercertificate.org/) should sign off their own commits using `git commit -s`. A sign-off is a legal attestation about contribution rights, not cryptographic commit signing. GitHub's verified badge is not a replacement. Do not sign on someone else's behalf, generate artificial attestations for AI-authored contributions, or use an override merely to conceal missing rights.

When AI assists a contribution, a human contributor must review the changes, establish the necessary rights, disclose material AI assistance, and personally make any applicable DCO attestation. Do not publish private source, secrets, customer data, proprietary standards text or third-party material lacking appropriate permission. Existing foundation commits with no sign-off remain historical; do not rewrite main.

DCO check validation is in progress. The workflow must observe a genuine unsigned contribution being flagged and a genuine signed-off contribution accepted before DCO is made a required status check. This documentation PR intentionally does not fabricate a sign-off. A maintainer may review the change and choose to make an actual attestation, or close the PR without merging.

## Review

CI must pass on the exact PR head. AI review may provide findings on public PRs as advisory feedback. A human maintainer examines findings and test evidence and decides whether to accept. No auto-fix, auto-merge, automatic release, access to private repositories, or paid reviewer usage is authorized by this workflow. The current reviewer integration is not yet verified; report actual results rather than assuming an AI review ran.

See [CONTRIBUTING](../../CONTRIBUTING.md), [governance](../../GOVERNANCE.md) and [handoff](handoff.md).