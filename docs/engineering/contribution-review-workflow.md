# Contribution and review workflow

This foundation-stage workflow governs new contributions to VORHEM Assurance Core. Main is protected; changes enter focused pull requests with exact-revision evidence and deliberate maintainer acceptance.

## DCO sign-off

The CNCF [DCO-2 GitHub App](https://github.com/apps/dco-2) is installed for this public repository. Contributors who have read and can truthfully attest to the [Developer Certificate of Origin](https://developercertificate.org/) personally sign their commits with `git commit -s` or GitHub web sign-off. A sign-off concerns contribution rights; it is not cryptographic commit signing. Do not sign for another person or fabricate an attestation.

AI-assisted contributions require human review, rights verification and disclosure of material AI assistance. No private source, secrets, customer data, proprietary standards text or unauthorized third-party material may be published. Existing foundation commits predate the sign-off requirement; do not rewrite main.

PR #2 demonstrated that an unsigned commit is flagged by DCO-2. DCO-2 is now required under the protected-main workflow; a new commit must pass DCO on its exact PR head. This file is documentation, not implementation or release authorization.

## Devin Review

Automatic review is configured only for this public repository, on ready pull requests and subsequent pushes, with Normal effort. Findings are advisory. No auto-fix, auto-approval, private-repository access, automatic merge or paid usage is authorized by this policy. CI and actual acceptance evidence remain required. A human maintainer reviews findings and decides merge/release.

See [CONTRIBUTING](../../CONTRIBUTING.md), [governance](../../GOVERNANCE.md), and [handoff](handoff.md).
