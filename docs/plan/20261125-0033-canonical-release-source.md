# 20261125-0033-canonical-release-source Verify the canonical release source

- **status**: draft
- **createdAt**: 2026-11-25 00:33 UTC
- **approvedAt**: (pending)
- **relatedTask**: 20261125-0033-canonical-release-source

## Context

The organization workflow inventory found no deployment workflow in the canonical default tree. Consumers still lock NSPlane source by release tags or exact Git commits. An NSD production release selected an older branch and omitted already merged changes. The organization is adding release-source checks to its publishing paths.

## Proposal

Have the repository owner pin a canonical main revision when cutting a release. Publication checks that the selected commit remains in main history and that any GitHub mirror used by a consumer contains the same source commit and tag. Main may advance during the build. Preserve release tags and dependency pins after publication. Record exact source and mirror identities at release time.

## Verification

Exercise matching, advanced main, divergent, and missing mirror source fixtures without publishing a tag. Verify that a validation branch build remains available through the existing test workflow.

## Scope

Owner-managed release tagging and mirroring. This change records the proposal and task together with their indexes. Implementation remains assigned by the repository owner.
