// SkillGate approval rule, policy version skillgate-approval-v3.
//
// A quarantined skill may leave quarantine only by a named human
// approver, never by the skill's own claimed author. Names reach
// this policy already normalized by the adapter (stripped,
// whitespace-collapsed, case-folded); an unknown claimed author is
// the empty string, which a non-empty approver name can never equal.
// Key identity: principal.keyFingerprint is the fingerprint of the
// key whose signature Python verified (empty for name-only
// approval), resource.authorKeyFingerprint the author key recorded
// with the submission (empty if none was recorded); the same key
// may not approve its own skill under any display name.
//
// SEC-014 fail-closed default: unless the explicit labelled legacy
// opt-out (principal.legacyUnsignedOptOut) is set, the approval
// must be signed-trusted and both key fingerprints must be present
// and distinct. Cedar decides authorization only -- it does not
// verify signatures or authenticate names, and no scanner output
// is an input here.
@id("skillgate-approve-quarantined-skill")
permit (
    principal,
    action == Action::"approve",
    resource
)
when {
    principal is Human &&
    resource is QuarantinedSkill &&
    principal.name != "" &&
    resource.status == "pending" &&
    resource.verdict == "quarantine" &&
    principal.name != resource.claimedAuthor &&
    (principal.keyFingerprint == "" ||
     principal.keyFingerprint != resource.authorKeyFingerprint) &&
    (principal.legacyUnsignedOptOut ||
     (principal.signatureMode == "signed-trusted" &&
      principal.keyFingerprint != "" &&
      resource.authorKeyFingerprint != ""))
};
