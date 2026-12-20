// SkillGate approval rule, policy version skillgate-approval-v2 (Spike D).
//
// Extracted from the quarantine-approval rule in skill_gate/approvals.py:
// a quarantined skill may leave quarantine only by a named human
// approver, and (strengthened in this spike) never by the skill's own
// claimed author. Names reach this policy already normalized by the
// adapter (stripped, whitespace-collapsed, case-folded); an unknown
// claimed author is the empty string, which a non-empty approver name
// can never equal. v2 adds key identity: principal.keyFingerprint is
// the fingerprint of the key whose signature Python verified (empty
// for name-only approval), resource.authorKeyFingerprint the recorded
// author key (empty if unknown); the same key may not approve its own
// skill under any display name. Cedar decides authorization only --
// it does not verify signatures or authenticate names, and no scanner
// output is an input here.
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
     principal.keyFingerprint != resource.authorKeyFingerprint)
};
