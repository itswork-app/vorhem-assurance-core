//! Separate GitHub Actions read-only CI evidence boundary (contract 0.1.0).
//!
//! This crate is intentionally isolated from the deterministic offline core
//! (`aivogt-assurance-core`) rules, verdicts, and report schema. It observes
//! read-only GitHub Actions REST API state or validates unauthenticated local
//! JSON bundles while preserving an explicit provenance boundary between live
//! API observation and unauthenticated JSON import.
//!
//! Green CI evidence does not prove whole-software correctness, absence of
//! defects, test adequacy, or runner integrity.

pub mod model;
pub mod pagination;
pub mod transport;
pub mod verifier;

pub use model::{
    AdverseReason, ApiObservationProof, AuthMode, CiError, CiEvidenceLimits, CiEvidenceRecord,
    CiEvidenceRequest, CiEvidenceStatus, EvidenceAuthority, EvidenceOrigin, ObservedJobEvidence,
    ObservedStepEvidence, PaginationSummary, RequiredStepSpec, TransportTrust,
    VerifyEvidenceResult, CI_EVIDENCE_CONTRACT_ID, CI_EVIDENCE_CONTRACT_VERSION, GITHUB_API_ORIGIN,
    GITHUB_API_VERSION,
};
pub use transport::{CurlTransport, GitHubTransport, HttpResponse};
pub use verifier::{
    import_github_ci_bundle, observe_github_ci, verify_ci_evidence_str, ImportedCiBundle,
};
