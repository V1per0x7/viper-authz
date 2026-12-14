"""Causal Subject-Scoped Non-Interference (CSNI) engine for API authorization QA."""

from .baselines import (
    BodySimilarityOracle,
    NaiveStatus200Oracle,
    ViperV1HeuristicOracle,
)
from .contracts import (
    AccountingMode,
    ActorRole,
    AuthorizationAxis,
    AuthorizationHypothesisV1,
    ExactReplayRequest,
    InsertionLocusV1,
    ObservedResponse,
    OperationEdgeV1,
    OperationRecordV1,
    PrivateBindingSlotV1,
    ProofTier,
    ScopePolicy,
    SubjectContext,
    TargetTransportCircuit,
    TargetWorkPolicy,
    TargetWorkRuntime,
    Verdict,
    VerificationFinding,
)
from .graph_synthesis import (
    SynthesizedGraph,
    operation_graph_from_openapi,
    synthesize_causal_graph_from_har,
)
from .oracle import CSNIOracle, OracleEvaluation
from .verifier import (
    AuthzVerifier,
    LiveScenarioSpec,
    LiveWriteScenarioSpec,
    operation_graph_from_har,
)

__all__ = [
    "AccountingMode",
    "ActorRole",
    "AuthzVerifier",
    "AuthorizationAxis",
    "AuthorizationHypothesisV1",
    "BodySimilarityOracle",
    "CSNIOracle",
    "ExactReplayRequest",
    "InsertionLocusV1",
    "LiveScenarioSpec",
    "LiveWriteScenarioSpec",
    "NaiveStatus200Oracle",
    "ObservedResponse",
    "OperationEdgeV1",
    "OperationRecordV1",
    "OracleEvaluation",
    "PrivateBindingSlotV1",
    "ProofTier",
    "ScopePolicy",
    "SubjectContext",
    "SynthesizedGraph",
    "TargetTransportCircuit",
    "TargetWorkPolicy",
    "TargetWorkRuntime",
    "Verdict",
    "VerificationFinding",
    "ViperV1HeuristicOracle",
    "operation_graph_from_har",
    "operation_graph_from_openapi",
    "synthesize_causal_graph_from_har",
]
