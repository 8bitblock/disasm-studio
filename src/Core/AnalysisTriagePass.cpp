//
// AnalysisService.cpp — see AnalysisService.h.
//
#include "AnalysisTriagePass.h"
#include "TriageAuthorizationEvidence.h"
#include <algorithm>

namespace ds {
using namespace detail;

TriageAnalysisOutput ExecuteTriageAnalysis(const AnalysisTriageInputs& passInputs,
    IDisassembler& decoder, const std::function<bool()>& superseded) {
    TriageAnalysisOutput output;
    try {
        const auto source=detail::CaptureTriageSource(passInputs);
        auto seed=detail::BuildTriageSeedInputs(source,superseded);
        auto& triage=seed.input;
        auto& report=output.crackmeTriage;
        report=RunCrackmeTriage(triage);
        auto imageSetup=detail::BuildTriageImageEvidence(source,seed,report,superseded);
        const auto& image=*imageSetup.facts;
        const bool candidateFunctionsTruncated=image.candidateFunctionsTruncated;
        const bool networkCandidateNeighborhoodTruncated=image.networkCandidateNeighborhoodTruncated;
        const size_t candidateFunctionsAvailable=image.candidateFunctionsAvailable;
        if (!superseded() && image.eligible) {
            const auto functionFacts=detail::BuildTriageFunctionEvidence(source,imageSetup.facts,decoder,superseded);
            auto localEvidence=detail::BuildTriageLocalEvidence(source,functionFacts,decoder,superseded,
                {triage.limits,imageSetup.authorization.limits,triage.apiCallsComplete,
                 imageSetup.authorization.decisionsComplete,imageSetup.authorization.stateOperationsComplete});
            const auto lineageIndex=detail::BuildTriageLineageIndex(source,localEvidence,superseded);
            const auto scalarEvidence=detail::BuildTriageScalarEvidence(source,lineageIndex,decoder,superseded);
            const auto replyEvidence=detail::BuildTriageReplyEvidence(source,scalarEvidence,decoder,superseded);
            const auto basis=detail::BuildTriageReportEvidence(source,seed,imageSetup,
                lineageIndex,scalarEvidence,replyEvidence,superseded);
            const auto predicates=detail::BuildTriagePredicateEvidence(source,basis,superseded);
            const auto trail=detail::BuildTriageTrailEvidence(source,predicates,superseded);
            const auto ranked=detail::BuildTriageRankedTrail(source,predicates,trail,superseded);
            auto advice=detail::BuildTriagePatchAdviceEvidence(source,ranked,superseded);
            report=basis->report;
            report.authorizationTrail=ranked->report;
            report.authorizationPatchAdvice=std::move(advice.advice);
        }
        if (candidateFunctionsTruncated) {
            report.completeness.candidateFunctionsTruncated = true;
            report.completeness.complete = false;
            if (report.completeness.stopReason == CrackmeTriageStopReason::None)
        report.completeness.stopReason = CrackmeTriageStopReason::SourceLimit;
            std::string detail;
            if (networkCandidateNeighborhoodTruncated) {
                detail =
                    "exact-network direct-call neighborhood retained the first 1024 states at depth <= 4";
            }
            if (candidateFunctionsAvailable > triage.limits.maxFunctions) {
                const std::string capDetail =
                    "candidate-function annotation cap retained " +
                    std::to_string((std::min)(
                        triage.limits.maxFunctions,
                        candidateFunctionsAvailable)) + " of " +
                    std::to_string(candidateFunctionsAvailable) +
                    " implicated functions";
                if (!detail.empty()) detail += "; ";
                detail += capDetail;
            }
            if (report.completeness.reason.empty()) report.completeness.reason = detail;
            else if (report.completeness.reason.find(detail) == std::string::npos)
        report.completeness.reason += "; " + detail;
        }
    } catch (const detail::TriageEvidenceBudgetExceeded& error) {
        output.crackmeTriage.completeness.complete=false;
        output.crackmeTriage.completeness.stopReason=CrackmeTriageStopReason::SourceLimit;
        output.crackmeTriage.completeness.reason=error.what();
    } catch (const detail::TriageFactCancelled&) {
        output.crackmeTriage.completeness.complete=false;
        output.crackmeTriage.completeness.cancelled=true;
        output.crackmeTriage.completeness.stopReason=CrackmeTriageStopReason::Cancelled;
        output.crackmeTriage.completeness.reason="triage fact construction cancelled";
    }
    return output;
}
} // namespace ds
