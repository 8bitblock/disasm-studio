// Type-annotation service cancellation and epoch isolation check included inside analysis_service_test.cpp main().
{
    const uint64_t priorEpoch = svc.epoch();
    svc.cancelAndWaitIdle();
    CHECK(!svc.bulkPending() && svc.epoch() >= priorEpoch,
          "type annotation service fixture preserves idle pool invariants");
}
