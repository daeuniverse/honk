Fixed

- Keep NFQUEUE `DirectArmed` activation (`ArmDirect`, FIFO `NF_ACCEPT`, and grace-free `ActivateDirect`) inside a single backend write lock hold so competing backend writers, continuous UDP followers, or crossing the 3-second hold wall clock after arming no longer trigger fatal exits or livelock.
- Register NFQUEUE `Notify` waiters before checking state in `wait_armed`, `AdmissionGate::close_and_wait`, and `PendingUdpVerdicts::wait_empty`, batch pending flow and token retirements with blocking cleanup drain in `cancel_all`, and remove duplicate formatting from `NfqueueRuntimeFatal::Pending`.
